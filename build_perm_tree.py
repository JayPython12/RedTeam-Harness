#!/usr/bin/env python3
"""build_perm_tree.py - rebuild permissive menu/permission stubs from JS auth.

Adapted from the api-recon permission-tree restoration workflow. It locates a
`userRouteAuth` table in downloaded JS, resolves webpack alias references via
route_map.json, infers a hierarchy from code prefixes, and writes:

  userRouteAuth.json  permissions_tree.json  perm_codes_all.txt
  permissions_all_stub.json  role_permissions_stub.json

When config.json exists (or --config is given) the permission/all and
role_permissions stubs are patched into it. All generated bodies are inert
reconnaissance fixtures for an authorized target; they do not alter target data.

Usage:
  python3 build_perm_tree.py recon/js recon/ --config recon/config.json
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

DEFAULT_ROOTS: list[str] = []
DEFAULT_PREFIX_PARENT: dict[str, str] = {}
DEFAULT_EXTRA_PARENT: dict[str, str] = {}


def _balanced_object(text, start):
    depth = 0
    for idx in range(start, len(text)):
        if text[idx] == "{":
            depth += 1
        elif text[idx] == "}":
            depth -= 1
            if depth == 0:
                return text[start:idx + 1]
    return ""


def _parse_json_arg(value):
    if not value:
        return {}
    if os.path.isfile(value):
        return json.loads(Path(value).read_text())
    return json.loads(value)


def _find_auth_file(jsdir):
    root = Path(jsdir)
    files = [root] if root.is_file() else sorted(root.rglob("*.js"))
    best_fp, best_size = None, 0
    for path in files:
        try:
            text = path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        if "userRouteAuth" not in text:
            continue
        if best_fp is None or len(text) > best_size:
            best_fp, best_size = path, len(text)
    return best_fp


def _parse_aliases(chunk):
    aliases = {}
    for m in re.finditer(
            r"([A-Za-z_$][\w$]*)\s*=\s*(?:[A-Za-z_$][\w$]*\.)?([A-Z][A-Z0-9_]+)\b",
            chunk):
        aliases[m.group(1)] = m.group(2)
    return aliases


def _resolve_ref(token, aliases, route_map):
    token = token.strip()
    if token.startswith(("'", '"')):
        try:
            return json.loads(token)
        except Exception:  # noqa: BLE001
            return token.strip("'\"")
    if token in aliases:
        key = aliases[token]
        return route_map.get(key, {}).get("link", key)
    return token


def parse_user_route_auth(text, route_map):
    match = re.search(r"userRouteAuth\s*=\s*", text)
    if not match:
        return {}
    brace = text.find("{", match.end())
    if brace < 0:
        return {}
    obj_src = _balanced_object(text, brace)
    if not obj_src:
        return {}
    aliases = _parse_aliases(text)
    entries = {}
    for em in re.finditer(
            r"([A-Z_][A-Z0-9_]*)\s*:\s*\{\s*url\s*:\s*([^,}]+)"
            r"(?:,\s*control\s*:\s*(\[[^\]]*\]|[^,}]+))?",
            obj_src):
        key = em.group(1)
        url = _resolve_ref(em.group(2), aliases, route_map)
        controls = []
        if em.group(3):
            raw = em.group(3).strip()
            names = (re.findall(r"([A-Za-z_$][\w$]*)", raw)
                     if raw.startswith("[") else [raw])
            controls = [aliases.get(name, name) for name in names]
        entries[key] = {"code": key, "url": url, "control": controls}
    return entries


def _parent_of(code, roots, prefix_parent, extra_parent, all_codes):
    if code in extra_parent:
        return extra_parent[code]
    if code in roots:
        return None
    for prefix, parent in prefix_parent.items():
        if code.startswith(prefix):
            return parent
    parts = code.split("_")
    for cut in range(len(parts) - 1, 0, -1):
        candidate = "_".join(parts[:cut])
        if candidate in all_codes:
            return candidate
    return None


def build_tree(entries, roots=None, prefix_parent=None, extra_parent=None):
    roots = list(roots if roots is not None else DEFAULT_ROOTS)
    prefix_parent = dict(prefix_parent if prefix_parent is not None
                         else DEFAULT_PREFIX_PARENT)
    extra_parent = dict(extra_parent if extra_parent is not None
                        else DEFAULT_EXTRA_PARENT)
    codes = set(entries) | set(extra_parent) | set(prefix_parent.values())
    codes |= set(roots)
    children_of = {code: [] for code in codes}
    effective_roots = set(roots) if roots else set()
    for code in sorted(entries):
        parent = _parent_of(code, set(roots), prefix_parent, extra_parent,
                            codes)
        if parent and parent != code:
            children_of.setdefault(parent, []).append(code)
        else:
            effective_roots.add(code)
    for code, parent in extra_parent.items():
        if code in entries and parent in codes and parent != code:
            children_of.setdefault(parent, []).append(code)
            effective_roots.discard(code)
    for parent in prefix_parent.values():
        effective_roots.discard(parent)
        children_of.setdefault(parent, [])

    def make_node(code, stack=()):
        node = {
            "code": code,
            "position": "top" if code in effective_roots else "left",
            "name": code,
        }
        if code in stack:
            return node
        kids = sorted(set(children_of.get(code, [])))
        if kids:
            node["children"] = [make_node(child, stack + (code,))
                               for child in kids]
        return node

    tree = [make_node(code) for code in sorted(effective_roots)]
    attached = set()

    def flat(nodes):
        for node in nodes:
            attached.add(node["code"])
            flat(node.get("children") or [])

    flat(tree)
    for code in sorted(entries):
        if code not in attached:
            tree.append(make_node(code))
    return tree


def flat_codes(nodes):
    out = []
    for node in nodes:
        out.append(node["code"])
        out.extend(flat_codes(node.get("children", [])))
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(
        description="Build permission tree stubs from JS auth modules")
    ap.add_argument("jsdir")
    ap.add_argument("outdir")
    ap.add_argument("--config", help="patch stubs into this config.json")
    ap.add_argument("--role", default="SUPER_ADMIN")
    ap.add_argument("--roots", help="comma-separated or JSON list of root codes")
    ap.add_argument("--prefix-parent",
                    help="JSON file/object mapping CODE_PREFIX -> parent code")
    ap.add_argument("--extra-parent",
                    help="JSON file/object mapping CODE -> parent code")
    args = ap.parse_args(argv)
    outdir = Path(args.outdir)
    outdir.mkdir(parents=True, exist_ok=True)

    route_map_path = outdir / "route_map.json"
    route_map = (json.loads(route_map_path.read_text())
                 if route_map_path.is_file() else {})
    if not route_map:
        print("[*] route_map.json missing - run extract_route_map.py first")

    auth_fp = _find_auth_file(args.jsdir)
    if not auth_fp:
        print("[!] userRouteAuth module not found in js/")
        return 1
    print(f"[*] auth module: {auth_fp.name}")
    entries = parse_user_route_auth(
        auth_fp.read_text(encoding="utf-8", errors="ignore"), route_map)
    if not entries:
        print("[!] failed to parse userRouteAuth object - adjust the parser")
        return 1

    roots = None
    if args.roots:
        raw = args.roots.strip()
        roots = (json.loads(raw) if raw.startswith("[")
                 else [x.strip() for x in raw.split(",") if x.strip()])
    prefix_parent = _parse_json_arg(args.prefix_parent) if args.prefix_parent else None
    extra_parent = _parse_json_arg(args.extra_parent) if args.extra_parent else None
    tree = build_tree(entries, roots=roots, prefix_parent=prefix_parent,
                      extra_parent=extra_parent)
    all_codes = sorted(set(
        flat_codes(tree) + [c for e in entries.values()
                            for c in e.get("control", [])]))
    perm_all = {"response_code": 0, "verbose_msg": "ok", "data": tree}
    role_perm = {
        "response_code": 0,
        "verbose_msg": "ok",
        "data": {"role_type": args.role, "permissions": all_codes},
    }
    (outdir / "userRouteAuth.json").write_text(
        json.dumps(entries, indent=2, ensure_ascii=False))
    (outdir / "permissions_tree.json").write_text(
        json.dumps(tree, indent=2, ensure_ascii=False))
    (outdir / "perm_codes_all.txt").write_text("\n".join(all_codes))
    (outdir / "permissions_all_stub.json").write_text(
        json.dumps(perm_all, indent=2, ensure_ascii=False))
    (outdir / "role_permissions_stub.json").write_text(
        json.dumps(role_perm, indent=2, ensure_ascii=False))
    print(f"[+] entries={len(entries)} codes={len(all_codes)} "
          f"tree_roots={len(tree)}")

    cfg_path = Path(args.config) if args.config else outdir / "config.json"
    if cfg_path.is_file():
        try:
            cfg = json.loads(cfg_path.read_text())
        except Exception as exc:  # noqa: BLE001
            print(f"[!] cannot read {cfg_path}: {exc}")
            return 1
        stubs = [s for s in cfg.get("stubs", [])
                 if not re.search(r"permissions/all|role_permissions",
                                  str(s.get("match") or ""))]
        cfg["stubs"] = [
            {"match": "permissions/all", "body": perm_all},
            {"match": "role_permissions", "body": role_perm},
        ] + stubs
        links = {v.get("link") for v in route_map.values() if v.get("link")}
        links |= {e.get("url") for e in entries.values()
                  if isinstance(e.get("url"), str)
                  and str(e.get("url")).startswith("/")}
        cfg["routes"] = sorted(set(cfg.get("routes") or []) | links)
        cfg_path.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
        print(f"[+] patched stubs -> {cfg_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
