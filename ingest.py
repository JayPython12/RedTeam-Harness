#!/usr/bin/env python3
"""ingest.py - convert external scanner output into harness findings.

Supported:
  * nuclei JSONL (`-jsonl` output)
  * bbot JSONL events (best effort)

Ingested findings are marked candidate: they still need manual replay. The
retester can confirm them, and triage.py can format them.

Usage:
  python3 ingest.py nuclei.jsonl -o findings.json
  python3 ingest.py bbot.jsonl --source bbot -o findings.json
"""
import argparse
import json
import sys

import findings as findings_mod
import knowledge


def _nuclei(obj):
    info = obj.get("info") or {}
    url = obj.get("matched-at") or obj.get("host") or ""
    title = info.get("name") or obj.get("template-id") or "nuclei finding"
    template = obj.get("template-id") or ""
    if template and template not in title:
        title = f"{title} ({template})"
    evidence = (obj.get("matcher-name") or obj.get("extracted-results")
                or obj.get("curl-command") or "")
    return {
        "module": "nuclei",
        "severity": str(info.get("severity") or "INFO").upper(),
        "title": title,
        "url": url,
        "detail": f"template={template}",
        "evidence": str(evidence)[:500],
        "confidence": "candidate",
        "source": "nuclei",
        "tags": info.get("tags") or [],
    }


def _bbot(obj):
    data = obj.get("data") or {}
    if isinstance(data, str):
        data = {"description": data}
    url = (data.get("url") or data.get("host") or obj.get("host") or "")
    title = (data.get("description") or data.get("name")
             or obj.get("type") or "bbot finding")
    return {
        "module": "bbot",
        "severity": str(data.get("severity") or obj.get("severity") or "INFO").upper(),
        "title": str(title)[:200],
        "url": url,
        "detail": f"event={obj.get('type', '')}",
        "evidence": json.dumps(data)[:500],
        "confidence": "candidate",
        "source": "bbot",
    }


def load(path, source="auto"):
    out = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(obj, dict):
                continue
            kind = source
            if kind == "auto":
                if "template-id" in obj or "matcher-name" in obj:
                    kind = "nuclei"
                elif "type" in obj and ("data" in obj or "host" in obj):
                    kind = "bbot"
                else:
                    kind = "nuclei" if "info" in obj else "bbot"
            finding = _nuclei(obj) if kind == "nuclei" else _bbot(obj)
            if finding.get("url"):
                out.append(finding)
    return findings_mod.finalize(knowledge.annotate_all(out))


def main():
    ap = argparse.ArgumentParser(description="Ingest scanner JSONL into findings")
    ap.add_argument("input")
    ap.add_argument("-o", "--output", required=True)
    ap.add_argument("--source", choices=["auto", "nuclei", "bbot"], default="auto")
    args = ap.parse_args()

    results = load(args.input, args.source)
    with open(args.output, "w") as fh:
        json.dump(results, fh, indent=2)
    print(f"[ok] ingested {len(results)} findings -> {args.output}")
    for f in results[:10]:
        print(f"  [{f['severity']}] {f['title']} :: {f['url']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
