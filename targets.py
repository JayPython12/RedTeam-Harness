#!/usr/bin/env python3
"""Generic target/auth manifest.

``targets.yaml`` is deliberately program-agnostic: it describes URLs,
environments, auth modes, and named roles. It does not know about any bounty
program, framework, or vendor.

Auth modes:
  none | bearer | basic | cookie | header | api_key
Secrets come from environment variables by default (``*_env``), with literal
values allowed for local labs. Roles can override auth/headers/cookies; the
manifest can emit an ``identities.json`` for the authz modules.

v1 limitation: the harness dispatches one shared HTTP session per run, so
multiple targets with different auth types should be run separately. The
manifest warns when it detects that case.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
import sys
from pathlib import Path
from urllib.parse import urlparse

try:
    import yaml
except Exception:  # pragma: no cover
    yaml = None

AUTH_TYPES = ("none", "bearer", "basic", "cookie", "header", "api_key")
FORBIDDEN_HEADERS = {
    "host", "content-length", "connection", "transfer-encoding",
    "proxy-authorization", "proxy-authenticate", "te", "trailer",
    "upgrade", "keep-alive",
}


def origin(url):
    """Return (scheme, host, port) with scheme-default ports filled in."""
    parsed = urlparse(str(url or ""))
    scheme = (parsed.scheme or "https").lower()
    host = (parsed.hostname or "").lower()
    port = parsed.port or (443 if scheme == "https" else 80)
    return scheme, host, port


def same_origin(left, right):
    return origin(left) == origin(right)


class TargetError(Exception):
    """Raised for an invalid target/auth manifest."""


def _secret(spec, kind, required=True):
    """Resolve an env-backed secret or literal for a local lab."""
    if not isinstance(spec, dict):
        return None
    for key in (f"{kind}_env", kind):
        value = spec.get(key)
        if value is None:
            continue
        if key.endswith("_env"):
            value = os.environ.get(str(value))
        if value:
            return str(value)
    if required:
        raise TargetError(f"missing {kind} (use {kind}_env or {kind})")
    return None


def _as_dict(value):
    return dict(value) if isinstance(value, dict) else {}


def _headers_from_auth(auth):
    auth = _as_dict(auth)
    kind = str(auth.get("type") or "none").lower()
    if kind not in AUTH_TYPES:
        raise TargetError(f"unsupported auth type: {kind}")
    headers = {}
    cookies = {}
    if kind == "none":
        return headers, cookies
    if kind == "bearer":
        headers["Authorization"] = f"Bearer {_secret(auth, 'token')}"
    elif kind == "basic":
        user = _secret(auth, "username")
        password = _secret(auth, "password")
        token = base64.b64encode(f"{user}:{password}".encode()).decode()
        headers["Authorization"] = f"Basic {token}"
    elif kind == "cookie":
        # cookie_env may contain a full cookie header; cookie may be a value.
        value = _secret(auth, "cookie")
        if "=" in value:
            headers["Cookie"] = value
        else:
            cookies[str(auth.get("name") or "session")] = value
    elif kind == "header":
        name = str(auth.get("name") or "X-API-Key")
        headers[name] = _secret(auth, "value")
    elif kind == "api_key":
        name = str(auth.get("name") or "X-API-Key")
        headers[name] = _secret(auth, "key")
    return headers, cookies


class Target:
    def __init__(self, name, url, environment="", auth=None, headers=None,
                 cookies=None, roles=None, verify_tls=False, timeout=15):
        self.name = str(name)
        self.url = str(url).rstrip("/")
        self.environment = str(environment or "")
        self.auth = _as_dict(auth)
        self.headers = {str(k): str(v) for k, v in _as_dict(headers).items()}
        self.cookies = {str(k): str(v) for k, v in _as_dict(cookies).items()}
        self.roles = {str(k): _as_dict(v) for k, v in _as_dict(roles).items()}
        self.verify_tls = bool(verify_tls)
        self.timeout = float(timeout)

    def _merge_role(self, role):
        role = _as_dict(self.roles.get(str(role))) if role else {}
        headers = dict(self.headers)
        cookies = dict(self.cookies)
        headers.update({str(k): str(v) for k, v in _as_dict(role.get("headers")).items()})
        cookies.update({str(k): str(v) for k, v in _as_dict(role.get("cookies")).items()})
        auth = role.get("auth") or self.auth
        auth_headers, auth_cookies = _headers_from_auth(auth)
        headers.update(auth_headers)
        cookies.update(auth_cookies)
        return headers, cookies

    def headers_for(self, role=None):
        return self._merge_role(role)[0]

    def origin_headers(self, url, role=None):
        """Return configured headers only for this target's exact origin."""
        if not same_origin(url, self.url):
            return {}
        headers, cookies = self._merge_role(role)
        if cookies:
            headers.setdefault(
                "Cookie", "; ".join(f"{k}={v}" for k, v in cookies.items()))
        return headers

    def install(self, session, role=None):
        """Bind headers/cookies to this target's origin on every hop.

        Applies configured auth/headers only to same-origin requests, and strips
        them from any cross-origin redirect before it is sent. Explicit request
        headers win case-insensitively.
        """
        if getattr(session, "_rt_origin_target", None) is not None:
            return False
        headers = self.origin_headers(self.url, role)
        names = {str(name).lower() for name in headers}
        original_request = session.request
        original_send = session.send

        def scoped_request(method, url, **kwargs):
            if same_origin(url, self.url):
                try:
                    from requests.structures import CaseInsensitiveDict
                    provided = CaseInsensitiveDict(kwargs.get("headers") or {})
                except ImportError:  # pragma: no cover
                    provided = dict(kwargs.get("headers") or {})
                for name, value in headers.items():
                    provided.setdefault(name, str(value))
                kwargs["headers"] = provided
            return original_request(method, url, **kwargs)

        def scoped_send(request, **kwargs):
            if not same_origin(request.url, self.url):
                for name in list(request.headers):
                    if str(name).lower() in names:
                        request.headers.pop(name, None)
            return original_send(request, **kwargs)

        session.request = scoped_request
        session.send = scoped_send
        session._rt_origin_target = self.url
        return True

    def identity(self, role):
        headers, cookies = self._merge_role(role)
        return {"headers": headers, "cookies": cookies}

    def auth_token(self):
        auth = _as_dict(self.auth)
        if str(auth.get("type") or "").lower() == "bearer":
            return _secret(auth, "token")
        return None

    def summary(self):
        return {
            "name": self.name,
            "url": self.url,
            "environment": self.environment,
            "auth": str(self.auth.get("type") or "none"),
            "roles": sorted(self.roles),
            "headers": sorted(self.headers),
            "verify_tls": self.verify_tls,
        }


class Manifest:
    def __init__(self, path, raw, targets, scope_path=None):
        self.path = Path(path)
        self.raw = dict(raw)
        self.targets = targets
        self.scope_path = Path(scope_path) if scope_path else None
        self.engagement = str(raw.get("engagement") or "")
        self.defaults = _as_dict(raw.get("defaults"))

    @classmethod
    def load(cls, path):
        path = Path(path)
        if not path.is_file():
            raise TargetError(f"target manifest missing: {path}")
        try:
            if path.suffix.lower() in (".yaml", ".yml"):
                if yaml is None:
                    raise TargetError("PyYAML is required for YAML manifests")
                data = yaml.safe_load(path.read_text()) or {}
            else:
                data = json.loads(path.read_text())
        except TargetError:
            raise
        except Exception as exc:  # noqa: BLE001
            raise TargetError(f"cannot read target manifest: {exc}") from exc
        if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
            raise TargetError("target manifest needs a top-level targets list")
        defaults = _as_dict(data.get("defaults"))
        targets = []
        for index, raw in enumerate(data["targets"]):
            if not isinstance(raw, dict):
                raise TargetError(f"target #{index} must be a mapping")
            url = raw.get("url")
            if not url:
                raise TargetError(f"target #{index} needs a url")
            merged = dict(defaults)
            merged.update({k: v for k, v in raw.items() if k != "roles"})
            # Role-level defaults are merged by Target when a role is used.
            roles = _as_dict(defaults.get("roles"))
            roles.update(_as_dict(raw.get("roles")))
            targets.append(Target(
                name=raw.get("name") or f"target-{index + 1}",
                url=url,
                environment=raw.get("environment") or defaults.get("environment", ""),
                auth=raw.get("auth") or defaults.get("auth"),
                headers=raw.get("headers") or defaults.get("headers"),
                cookies=raw.get("cookies") or defaults.get("cookies"),
                roles=roles,
                verify_tls=raw.get("verify_tls", defaults.get("verify_tls", False)),
                timeout=raw.get("timeout", defaults.get("timeout", 15)),
            ))
        scope_value = data.get("scope") or data.get("scope_file")
        scope_path = None
        if scope_value:
            scope_path = Path(str(scope_value))
            if not scope_path.is_absolute():
                scope_path = path.parent / scope_path
        return cls(path, data, targets, scope_path)

    def urls(self):
        return [target.url for target in self.targets]

    def default_headers(self):
        return {str(k): str(v) for k, v in _as_dict(self.defaults.get("headers")).items()}

    def identities(self):
        """Return the first target's named roles as an identities payload."""
        for target in self.targets:
            if target.roles:
                return {"identities": {
                    role: target.identity(role) for role in target.roles}}
        return {"identities": {}}

    def write_identities(self, path):
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        payload = self.identities()
        path.write_text(json.dumps(payload, indent=2, sort_keys=True))
        try:
            path.chmod(0o600)
        except OSError:
            pass
        return path

    def auth_token(self):
        tokens = [(t.name, t.auth_token()) for t in self.targets]
        values = [value for _, value in tokens if value]
        if len(values) == 1 and len(self.targets) == 1:
            return values[0]
        return None

    def install(self, session, role=None):
        """Install origin-bound headers for the single-target case."""
        if len(self.targets) != 1:
            return False
        return self.targets[0].install(session, role=role)

    def scoped_headers(self, role=None):
        """Origin-bound header entries for the global request guard."""
        entries = []
        for target in self.targets:
            headers = target.origin_headers(target.url, role)
            if headers:
                entries.append({
                    "origin": origin(target.url),
                    "names": sorted({str(name).lower() for name in headers}),
                    "headers": headers,
                })
        return entries

    def validate(self):
        errors, warnings = [], []
        names, urls = set(), set()
        for target in self.targets:
            if target.name in names:
                errors.append(f"duplicate target name: {target.name}")
            names.add(target.name)
            if target.url in urls:
                warnings.append(f"duplicate target url: {target.url}")
            urls.add(target.url)
            if not target.url.startswith(("http://", "https://")):
                errors.append(f"{target.name}: url must start with http:// or https://")
            try:
                _headers_from_auth(target.auth)
                for role in target.roles:
                    target.identity(role)
                merged_headers = target.headers_for()
                for role in target.roles:
                    merged_headers.update(target.headers_for(role))
                for name in merged_headers:
                    if str(name).lower() in FORBIDDEN_HEADERS:
                        errors.append(
                            f"{target.name}: transport header not allowed: {name}")
            except TargetError as exc:
                errors.append(f"{target.name}: {exc}")
        auth_types = {str(t.auth.get("type") or "none").lower() for t in self.targets}
        if len(self.targets) > 1 and len(auth_types) > 1:
            warnings.append("multiple targets use different auth modes; the harness "
                            "uses one shared session, run them separately")
        if self.scope_path and not self.scope_path.is_file():
            errors.append(f"scope file not found: {self.scope_path}")
        return errors, warnings

    def has_credentials(self):
        for target in self.targets:
            if str(target.auth.get("type") or "none").lower() != "none":
                return True
            if target.headers or target.cookies or target.roles:
                return True
        return False

    def summary(self):
        return {
            "manifest": str(self.path),
            "engagement": self.engagement,
            "scope": str(self.scope_path) if self.scope_path else None,
            "targets": [target.summary() for target in self.targets],
        }


def _main(argv=None):
    parser = argparse.ArgumentParser(description="Inspect or validate targets.yaml.")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--validate", action="store_true")
    parser.add_argument("--summary", action="store_true")
    parser.add_argument("--urls", action="store_true")
    parser.add_argument("--identities", help="write identities.json to this path")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        manifest = Manifest.load(args.manifest)
    except TargetError as exc:
        print(f"[!] {exc}", file=sys.stderr)
        return 2

    out = {"summary": manifest.summary()}
    rc = 0
    if args.validate or not (args.summary or args.urls or args.identities):
        errors, warnings = manifest.validate()
        out["validation"] = {"errors": errors, "warnings": warnings}
        rc = 1 if errors else 0
    if args.urls:
        out["urls"] = manifest.urls()
    if args.identities:
        path = manifest.write_identities(args.identities)
        out["identities"] = str(path)
    if args.json:
        print(json.dumps(out, indent=2, sort_keys=True))
    else:
        if "validation" in out:
            errors = out["validation"]["errors"]
            warnings = out["validation"]["warnings"]
            print(f"[{'PASS' if not errors else 'FAIL'}] target manifest")
            for item in errors:
                print(f"  [ERROR] {item}")
            for item in warnings:
                print(f"  [WARN]  {item}")
        if args.urls:
            for url in out["urls"]:
                print(url)
        if args.identities:
            print(f"[ok] wrote {out['identities']}")
    return rc


if __name__ == "__main__":
    sys.exit(_main())
