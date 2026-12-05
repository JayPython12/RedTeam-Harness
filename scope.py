"""Engagement scope enforcement and a global request rate limiter.

The guard patches ``requests.Session.request`` once, so every module that uses
``requests`` (which is all of them except the raw-socket paths in desync /
websocket) is checked and throttled at a single chokepoint.

Raw-socket modules bypass this guard; their top-level targets are still checked
by the harness before dispatch, and race_engine re-checks the host before
opening a socket.

Scope entries may be any of:

    example.com                     exact host, any scheme/port/path
    *.example.com                   apex + subdomains
    10.0.0.0/8                      CIDR range (IPv4 or IPv6)
    example.com:8443                host + port
    https://example.com             host + scheme
    example.com/api/*               host + path glob (fnmatch)
    https://example.com:8443/api/*  all of the above

Exclusions use the same syntax and always win. Use ``permits_url`` for a
precise decision and ``explain`` for the human-readable reason.

A scope file may also bind program-wide request headers and a default rate:

    headers:
      X-Bugcrowd-Username: handle@bugcrowdninja.com
    max_rps: 5

The harness applies both automatically; headers are only added to requests
that already passed the scope check.
"""
import argparse
import hashlib
import ipaddress
import json
import sys
import threading
import time
import contextlib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

try:
    import requests
except Exception:  # pragma: no cover
    requests = None


class ScopeViolation(Exception):
    """Raised when a request host is outside the engagement scope."""


BLOCKED = []          # list[(method, url)] of blocked attempts
_STATE = {"scope": None, "limiter": None, "headers": None, "coverage": None}
_PATCHED = False


def _host(url):
    if "://" not in url:
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def _parse_ts(value):
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    ts = datetime.fromisoformat(value)
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)
    return ts


@dataclass
class Rule:
    raw: str
    scheme: str = None
    host: str = None
    port: int = None
    path: str = None
    network: object = None

    def _host_match(self, host):
        if self.network is not None:
            try:
                return ipaddress.ip_address(host) in self.network
            except ValueError:
                return False
        if not self.host:
            return False
        if self.host.startswith("*."):
            base = self.host[2:]
            return host == base or host.endswith("." + base)
        return host == self.host

    def matches(self, parsed):
        host = (parsed.hostname or "").lower()
        if not self._host_match(host):
            return False
        if self.scheme and (parsed.scheme or "").lower() != self.scheme:
            return False
        if self.port is not None:
            effective = parsed.port
            if effective is None:
                effective = 443 if (parsed.scheme or "").lower() == "https" else 80
            if effective != self.port:
                return False
        if self.path:
            if not fnmatchcase(parsed.path or "/", self.path):
                return False
        return True


def _parse_rule(raw):
    text = str(raw).strip()
    if not text:
        return None
    lowered = text.lower()

    if "://" in text:
        parsed = urlparse(text)
        path = parsed.path or None
        return Rule(text, (parsed.scheme or "").lower(),
                    (parsed.hostname or "").lower(), parsed.port, path)

    if "/" in text:
        try:
            return Rule(text, network=ipaddress.ip_network(lowered, strict=False))
        except ValueError:
            pass  # not a CIDR; fall through to host/path form

    hostpart, sep, rest = text.partition("/")
    path = ("/" + rest) if sep else None
    port = None
    if hostpart.count(":") == 1:
        maybe_host, maybe_port = hostpart.rsplit(":", 1)
        if maybe_port.isdigit():
            hostpart, port = maybe_host, int(maybe_port)
    return Rule(text, host=hostpart.lower(), port=port, path=path)


class Scope:
    def __init__(self, engagement="", in_scope=(), exclude=(), window=None,
                 contacts=None, headers=None, max_rps=None, assessment=None):
        self.engagement = engagement
        self.in_scope = [str(p) for p in (in_scope or [])]
        self.exclude = [str(p) for p in (exclude or [])]
        self.window = window
        self.contacts = contacts
        self.headers = dict(headers or {})
        self.max_rps = float(max_rps) if max_rps else None
        self.assessment = dict(assessment or {})
        self._includes = [r for r in (_parse_rule(p) for p in self.in_scope) if r]
        self._excludes = [r for r in (_parse_rule(p) for p in self.exclude) if r]
        self._start = self._end = None
        if window:
            start_s, sep, end_s = str(window).partition("/")
            if not sep:
                raise ValueError("scope.window must be 'START/END' ISO-8601")
            self._start = _parse_ts(start_s)
            self._end = _parse_ts(end_s)

    @classmethod
    def load(cls, path):
        path = str(path)
        with open(path) as fh:
            text = fh.read()
        if path.endswith((".yaml", ".yml")):
            import yaml
            data = yaml.safe_load(text) or {}
        else:
            data = json.loads(text)
        return cls(
            engagement=data.get("engagement", ""),
            in_scope=data.get("in_scope", []),
            exclude=data.get("exclude", []),
            window=data.get("window"),
            contacts=data.get("contacts"),
            headers=data.get("headers"),
            max_rps=data.get("max_rps"),
            assessment=data.get("assessment"),
        )

    def permits_host(self, host):
        """Host-level membership (ignores scheme/port/path)."""
        host = (host or "").lower()
        if not host:
            return False
        # Only a whole-host exclusion (no scheme/port/path narrowing) can deny
        # host-level membership. A path- or port-scoped exclude still leaves
        # other paths/ports on that host in scope.
        if any(r._host_match(host) and not r.path and r.port is None
               and r.scheme is None for r in self._excludes):
            return False
        return any(r._host_match(host) for r in self._includes)

    def permits_url(self, url):
        return self.explain(url)[0]

    def explain(self, url):
        """Return (allowed, reason) for a URL, naming the rule that decided it."""
        if not self.in_window():
            return False, "outside engagement window"
        if "://" not in url:
            url = "http://" + url
        parsed = urlparse(url)
        for rule in self._excludes:
            if rule.matches(parsed):
                return False, f"excluded by {rule.raw}"
        for rule in self._includes:
            if rule.matches(parsed):
                return True, f"matched {rule.raw}"
        return False, "no in-scope rule matched"

    def in_window(self, now=None):
        if self._start is None:
            return True
        now = now or datetime.now(timezone.utc)
        return self._start <= now <= self._end

    def summary(self):
        hdrs = ",".join(sorted(self.headers)) or "(none)"
        return (f"engagement={self.engagement or '(unnamed)'} "
                f"in_scope={self.in_scope} exclude={self.exclude or '(none)'} "
                f"window={self.window or '(unbounded)'} "
                f"headers={hdrs} max_rps={self.max_rps or '(cli)'} "
                f"assessment={self.assessment.get('type', '(unspecified)')}")


def _sha256_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def lock_path_for(scope_path, lock_path=None):
    """Return the lock path; default is <scope file>.lock."""
    return Path(lock_path) if lock_path else Path(str(scope_path) + ".lock")


def create_lock(scope_path, lock_path=None):
    """Write a JSON lock binding the scope file bytes to its SHA-256."""
    sc = Scope.load(scope_path)
    path = lock_path_for(scope_path, lock_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "scope": str(scope_path),
        "sha256": _sha256_file(scope_path),
        "engagement": sc.engagement,
        "in_scope": sc.in_scope,
        "exclude": sc.exclude,
        "window": sc.window,
        "assessment": sc.assessment,
        "locked_at": datetime.now(timezone.utc).isoformat(),
    }
    path.write_text(json.dumps(payload, indent=2) + "\n")
    try:
        path.chmod(0o600)
    except OSError:
        pass
    return path, payload


def verify_lock(scope_path, lock_path=None):
    """Return (ok, reason) for a scope file against its lock."""
    path = lock_path_for(scope_path, lock_path)
    if not path.is_file():
        return False, f"scope lock missing: {path}"
    try:
        data = json.loads(path.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        return False, f"scope lock unreadable: {exc}"
    if not isinstance(data, dict) or not data.get("sha256"):
        return False, f"scope lock invalid: {path}"
    actual = _sha256_file(scope_path)
    if data["sha256"] != actual:
        return False, ("scope file changed since lock; create a new lock or "
                       "run scope.py --amend after operator confirmation")
    return True, "scope lock verified"


def require_lock(scope_path, lock_path=None):
    """Raise ScopeViolation unless the scope file matches its lock."""
    ok, reason = verify_lock(scope_path, lock_path)
    if not ok:
        raise ScopeViolation(reason)
    return reason


def amend_lock(scope_path, lock_path=None, reason=""):
    """Record an operator-confirmed amendment, then re-lock the scope."""
    reason = str(reason or "").strip()
    if not reason:
        raise ValueError("amendment reason is required")
    path = lock_path_for(scope_path, lock_path)
    old = {}
    if path.is_file():
        try:
            old = json.loads(path.read_text())
        except (OSError, json.JSONDecodeError):
            old = {}
    record = {
        "at": datetime.now(timezone.utc).isoformat(),
        "scope": str(scope_path),
        "reason": reason[:1000],
        "old_sha256": old.get("sha256"),
        "new_sha256": _sha256_file(scope_path),
    }
    log_path = Path(str(scope_path) + ".amendments.jsonl")
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "a") as fh:
        fh.write(json.dumps(record, sort_keys=True) + "\n")
    create_lock(scope_path, lock_path)
    return record


class RateLimiter:
    """Global token bucket: spaces requests at `rps` per second."""

    def __init__(self, rps):
        self.interval = (1.0 / float(rps)) if rps and float(rps) > 0 else 0.0
        self._lock = threading.Lock()
        self._next = time.monotonic()

    def wait(self):
        if self.interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            delay = max(0.0, self._next - now)
            self._next = max(now, self._next) + self.interval
        if delay > 0:
            time.sleep(delay)


def _guarded_request(self, method, url, *args, **kwargs):
    scope = _STATE["scope"]
    if scope is not None and not scope.permits_url(url):
        BLOCKED.append((method, url))
        allowed, reason = scope.explain(url)
        raise ScopeViolation(f"out of scope: {_host(url)} ({url}) — {reason}")
    coverage = _STATE.get("coverage")
    if coverage is not None:
        coverage.record(method, url)
    limiter = _STATE["limiter"]
    if limiter is not None:
        limiter.wait()
    extra = _STATE.get("headers")
    if extra:
        headers = dict(kwargs.get("headers") or {})
        headers.update(extra)  # program headers win
        kwargs["headers"] = headers
    return self._original_request(method, url, *args, **kwargs)


def current_scope():
    """Return the scope installed for this process, if any."""
    return _STATE.get("scope")


def install_guard(scope, limiter=None, headers=None, coverage=None):
    """Install (or reconfigure) the global guard. Idempotent."""
    global _PATCHED
    _STATE["scope"] = scope
    _STATE["limiter"] = limiter
    if headers is None and scope is not None:
        headers = scope.headers
    _STATE["headers"] = dict(headers or {})
    _STATE["coverage"] = coverage
    if _PATCHED or requests is None:
        return
    requests.Session._original_request = requests.Session.request
    requests.Session.request = _guarded_request
    _PATCHED = True


def uninstall_guard():
    global _PATCHED
    if _PATCHED and requests is not None:
        requests.Session.request = requests.Session._original_request
        _PATCHED = False
    _STATE["scope"] = None
    _STATE["limiter"] = None
    _STATE["headers"] = None
    _STATE["coverage"] = None


def permits_host(host):
    """True if the installed scope permits this host (True when no scope)."""
    scope = _STATE.get("scope")
    return True if scope is None else scope.permits_host(host)


@contextlib.contextmanager
def burst_mode():
    """Temporarily disable the rate limiter (scope stays enforced).

    Used only for bounded concurrency bursts (race testing), where serializing
    requests would destroy the very timing the test depends on.
    """
    limiter = _STATE.get("limiter")
    _STATE["limiter"] = None
    try:
        yield
    finally:
        _STATE["limiter"] = limiter


def _main(argv=None):
    parser = argparse.ArgumentParser(
        description="Check URLs against an engagement scope, or manage its lock.")
    parser.add_argument("--scope", required=True, help="scope YAML/JSON file")
    parser.add_argument("--check", nargs="+",
                        help="one or more URLs or hosts to evaluate")
    parser.add_argument("--lock", action="store_true",
                        help="create/update <scope>.lock with the current hash")
    parser.add_argument("--verify-lock", action="store_true",
                        help="verify the scope file against its lock")
    parser.add_argument("--amend", action="store_true",
                        help="record a confirmed amendment and re-lock")
    parser.add_argument("--lock-file", help="lock path (default: <scope>.lock)")
    parser.add_argument("--reason", default="", help="amendment reason")
    parser.add_argument("--confirm", action="store_true",
                        help="required with --amend")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

    actions = [args.check is not None, args.lock, args.verify_lock, args.amend]
    if sum(bool(a) for a in actions) != 1:
        parser.error("choose exactly one of --check, --lock, --verify-lock, --amend")

    if args.lock:
        try:
            path, payload = create_lock(args.scope, args.lock_file)
        except Exception as e:  # noqa: BLE001
            print(f"cannot lock scope: {e}", file=sys.stderr)
            return 2
        print(f"[ok] locked {payload['scope']} -> {path}")
        print(f"     sha256={payload['sha256']}")
        return 0

    if args.verify_lock:
        ok, reason = verify_lock(args.scope, args.lock_file)
        print(f"[{'PASS' if ok else 'FAIL'}] {reason}")
        return 0 if ok else 1

    if args.amend:
        if not args.confirm:
            print("[!] --amend requires --confirm", file=sys.stderr)
            return 2
        try:
            record = amend_lock(args.scope, args.lock_file, args.reason)
        except ValueError as e:
            print(f"[!] {e}", file=sys.stderr)
            return 2
        print(f"[ok] amendment recorded: {record['old_sha256']} -> "
              f"{record['new_sha256']}")
        return 0

    try:
        sc = Scope.load(args.scope)
    except Exception as e:  # noqa: BLE001
        print(f"cannot load scope: {e}", file=sys.stderr)
        return 2

    results = []
    for item in args.check:
        allowed, reason = sc.explain(item)
        results.append({"url": item, "allowed": allowed, "reason": reason})

    if args.json:
        print(json.dumps({"summary": sc.summary(), "results": results}, indent=2))
    else:
        print(sc.summary())
        for r in results:
            print(f"[{'ALLOW' if r['allowed'] else 'DENY '}] {r['url']} — {r['reason']}")
    return 0 if all(r["allowed"] for r in results) else 1


if __name__ == "__main__":
    sys.exit(_main())
