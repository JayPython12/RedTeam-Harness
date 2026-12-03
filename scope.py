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
import ipaddress
import json
import sys
import threading
import time
import contextlib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from datetime import datetime, timezone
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
        description="Check URLs against an engagement scope before scanning.")
    parser.add_argument("--scope", required=True, help="scope YAML/JSON file")
    parser.add_argument("--check", nargs="+", required=True,
                        help="one or more URLs or hosts to evaluate")
    parser.add_argument("--json", action="store_true", help="machine-readable output")
    args = parser.parse_args(argv)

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
