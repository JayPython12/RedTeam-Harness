"""Engagement scope enforcement and a global request rate limiter.

The guard patches ``requests.Session.request`` once, so every module that uses
``requests`` (which is all of them except the raw-socket paths in desync /
websocket) is checked and throttled at a single chokepoint.

Raw-socket modules bypass this guard; their top-level targets are still checked
by the harness before dispatch, but derived raw hosts are not. Documented, not
hidden.
"""
import json
import threading
import time
import contextlib
from datetime import datetime, timezone
from urllib.parse import urlparse

try:
    import requests
except Exception:  # pragma: no cover
    requests = None


class ScopeViolation(Exception):
    """Raised when a request host is outside the engagement scope."""


BLOCKED = []          # list[(method, url)] of blocked attempts
_STATE = {"scope": None, "limiter": None}
_PATCHED = False


def _host(url):
    if "://" not in url:
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def _match(host, pattern):
    pattern = str(pattern).strip().lower()
    if not pattern:
        return False
    if pattern.startswith("*."):
        base = pattern[2:]
        return host == base or host.endswith("." + base)
    return host == pattern


def _parse_ts(value):
    value = value.strip()
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    return datetime.fromisoformat(value)


class Scope:
    def __init__(self, engagement="", in_scope=(), exclude=(), window=None,
                 contacts=None):
        self.engagement = engagement
        self.in_scope = [str(p) for p in (in_scope or [])]
        self.exclude = [str(p) for p in (exclude or [])]
        self.window = window
        self.contacts = contacts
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
        )

    def permits_host(self, host):
        host = (host or "").lower()
        if not host:
            return False
        if any(_match(host, p) for p in self.exclude):
            return False
        return any(_match(host, p) for p in self.in_scope)

    def permits_url(self, url):
        return self.permits_host(_host(url))

    def in_window(self, now=None):
        if self._start is None:
            return True
        now = now or datetime.now(timezone.utc)
        return self._start <= now <= self._end

    def summary(self):
        return (f"engagement={self.engagement or '(unnamed)'} "
                f"in_scope={self.in_scope} exclude={self.exclude or '(none)'} "
                f"window={self.window or '(unbounded)'}")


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
        raise ScopeViolation(f"out of scope: {_host(url)} ({url})")
    limiter = _STATE["limiter"]
    if limiter is not None:
        limiter.wait()
    return self._original_request(method, url, *args, **kwargs)


def install_guard(scope, limiter=None):
    """Install (or reconfigure) the global guard. Idempotent."""
    global _PATCHED
    _STATE["scope"] = scope
    _STATE["limiter"] = limiter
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
