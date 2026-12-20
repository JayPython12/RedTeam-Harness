"""Engagement scope enforcement, egress containment, and a global rate limiter.

The guard patches ``requests.Session.request`` and the Python socket layer
(``getaddrinfo``, ``connect``, ``connect_ex``), so raw-socket modules, DNS
lookups, and browser/HTTP clients that resolve through the standard library are
checked at a single chokepoint.  Raw IP literals are checked directly; hostnames
are checked before resolution and their resolved addresses are filtered again.

Browser and subprocess helpers are provided separately; see
``guard_playwright_context`` and ``guarded_subprocess_run``.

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

Private, loopback, link-local, and reserved addresses are denied unless the
host is explicitly listed as an IP literal in ``in_scope`` or the scope sets
``allow_private: true`` (intended for local labs only).  This blocks the usual
DNS-rebinding/private-IP bypass without breaking explicit ``127.0.0.1`` labs.

Open assessments explicitly opt out of the host allowlist with ``mode: open``
(or ``unscoped: true``) in the scope YAML, or with ``--unscoped`` on the CLI.
In open mode every host and private address is permitted except optional
``exclude`` rules, while the window, rate limit, stop file, budget, audit log,
headers and risk gates still apply.  Scoped mode remains the default.
"""
import argparse
import hashlib
import ipaddress
import json
import socket
import sys
import threading
import time
import contextlib
from dataclasses import dataclass
from fnmatch import fnmatchcase
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse

try:
    import requests
except Exception:  # pragma: no cover
    requests = None


class ScopeViolation(Exception):
    """Raised when a request host is outside the engagement scope."""


BLOCKED = []          # list[(method, target)] of blocked attempts
_STATE = {
    "scope": None,
    "limiter": None,
    "headers": None,
    "scoped_headers": [],
    "coverage": None,
    "trace": False,
    "event_sink": None,
    "stop_check": None,
    "request_hook": None,
    "allowed_ips": set(),
    "har_path": None,
    "har_entries": [],
    "har_lock": threading.Lock(),
}
_PATCHED = False
_PATCHED_SEND = False
_EGRESS_PATCHED = False
_ORIG_GETADDRINFO = socket.getaddrinfo
_ORIG_CONNECT = socket.socket.connect
_ORIG_CONNECT_EX = socket.socket.connect_ex
_ORIG_SENDTO = getattr(socket.socket, "sendto", None)
_ORIG_SENDMSG = getattr(socket.socket, "sendmsg", None)


def _host(url):
    if "://" not in url:
        url = "http://" + url
    return (urlparse(url).hostname or "").lower()


def _origin_parts(url):
    if "://" not in url:
        url = "http://" + url
    parsed = urlparse(url)
    scheme = (parsed.scheme or "https").lower()
    return (scheme, (parsed.hostname or "").lower(),
            parsed.port or (443 if scheme == "https" else 80))


def _same_origin(url, origin):
    try:
        return _origin_parts(url) == tuple(origin)
    except (TypeError, ValueError):
        return False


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
                 contacts=None, headers=None, max_rps=None, assessment=None,
                 allow_private=False, unscoped=False):
        self.engagement = engagement
        self.unscoped = bool(unscoped)
        self.in_scope = [str(p) for p in (in_scope or [])]
        if self.unscoped and self.in_scope:
            raise ValueError(
                "unscoped scope cannot define in_scope; use exclude to carve "
                "out hosts or omit in_scope")
        self.exclude = [str(p) for p in (exclude or [])]
        self.window = window
        self.contacts = contacts
        self.headers = dict(headers or {})
        self.max_rps = float(max_rps) if max_rps else None
        self.assessment = dict(assessment or {})
        # Explicit opt-in for local labs; otherwise private/loopback addresses
        # are only allowed when they appear as IP literals in in_scope.
        # Open mode permits private addresses and arbitrary hosts by design.
        self.allow_private = bool(allow_private)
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
    def open(cls, engagement="unscoped", **kwargs):
        """Create an explicit open/unscoped assessment scope."""
        return cls(engagement=engagement, unscoped=True, **kwargs)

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
        allow_private = data.get("allow_private", False)
        if isinstance(allow_private, str):
            allow_private = allow_private.strip().lower() in ("1", "true", "yes", "on")
        raw_unscoped = data.get("unscoped", data.get("unrestricted", data.get("open", False)))
        if isinstance(raw_unscoped, str):
            raw_unscoped = raw_unscoped.strip().lower() in ("1", "true", "yes", "on")
        unscoped = bool(raw_unscoped)
        mode = str(data.get("mode") or "").strip().lower()
        if mode in ("open", "unscoped", "unrestricted"):
            unscoped = True
        elif mode in ("scoped", "enforced", "restricted"):
            if unscoped:
                raise ValueError("scope mode 'scoped' conflicts with unscoped: true")
        elif mode:
            raise ValueError(
                f"unknown scope mode {mode!r}; use 'scoped' or 'open'")
        return cls(
            engagement=data.get("engagement", ""),
            in_scope=data.get("in_scope", []),
            exclude=data.get("exclude", []),
            window=data.get("window"),
            contacts=data.get("contacts"),
            headers=data.get("headers"),
            max_rps=data.get("max_rps"),
            assessment=data.get("assessment"),
            allow_private=allow_private,
            unscoped=unscoped,
        )

    def _host_excluded(self, host):
        host = (host or "").lower()
        # Only a whole-host exclusion (no scheme/port/path narrowing) can deny
        # host-level membership. A path- or port-scoped exclude still leaves
        # other paths/ports on that host in scope.
        return any(r._host_match(host) and not r.path and r.port is None
                   and r.scheme is None for r in self._excludes)

    def permits_host(self, host):
        """Host-level membership (ignores scheme/port/path)."""
        host = (host or "").lower()
        if not host:
            return False
        if self._host_excluded(host):
            return False
        if self.unscoped:
            return True
        return any(r._host_match(host) for r in self._includes)

    def permits_ip(self, ip, host=None):
        """Return True if an address may be connected to.

        Public addresses are allowed when their host is in scope. Private,
        loopback, link-local, reserved, multicast, and unspecified addresses
        are denied unless ``allow_private`` is set or the host is an explicit
        IP literal in scope (the normal local-lab pattern).
        """
        try:
            addr = ipaddress.ip_address(str(ip).strip("[]"))
        except ValueError:
            return False
        for rule in self._excludes:
            if rule.network is not None and addr in rule.network:
                return False
        if self.unscoped:
            if host is not None:
                host = str(host).strip("[]").lower()
                try:
                    ipaddress.ip_address(host)
                except ValueError:
                    if host and self._host_excluded(host):
                        return False
            return True
        for rule in self._includes:
            if rule.network is not None and addr in rule.network:
                return True
        if host is None:
            return self.allow_private or addr.is_global
        host = str(host).strip("[]").lower()
        if not self.permits_host(host):
            return False
        try:
            host_addr = ipaddress.ip_address(host)
        except ValueError:
            host_addr = None
        if host_addr is not None and host_addr == addr:
            # The host itself was explicitly listed as an IP literal in scope.
            return True
        return self.allow_private or addr.is_global

    def permits_url(self, url):
        return self.explain(url)[0]

    def explain(self, url):
        """Return (allowed, reason) for a URL, naming the rule that decided it."""
        if not self.in_window():
            return False, "outside engagement window"
        if "://" not in url:
            url = "http://" + url
        parsed = urlparse(url)
        if not parsed.hostname:
            return False, "URL has no host"
        for rule in self._excludes:
            if rule.matches(parsed):
                return False, f"excluded by {rule.raw}"
        if self.unscoped:
            return True, "unscoped mode (no host allowlist)"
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
        mode = "unscoped" if self.unscoped else "scoped"
        in_scope = "(open)" if self.unscoped else self.in_scope
        return (f"engagement={self.engagement or '(unnamed)'} "
                f"mode={mode} "
                f"in_scope={in_scope} exclude={self.exclude or '(none)'} "
                f"window={self.window or '(unbounded)'} "
                f"headers={hdrs} max_rps={self.max_rps or '(cli)'} "
                f"allow_private={self.allow_private} "
                f"assessment={self.assessment.get('type', '(unspecified)')}")


def resolve_scope(scope_path=None, unscoped=False, engagement="unscoped"):
    """Load a scope file or create an explicit open scope for CLI helpers."""
    if scope_path and unscoped:
        raise ValueError("use either --scope FILE or --unscoped, not both")
    if scope_path:
        return Scope.load(scope_path)
    if unscoped:
        return Scope.open(engagement=engagement)
    raise ValueError(
        "scope required: pass --scope FILE, or --unscoped for an explicit "
        "open assessment")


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
        "mode": "unscoped" if sc.unscoped else "scoped",
        "unscoped": sc.unscoped,
        "in_scope": sc.in_scope,
        "exclude": sc.exclude,
        "window": sc.window,
        "allow_private": sc.allow_private,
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


def set_event_sink(sink):
    """Install a callable that receives scope/stop/budget events (e.g. audit)."""
    _STATE["event_sink"] = sink


def set_stop_checker(checker):
    """Install a callable invoked before DNS/connect/request actions.

    It should raise to abort (mission stop file, operator kill switch, etc.).
    """
    _STATE["stop_check"] = checker


def set_request_hook(hook):
    """Install a callable invoked before each network action (budget counter)."""
    _STATE["request_hook"] = hook


def _emit(event):
    sink = _STATE.get("event_sink")
    if sink is None:
        return
    try:
        sink(dict(event))
    except Exception:  # pragma: no cover - auditing must never break traffic
        pass


def _block(method, target, reason, **extra):
    BLOCKED.append((method, str(target)))
    metadata = {"reason": str(reason)[:500]}
    metadata.update(extra)
    _emit({
        "action": "scope_denied",
        "tool": "scope",
        "target": str(target),
        "method": method,
        "risk": "read",
        "scope_decision": "denied",
        "status": "blocked",
        "metadata": metadata,
    })


def _check_stop():
    checker = _STATE.get("stop_check")
    if checker is None:
        return
    try:
        checker()
    except Exception as exc:
        _emit({
            "action": "stop",
            "tool": "mission",
            "status": "aborted",
            "error": str(exc)[:500],
        })
        raise


def _tick():
    hook = _STATE.get("request_hook")
    if hook is None:
        return
    try:
        hook()
    except Exception as exc:
        _emit({
            "action": "budget",
            "tool": "mission",
            "status": "aborted",
            "error": str(exc)[:500],
        })
        raise


def _is_ip_literal(value):
    try:
        ipaddress.ip_address(str(value).strip("[]"))
        return True
    except ValueError:
        return False


def _address_allowed(address, scope):
    if not isinstance(address, tuple) or len(address) < 2:
        return True  # AF_UNIX or other non-IP target
    host = address[0]
    if isinstance(host, bytes):
        host = host.decode(errors="replace")
    host = str(host).strip("[]")
    if host in _STATE.get("allowed_ips", set()):
        return True
    if _is_ip_literal(host):
        return scope.permits_ip(host, host=host)
    return scope.permits_host(host)


def _guarded_getaddrinfo(host, port, *args, **kwargs):
    _tick()
    _check_stop()
    scope = _STATE.get("scope")
    if scope is None:
        return _ORIG_GETADDRINFO(host, port, *args, **kwargs)
    if host is None or host == "" or host == b"":
        # Wildcard bind lookups (AI_PASSIVE) are not client egress.
        return _ORIG_GETADDRINFO(host, port, *args, **kwargs)
    name = host.decode(errors="replace") if isinstance(host, bytes) else str(host)
    if not scope.permits_host(name):
        _block("DNS", name, "host not in scope")
        raise ScopeViolation(f"out of scope DNS lookup: {name}")
    infos = _ORIG_GETADDRINFO(host, port, *args, **kwargs)
    allowed = []
    for info in infos:
        try:
            ip = info[4][0]
        except (IndexError, TypeError):
            continue
        if scope.permits_ip(ip, host=name):
            allowed.append(info)
    if not allowed:
        _block("DNS", name, "resolved address is private or excluded")
        raise ScopeViolation(
            f"out of scope DNS result: {name} resolved only to disallowed addresses")
    _STATE.setdefault("allowed_ips", set()).update(info[4][0] for info in allowed)
    return allowed


def _guarded_connect(self, address):
    _tick()
    _check_stop()
    scope = _STATE.get("scope")
    if scope is not None and not _address_allowed(address, scope):
        target = f"{address[0]}:{address[1]}" if isinstance(address, tuple) else str(address)
        _block("CONNECT", target, "address not permitted")
        raise ScopeViolation(f"out of scope connect: {target}")
    if scope is not None and isinstance(address, tuple) and len(address) >= 2:
        host = address[0]
        if isinstance(host, bytes):
            host = host.decode(errors="replace")
        if not _is_ip_literal(host):
            # Force a guarded resolution before handing the hostname to the
            # C-level resolver; create_connection already does this, but direct
            # socket.connect(hostname, port) callers otherwise bypass the filter.
            _guarded_getaddrinfo(host, address[1], 0, socket.SOCK_STREAM)
    return _ORIG_CONNECT(self, address)


def _guarded_connect_ex(self, address):
    _tick()
    _check_stop()
    scope = _STATE.get("scope")
    if scope is not None and not _address_allowed(address, scope):
        target = f"{address[0]}:{address[1]}" if isinstance(address, tuple) else str(address)
        _block("CONNECT", target, "address not permitted")
        raise ScopeViolation(f"out of scope connect_ex: {target}")
    if scope is not None and isinstance(address, tuple) and len(address) >= 2:
        host = address[0]
        if isinstance(host, bytes):
            host = host.decode(errors="replace")
        if not _is_ip_literal(host):
            _guarded_getaddrinfo(host, address[1], 0, socket.SOCK_STREAM)
    return _ORIG_CONNECT_EX(self, address)


def _guarded_sendto(self, data, *args, **kwargs):
    _tick()
    _check_stop()
    # sendto(data, address) or sendto(data, flags, address)
    address = kwargs.get("address")
    if address is None and args:
        address = args[-1]
    scope = _STATE.get("scope")
    if scope is not None and isinstance(address, tuple):
        if not _address_allowed(address, scope):
            target = f"{address[0]}:{address[1]}"
            _block("SENDTO", target, "UDP target not permitted")
            raise ScopeViolation(f"out of scope sendto: {target}")
    return _ORIG_SENDTO(self, data, *args, **kwargs)


def _guarded_sendmsg(self, buffers, *args, **kwargs):
    _tick()
    _check_stop()
    address = kwargs.get("address")
    if address is None and len(args) >= 3:
        address = args[2]
    scope = _STATE.get("scope")
    if scope is not None and isinstance(address, tuple):
        if not _address_allowed(address, scope):
            target = f"{address[0]}:{address[1]}"
            _block("SENDMSG", target, "UDP/ancillary target not permitted")
            raise ScopeViolation(f"out of scope sendmsg: {target}")
    return _ORIG_SENDMSG(self, buffers, *args, **kwargs)


def _install_egress_guard():
    global _EGRESS_PATCHED
    if _EGRESS_PATCHED:
        return
    socket.getaddrinfo = _guarded_getaddrinfo
    socket.socket.connect = _guarded_connect
    socket.socket.connect_ex = _guarded_connect_ex
    if _ORIG_SENDTO is not None:
        socket.socket.sendto = _guarded_sendto
    if _ORIG_SENDMSG is not None:
        socket.socket.sendmsg = _guarded_sendmsg
    _EGRESS_PATCHED = True


def _uninstall_egress_guard():
    global _EGRESS_PATCHED
    if not _EGRESS_PATCHED:
        return
    socket.getaddrinfo = _ORIG_GETADDRINFO
    socket.socket.connect = _ORIG_CONNECT
    socket.socket.connect_ex = _ORIG_CONNECT_EX
    if _ORIG_SENDTO is not None:
        socket.socket.sendto = _ORIG_SENDTO
    if _ORIG_SENDMSG is not None:
        socket.socket.sendmsg = _ORIG_SENDMSG
    _EGRESS_PATCHED = False


def guard_playwright_context(context, scope=None):
    """Route every Playwright request through the scope check (sync API)."""
    scope = scope or _STATE.get("scope")
    if scope is None:
        return context

    def _handler(route, request):
        _tick()
        _check_stop()
        url = request.url
        if url.startswith(("data:", "blob:", "about:", "chrome:")) or scope.permits_url(url):
            route.continue_()
        else:
            _block("BROWSER", url, "browser request not in scope")
            route.abort()

    context.route("**/*", _handler)
    return context


def guard_playwright_context_async(context, scope=None):
    """Async variant for ``async_playwright`` contexts."""
    scope = scope or _STATE.get("scope")
    if scope is None:
        return context

    async def _handler(route, request):
        _tick()
        _check_stop()
        url = request.url
        if url.startswith(("data:", "blob:", "about:", "chrome:")) or scope.permits_url(url):
            await route.continue_()
        else:
            _block("BROWSER", url, "browser request not in scope")
            await route.abort()

    context.route("**/*", _handler)
    return context


def check_url(url):
    """Validate one URL for browser/subprocess integrations.

    Returns True when allowed (or no scope is installed).  Emits an audit event
    and returns False for an out-of-scope URL.  Raises if a stop/budget hook
    aborts.
    """
    _tick()
    _check_stop()
    text = str(url or "")
    if text.startswith(("data:", "blob:", "about:", "chrome:")):
        return True
    scope = _STATE.get("scope")
    if scope is None:
        return True
    if scope.permits_url(text):
        return True
    _, reason = scope.explain(text)
    _block("BROWSER", text, reason)
    return False


def guarded_subprocess_run(cmd, scope=None, targets=None, **kwargs):
    """Run a subprocess after validating declared or argument-visible targets.

    ``targets`` is the reliable interface for external binaries whose network
    traffic the Python socket guard cannot see. Pass every host/URL the command
    is authorized to touch; the helper refuses to launch otherwise. When
    ``targets`` is omitted it falls back to checking URL/host-like arguments,
    which is best-effort only.
    """
    import shlex
    import subprocess
    _tick()
    _check_stop()
    scope = scope or _STATE.get("scope")
    if scope is not None:
        if isinstance(targets, str):
            targets = [targets]
        if targets is not None:
            for target in targets:
                text = str(target or "").strip()
                if not text:
                    continue
                if "://" in text:
                    allowed = scope.permits_url(text)
                else:
                    parsed = urlparse("//" + text)
                    host = parsed.hostname or text
                    allowed = scope.permits_host(host)
                if not allowed:
                    _block("SUBPROCESS", text, "declared subprocess target not in scope")
                    raise ScopeViolation(f"out of scope subprocess target: {text}")
        else:
            args = shlex.split(cmd) if isinstance(cmd, str) else cmd
            for arg in args or []:
                text = str(arg)
                if "://" in text:
                    if not scope.permits_url(text):
                        _block("SUBPROCESS", text, "subprocess URL not in scope")
                        raise ScopeViolation(f"out of scope subprocess target: {text}")
                    continue
                candidate = text.strip()
                if candidate and " " not in candidate and (
                        _is_ip_literal(candidate)
                        or candidate.startswith("*.")
                        or "." in candidate and ":" not in candidate):
                    host = candidate.split("/", 1)[0].split(":", 1)[0]
                    if host and not scope.permits_host(host) and not host.startswith("-"):
                        _block("SUBPROCESS", candidate, "subprocess host not in scope")
                        raise ScopeViolation(f"out of scope subprocess target: {candidate}")
    return subprocess.run(cmd, **kwargs)


def _guarded_request(self, method, url, *args, **kwargs):
    _tick()
    _check_stop()
    scope = _STATE["scope"]
    if scope is not None and not scope.permits_url(url):
        allowed, reason = scope.explain(url)
        _block(method, url, reason)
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
    scoped = _STATE.get("scoped_headers") or []
    if scoped:
        if requests is not None and hasattr(requests, "structures"):
            headers = requests.structures.CaseInsensitiveDict(
                kwargs.get("headers") or {})
        else:  # pragma: no cover
            headers = dict(kwargs.get("headers") or {})
        for entry in scoped:
            if not _same_origin(url, entry.get("origin")):
                continue
            for name, value in (entry.get("headers") or {}).items():
                headers.setdefault(name, str(value))  # explicit caller wins
        kwargs["headers"] = headers
    return self._original_request(method, url, *args, **kwargs)


def _guarded_send(self, request, **kwargs):
    """Scope-check every hop and strip origin-bound headers on redirects."""
    _tick()
    _check_stop()
    scope = _STATE["scope"]
    if scope is not None and not scope.permits_url(request.url):
        allowed, reason = scope.explain(request.url)
        _block(request.method, request.url, reason)
        raise ScopeViolation(
            f"redirect out of scope: {_host(request.url)} ({request.url}) — {reason}")
    for entry in _STATE.get("scoped_headers") or []:
        if _same_origin(request.url, entry.get("origin")):
            continue
        for name in entry.get("names") or ():
            for header in list(request.headers):
                if str(header).lower() == name:
                    request.headers.pop(header, None)
    stream = bool(kwargs.get("stream"))
    started = datetime.now(timezone.utc)
    t0 = time.monotonic()
    response = self._original_send(request, **kwargs)
    if _STATE.get("har_path"):
        _har_record(request, response, started, t0, stream)
    if _STATE.get("trace"):
        parsed = urlparse(request.url)
        target = f"{parsed.scheme}://{parsed.netloc}{parsed.path or '/'}"
        if parsed.query:
            names = sorted({name for name, _ in parse_qsl(
                parsed.query, keep_blank_values=True)})
            target += "?" + ",".join(names)
        print(f"[TRACE] {request.method} {target} -> {response.status_code}",
              flush=True)
    return response


def set_trace(enabled):
    """Print one line per HTTP hop (method, path, query names, status)."""
    _STATE["trace"] = bool(enabled)


_HAR_MAX_BODY = 64 * 1024


def set_har(path):
    """Enable redacted HAR capture for the next scan (disable with None)."""
    _STATE["har_path"] = str(path) if path else None
    with _STATE["har_lock"]:
        _STATE["har_entries"] = []


def _har_record(request, response, started, t0, stream):
    import redact
    safe_url = redact.redact_url(request.url)
    parsed = urlparse(safe_url)
    query = [{"name": k, "value": v}
             for k, v in parse_qsl(parsed.query, keep_blank_values=True)]
    request_headers = [{"name": k, "value": str(v)}
                       for k, v in redact.redact_headers(
                           dict(request.headers)).items()]
    body = request.body or b""
    if isinstance(body, bytes):
        body = body.decode("utf-8", "replace")
    body = redact.redact_body(body)
    request_obj = {
        "method": request.method,
        "url": safe_url,
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "headers": request_headers,
        "queryString": query,
        "headersSize": -1,
        "bodySize": len(body),
    }
    if body:
        request_obj["postData"] = {
            "mimeType": request.headers.get("Content-Type", ""),
            "text": body[:_HAR_MAX_BODY],
        }
    content = b""
    if not stream:
        try:
            content = response.content or b""
        except Exception:  # noqa: BLE001
            content = b""
    text = ""
    if content:
        text = redact.redact_text(
            content[:_HAR_MAX_BODY].decode("utf-8", "replace"))
    response_obj = {
        "status": response.status_code,
        "statusText": response.reason or "",
        "httpVersion": "HTTP/1.1",
        "cookies": [],
        "headers": [{"name": k, "value": str(v)}
                    for k, v in redact.redact_headers(
                        dict(response.headers)).items()],
        "content": {
            "size": len(content),
            "mimeType": response.headers.get("Content-Type", ""),
            "text": text,
        },
        "redirectURL": response.headers.get("Location", ""),
        "headersSize": -1,
        "bodySize": len(content),
    }
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    entry = {
        "startedDateTime": started.isoformat(),
        "time": elapsed_ms,
        "request": request_obj,
        "response": response_obj,
        "cache": {},
        "timings": {"send": 0, "wait": elapsed_ms, "receive": 0},
        "serverIPAddress": "",
    }
    with _STATE["har_lock"]:
        _STATE["har_entries"].append(entry)


def write_har(path=None):
    """Write captured exchanges as HAR 1.2. Returns the entry count."""
    path = path or _STATE.get("har_path")
    if not path:
        return 0
    with _STATE["har_lock"]:
        entries = list(_STATE["har_entries"])
    document = {"log": {
        "version": "1.2",
        "creator": {"name": "RedTeam-Harness", "version": "1.0"},
        "entries": entries,
    }}
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(json.dumps(document, indent=1))
    return len(entries)


def current_scope():
    """Return the scope installed for this process, if any."""
    return _STATE.get("scope")


def install_guard(scope, limiter=None, headers=None, coverage=None,
                  scoped_headers=None):
    """Install (or reconfigure) the request, DNS, and socket guards. Idempotent."""
    global _PATCHED, _PATCHED_SEND
    _STATE["scope"] = scope
    _STATE["limiter"] = limiter
    if headers is None and scope is not None:
        headers = scope.headers
    _STATE["headers"] = dict(headers or {})
    _STATE["scoped_headers"] = list(scoped_headers or [])
    _STATE["coverage"] = coverage
    _STATE["allowed_ips"] = set()
    if not _PATCHED and requests is not None:
        requests.Session._original_request = requests.Session.request
        requests.Session.request = _guarded_request
        _PATCHED = True
    if not _PATCHED_SEND and requests is not None:
        requests.Session._original_send = requests.Session.send
        requests.Session.send = _guarded_send
        _PATCHED_SEND = True
    if scope is not None:
        _install_egress_guard()
    else:
        _uninstall_egress_guard()


def uninstall_guard():
    global _PATCHED, _PATCHED_SEND
    if _PATCHED and requests is not None:
        requests.Session.request = requests.Session._original_request
        _PATCHED = False
    if _PATCHED_SEND and requests is not None:
        requests.Session.send = requests.Session._original_send
        _PATCHED_SEND = False
    _uninstall_egress_guard()
    _STATE["scope"] = None
    _STATE["limiter"] = None
    _STATE["headers"] = None
    _STATE["scoped_headers"] = []
    _STATE["coverage"] = None
    _STATE["event_sink"] = None
    _STATE["stop_check"] = None
    _STATE["request_hook"] = None
    _STATE["allowed_ips"] = set()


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
