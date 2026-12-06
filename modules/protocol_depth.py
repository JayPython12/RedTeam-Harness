#!/usr/bin/env python3
"""protocol_depth.py - real protocol framing probes (read-only by default).

This is the deeper companion to ``protocol_attacks.py``:

  * gRPC reflection with a correct ServerReflectionRequest (list_services is
    field 7), over real HTTP/2 via ``h2`` and over gRPC-Web via HTTP/1.1.
  * gRPC-Web response/trailer framing (binary and base64 text modes).
  * WebDAV: OPTIONS, PROPFIND, and an anonymous-vs-authenticated comparison.
    Write methods are opt-in only.
  * SMTP header injection: opt-in only, never targets a real third party.
  * HTTP/2 surface discovery without any flood or rapid-reset traffic.

No state-changing request is sent unless the caller explicitly opts in.
"""
from __future__ import annotations

import base64
import json
import socket
import ssl
import struct
import time
from typing import List, Optional
from urllib.parse import urljoin, urlparse

import requests

requests.packages.urllib3.disable_warnings()

FINDINGS = []

REFLECTION_PATHS = (
    "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo",
    "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo",
)
GRPC_PORTS = (443, 50051, 8443, 9090)
WEBDAV_PATHS = ("/", "/dav/", "/webdav/", "/files/", "/remote.php/dav/",
                "/api/dav/")
SMTP_PATHS = ("/contact", "/contact-us", "/api/contact", "/support",
              "/api/support", "/feedback", "/api/feedback", "/newsletter")


def finding(severity, title, url, detail="", evidence=""):
    out = {"module": "protocol_attacks", "severity": severity, "title": title,
           "url": url, "detail": detail, "evidence": evidence[:500]}
    FINDINGS.append(out)
    color = {"CRITICAL": "\033[1;31m", "HIGH": "\033[0;31m",
             "MEDIUM": "\033[0;33m", "LOW": "\033[0;34m"}.get(severity, "")
    print(f"{color}[{severity}]\033[0m {title}")
    print(f"   {url}")
    if evidence:
        print(f"   {evidence[:150]}")


# ─────────────────────────────────────────────────────────
# gRPC framing
# ─────────────────────────────────────────────────────────

def grpc_frame(payload: bytes) -> bytes:
    """5-byte gRPC message prefix: not compressed + uint32 length."""
    return b"\x00" + struct.pack(">I", len(payload)) + payload


def reflection_request() -> bytes:
    """ServerReflectionRequest.list_services (field 7, empty string)."""
    return grpc_frame(b"\x3a\x00")


def _pb_varint(buffer, index):
    shift = 0
    value = 0
    while index < len(buffer):
        byte = buffer[index]
        index += 1
        value |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return value, index
        shift += 7
        if shift > 63:
            break
    raise ValueError("truncated varint")


def pb_fields(buffer):
    """Yield (field_number, wire_type, value) from a protobuf message."""
    index = 0
    while index < len(buffer):
        key, index = _pb_varint(buffer, index)
        field, wire = key >> 3, key & 0x07
        if wire == 0:
            value, index = _pb_varint(buffer, index)
        elif wire == 2:
            length, index = _pb_varint(buffer, index)
            value = buffer[index:index + length]
            index += length
        elif wire == 1:
            value = buffer[index:index + 8]
            index += 8
        elif wire == 5:
            value = buffer[index:index + 4]
            index += 4
        else:
            return
        yield field, wire, value


def grpc_messages(payload):
    """Split a gRPC/gRPC-Web body into (flags, message) pairs."""
    out = []
    index = 0
    while index + 5 <= len(payload):
        flags = payload[index]
        length = int.from_bytes(payload[index + 1:index + 5], "big")
        index += 5
        out.append((flags, payload[index:index + length]))
        index += length
    return out


def grpc_service_names(message):
    names = []
    for field, wire, value in pb_fields(message):
        if field != 6 or wire != 2:  # list_services_response
            continue
        for sub_field, sub_wire, service in pb_fields(value):
            if sub_field != 1 or sub_wire != 2:  # ServiceResponse
                continue
            for name_field, name_wire, name in pb_fields(service):
                if name_field == 1 and name_wire == 2:
                    try:
                        names.append(name.decode())
                    except UnicodeDecodeError:
                        pass
    return names


def grpc_error(message):
    for field, wire, value in pb_fields(message):
        if field == 7 and wire == 2:  # error_response
            code, text = None, ""
            for sub_field, sub_wire, sub_value in pb_fields(value):
                if sub_field == 1 and sub_wire == 0:
                    code = sub_value
                elif sub_field == 2 and sub_wire == 2:
                    text = sub_value.decode(errors="replace")
            return code, text
    return None


# ─────────────────────────────────────────────────────────
# HTTP/2 client (h2) for real gRPC
# ─────────────────────────────────────────────────────────

def h2_grpc(host, port, path, body, use_tls=True, timeout=8):
    try:
        import h2.config
        import h2.connection
        import h2.events
    except ImportError:
        return None

    sock = None
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
        if use_tls:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
        authority = host if port in (80, 443) else f"{host}:{port}"
        config = h2.config.H2Configuration(client_side=True,
                                           header_encoding="utf-8")
        connection = h2.connection.H2Connection(config=config)
        connection.initiate_connection()
        sock.sendall(connection.data_to_send())
        connection.send_headers(1, [
            (":method", "POST"),
            (":scheme", "https" if use_tls else "http"),
            (":authority", authority),
            (":path", path),
            ("content-type", "application/grpc"),
            ("te", "trailers"),
            ("user-agent", "Mozilla/5.0 (Pentest; RedTeam/1.0)"),
        ])
        connection.send_data(1, body, end_stream=True)
        sock.sendall(connection.data_to_send())

        headers, trailers, data = {}, {}, b""
        deadline = time.time() + timeout
        ended = False
        while not ended and time.time() < deadline:
            chunk = sock.recv(65535)
            if not chunk:
                break
            for event in connection.receive_data(chunk):
                if isinstance(event, h2.events.ResponseReceived):
                    headers = {str(k): str(v) for k, v in event.headers}
                elif isinstance(event, h2.events.DataReceived):
                    data += event.data
                    connection.acknowledge_received_data(
                        event.flow_controlled_length, event.stream_id)
                elif isinstance(event, h2.events.TrailersReceived):
                    trailers = {str(k): str(v) for k, v in event.headers}
                elif isinstance(event, h2.events.StreamEnded):
                    ended = True
            outbound = connection.data_to_send()
            if outbound:
                sock.sendall(outbound)
        return {"headers": headers, "trailers": trailers, "data": data}
    except Exception:
        return None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass


def _grpc_status(headers, trailers):
    return trailers.get("grpc-status") or headers.get("grpc-status")


def _grpc_services_from_body(data):
    services = []
    for _flags, message in grpc_messages(data):
        services.extend(grpc_service_names(message))
        if not services:
            error = grpc_error(message)
            if error:
                return services, error
    return services, None


def test_grpc_h2(base_url, ports=None):
    """Real HTTP/2 gRPC reflection: list services without invoking them."""
    parsed = urlparse(base_url)
    host = parsed.hostname
    if not host:
        return
    if ports:
        candidates = [int(port) for port in ports]
    else:
        candidates = [parsed.port or (443 if parsed.scheme == "https" else 80)]
        if 50051 not in candidates:
            candidates.append(50051)
    seen_ports = set()
    reported = set()
    for port in candidates:
        if port in seen_ports:
            continue
        seen_ports.add(port)
        use_tls = port in (443, 8443) or parsed.scheme == "https"
        for path in REFLECTION_PATHS:
            response = h2_grpc(host, port, path, reflection_request(),
                               use_tls=use_tls, timeout=4)
            if not response:
                continue
            status = _grpc_status(response["headers"], response["trailers"])
            if status is None:
                continue
            services, error = _grpc_services_from_body(response["data"])
            url = f"{'https' if use_tls else 'http'}://{host}:{port}{path}"
            if services and status == "0":
                key = (host, port, tuple(services))
                if key in reported:
                    continue
                reported.add(key)
                finding("HIGH", "gRPC reflection exposes service list", url,
                        f"{len(services)} service(s) listed",
                        ", ".join(services[:20]))
            elif status not in ("0", "12", "14") or (error and error[0] not in (12, 14)):
                finding("INFO", "gRPC endpoint reachable with reflection status",
                        url, f"grpc-status={status}",
                        str(error) if error else "")


def test_grpc_web(base_url, session):
    """gRPC-Web reflection over HTTP/1.1, binary and base64 text modes."""
    for path in REFLECTION_PATHS:
        url = urljoin(base_url, path)
        for content_type in ("application/grpc-web+proto",
                             "application/grpc-web-text+proto"):
            body = reflection_request()
            if "text" in content_type:
                body = base64.b64encode(body)
            try:
                response = session.post(
                    url, data=body, verify=False, timeout=8,
                    headers={"Content-Type": content_type,
                             "X-Grpc-Web": "1",
                             "Accept": content_type,
                             "TE": "trailers"})
            except Exception:
                continue
            headers = {str(k).lower(): str(v) for k, v in response.headers.items()}
            if response.status_code not in (200, 400) and \
                    "grpc" not in headers.get("content-type", ""):
                continue
            payload = response.content
            if "text" in content_type and payload:
                try:
                    payload = base64.b64decode(payload + b"=" * (-len(payload) % 4))
                except Exception:
                    continue
            services, error = _grpc_services_from_body(payload)
            if services:
                finding("HIGH", "gRPC-Web reflection exposes service list", url,
                        f"{len(services)} service(s) listed",
                        ", ".join(services[:20]))
                return
            status = headers.get("grpc-status")
            if status and status not in ("12", "14"):
                finding("INFO", "gRPC-Web endpoint reachable", url,
                        f"grpc-status={status}",
                        str(error) if error else "")


# ─────────────────────────────────────────────────────────
# WebDAV authz (read-only by default)
# ─────────────────────────────────────────────────────────

PROPFIND_BODY = (b"<?xml version='1.0' encoding='utf-8'?>"
                 b"<D:propfind xmlns:D='DAV:'><D:prop><D:resourcetype/>"
                 b"<D:getcontentlength/><D:displayname/></D:prop></D:propfind>")


def _dav_headers():
    return {"Content-Type": "application/xml; charset=utf-8", "Depth": "1"}


def _webdav_listing(session, url):
    try:
        response = session.request("PROPFIND", url, data=PROPFIND_BODY,
                                   headers=_dav_headers(), verify=False,
                                   timeout=8, allow_redirects=False)
    except Exception:
        return None
    if response.status_code == 207:
        body = response.text.lower()
        if "multistatus" in body or "<d:response" in body:
            return response
    return None


def _anonymous_session(session):
    clone = requests.Session()
    clone.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    return clone


def probe_webdav_authz(base_url, session, allow_write=False):
    """Detect listing and anonymous listing. Writes are opt-in only."""
    print(f"\033[1;35m[*] WebDAV authz: {base_url}\033[0m")
    authenticated = bool(session.headers.get("Authorization") or
                         session.cookies)
    for path in WEBDAV_PATHS:
        url = urljoin(base_url, path)
        try:
            options = session.request("OPTIONS", url, verify=False,
                                      timeout=8, allow_redirects=False)
        except Exception:
            continue
        allow = " ".join([
            str(options.headers.get("Allow", "")),
            str(options.headers.get("DAV", "")),
            str(options.headers.get("Public", "")),
        ]).upper()
        if not any(method in allow for method in
                   ("PROPFIND", "MKCOL", "PUT", "COPY", "MOVE")):
            continue
        finding("MEDIUM", "WebDAV methods advertised", url,
                f"Allow/DAV: {allow[:200]}",
                "Read-only listing is probed; write methods stay opt-in")

        listing = _webdav_listing(session, url)
        if listing is not None:
            finding("HIGH", "WebDAV PROPFIND exposes directory listing", url,
                    "207 Multi-Status with DAV response elements",
                    listing.text[:300])
            if authenticated:
                anonymous = _anonymous_session(session)
                anon_listing = _webdav_listing(anonymous, url)
                if anon_listing is not None:
                    finding("CRITICAL",
                            "WebDAV listing accessible without authentication",
                            url, "anonymous PROPFIND returned 207 Multi-Status",
                            anon_listing.text[:300])

        if allow_write:
            _webdav_write_probe(base_url, url, session)


def _webdav_write_probe(base_url, url, session):
    """Opt-in: create then delete a unique harmless text file."""
    import uuid
    name = f"_rt_probe_{uuid.uuid4().hex[:10]}.txt"
    target = urljoin(url.rstrip("/") + "/", name)
    try:
        created = session.request("PUT", target, data=b"redteam harness probe\n",
                                  headers={"Content-Type": "text/plain"},
                                  verify=False, timeout=8,
                                  allow_redirects=False)
    except Exception:
        return
    if created.status_code in (200, 201, 204):
        finding("HIGH", "WebDAV PUT allows file creation", target,
                f"PUT returned {created.status_code}",
                "A unique harmless text file was created for the probe")
        try:
            session.request("DELETE", target, verify=False, timeout=8,
                            allow_redirects=False)
        except Exception:
            pass


# ─────────────────────────────────────────────────────────
# SMTP header injection (opt-in, no third-party recipients)
# ─────────────────────────────────────────────────────────

def probe_smtp_injection(base_url, session, allow_email=False,
                         canary=None):
    """Opt-in form probe using reserved .invalid domains only."""
    if not allow_email:
        return
    print(f"\033[1;35m[*] SMTP injection (opt-in): {base_url}\033[0m")
    canary = canary or f"rt-{int(time.time())}"
    marker = f"X-Harness-{canary}"
    payloads = [
        {"email": f"probe+{canary}@example.invalid\r\n{marker}: 1",
         "subject": "probe", "message": "probe"},
        {"email": f"probe+{canary}@example.invalid\n{marker}: 1",
         "subject": "probe", "message": "probe"},
        {"email": f"probe+{canary}@example.invalid",
         "subject": f"probe\r\n{marker}: 1", "message": "probe"},
        {"name": f"probe\r\n{marker}: 1",
         "email": f"probe+{canary}@example.invalid", "message": "probe"},
    ]
    for path in SMTP_PATHS:
        url = urljoin(base_url, path)
        for payload in payloads:
            try:
                response = session.post(url, data=payload, verify=False,
                                        timeout=8, allow_redirects=False)
            except Exception:
                continue
            if response.status_code in (200, 201, 202, 204):
                text = response.text.lower()
                if marker.lower() in text:
                    finding("HIGH", "SMTP header injection reflected", url,
                            "CRLF payload echoed in the response",
                            response.text[:300])
                elif not any(word in text for word in
                             ("invalid", "rejected", "error", "denied")):
                    finding("MEDIUM", "Contact form accepted CRLF in email field",
                            url, f"status={response.status_code}",
                            "Accepted for review; no third-party recipient used")
                return


# ─────────────────────────────────────────────────────────
# HTTP/2 surface (no flood)
# ─────────────────────────────────────────────────────────

def probe_http2_surface(base_url, session):
    try:
        response = session.get(base_url, verify=False, timeout=8,
                               allow_redirects=False)
    except Exception:
        return
    alt_svc = response.headers.get("Alt-Svc", "")
    if "h2" not in alt_svc.lower() and "h3" not in alt_svc.lower():
        return
    finding("INFO", "HTTP/2 advertised via Alt-Svc", base_url,
            f"Alt-Svc: {alt_svc[:150]}",
            "Surface only: no rapid-reset or flood traffic is sent")


def run(targets: List[str], auth_token: str = None, allow_write=False,
        allow_email=False, grpc_ports=None, **_):
    FINDINGS.clear()
    session = requests.Session()
    session.headers.update({"User-Agent": "Mozilla/5.0 (Pentest; RedTeam/1.0)"})
    if auth_token:
        session.headers["Authorization"] = f"Bearer {auth_token}"
    for base_url in targets:
        test_grpc_web(base_url, session)
        test_grpc_h2(base_url, grpc_ports)
        probe_webdav_authz(base_url, session, allow_write=allow_write)
        probe_http2_surface(base_url, session)
        probe_smtp_injection(base_url, session, allow_email=allow_email)
    return FINDINGS
