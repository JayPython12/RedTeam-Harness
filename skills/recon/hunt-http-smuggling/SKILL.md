# hunt-http-smuggling

**Objective:** find request/response desynchronization across proxy tiers and
distinguish a parser differential from a reportable impact.

## 2026: NGINX2Root (HTTP/2 and HTTP/3)

Five nginx memory-safety flaws, disclosed 2026-11-18 by Xint. F5 rates the set
9.2 (CVSS 4.0) / 8.1 (CVSS 3.1). Fixed in nginx 1.31.9 and 1.30.7 (NGINX Plus
37.3.0.1 / 37.0.8.1).

| CVE | Component | Precondition | Affected (OSS) |
|---|---|---|---|
| CVE-2026-123007 | HTTP/2 flow control | HTTP/2 enabled; static files are enough | 1.9.5–1.31.8 |
| CVE-2026-123633 | HTTP/2 connection/proxy | HTTP/2 + upstream proxy + low `worker_connections` | 1.19.7–1.31.8 |
| CVE-2026-121810 | HTTP/3 (QUIC) | HTTP/3 + upstream proxy | 1.25.0–1.31.8 |
| CVE-2026-123634 | resolver | `resolver` + variable `proxy_pass` + `mirror`/SSI subrequest | per nginx advisory |
| CVE-2026-113425 | mail proxy | `mail` + `proxy on` + `auth_http` | per nginx advisory |

- **CVE-2026-123007** is the lead issue: an HTTP/2 flow-control underflow lets
  an unauthenticated attacker execute commands as the nginx worker. A public
  PoC exists; no in-the-wild exploitation was reported as of 2026-11.
- The companion flaws are use-after-free/connection-handling bugs with narrower
  preconditions. Combining the worker RCE with a kernel bug has been described
  as a root chain, but that chain is not independently verified.

### Safe detection

1. **Version:** `Server: nginx/x.y.z`, error pages, package headers. A CDN may
   hide the origin, so confirm the origin directly if in scope.
2. **HTTP/2:** negotiate with ALPN `h2` (`openssl s_client -alpn h2`, or
   `curl --http2 -I`). Record the SETTINGS frame and `:status`; HTTP/2 being
   advertised is not proof of exploitation.
3. **HTTP/3:** look for `Alt-Svc: h3=...`, UDP/443 reachability, and
   `curl --http3 -I`. Disabling HTTP/3 removes exposure to CVE-2026-121810.
4. **Config features:** reverse proxy, `worker_connections`, `resolver`,
   variable `proxy_pass`, `mirror`, SSI, mail `auth_http`.
5. **Do not** send WINDOW_UPDATE overflow frames, exhaust worker connections, or
   force QUIC connection closes. Version + feature proof is sufficient for a
   report; use a lab instance for any crash/PoC confirmation.

### False positives

- Patched 1.31.9/1.30.7 or a vendor backport with an unchanged version banner.
- HTTP/2 not enabled, or h2 negotiated only at the edge while the origin is
  HTTP/1.1.
- HTTP/3 advertised but not actually served (no UDP/443).
- A WAF/proxy blocking the probe; blocking is mitigation, not a fix.
- A crash under ASAN is not automatically RCE; state the observed impact.

## HTTP/1.1 baseline

- **CL.TE:** `Content-Length` and `Transfer-Encoding: chunked` disagree;
  front-end uses CL, back-end uses TE.
- **TE.CL:** the reverse.
- **TE.TE:** obfuscated `Transfer-Encoding` (case, whitespace, duplicate,
  `xchunked`).
- **CL.0:** front-end ignores the body, back-end treats it as a new request.
- Confirm with a harmless marker path and a second request; never poison a
  shared cache or a real user session.

## HTTP/2 / HTTP/3 variants

- **H2.CL / H2.TE:** pseudo-headers plus conflicting `content-length` /
  `transfer-encoding`, especially across an H2→H1 downgrade.
- **CRLF in header values:** rejected by compliant stacks; test only with a
  benign header canary.
- **HPACK/QPACK desync:** dynamic-table state differences across reconnects;
  advanced and high-risk, lab only.
- **HTTP/3:** QPACK stream resets, 0-RTT replay, and connection-close races.
  Use aioquic/curl with `--http3` in a lab; do not target production.

## Verification

- Require a differential: the same request is parsed differently by two tiers,
  and a harmless smuggled request is observed once.
- Capture raw bytes, timings, and a control request.
- Report the affected tier and version, not just "smuggling possible".
- Stop at the first confirmation; no cache poisoning, no DoS, no lateral
  requests beyond the marker.
