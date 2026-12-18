# Module maturity

The harness has many modules, but they are not equally deep. This is the honest
inventory; use `--profile stable` for production-ish engagements.

## Stable

Dedicated behavioural suite, exercised by eval/labs, low config burden:

`authz`, `idor`, `jwt_audit`, `injection`, `discovery`, `coverage_fuzz`,
`openapi_drive`, `graphql_authz`, `flow_engine`, `race_engine`, `ssrf_proof`,
`oauth_flow`, `shadow_api`, `ai_app`, `wordpress`, `creds`, `cors`,
`fileupload`, `recon`, `api_advanced`, `business_logic`, `deserialization`,
`oauth_sso`, `framework`, `infra`, `cloud`, `agent_binding`, `desync`.

Run them with:

```bash
python3 harness.py ... --profile stable
```

## Extended

Useful, but either protocol-specific, environment-dependent, or noisier:
`protocol`, `websocket`, `cache_poison`, `nextjs_rce`, `race_smuggling`,
`defi`, `defi_adv`, `defi_poc`, `oidc`, `database`, `baas`, `mobile`,
`recon_api`, `subdomains`, `ports`, `tls`, `vhost`, `offchain`.

## Known shallow areas

| Module | Limitation |
|---|---|
| `defi`, `defi_adv`, `defi_poc` | read-only on-chain checks (EIP-1967, Chainlink health, access control, allowances, unseeded-vault first-depositor candidates) plus ABI/JS heuristics. `src_audit` carries a DeFi/Solana rule pack (see `docs/defi-solana-bug-patterns.md`); `defi_poc` runs an existing Foundry project (`DEFI_POC_PROJECT`), with a bundled reentrancy/oracle/first-depositor lab and an env-gated live-vault fork runner. Not a full protocol auditor or fork simulator |
| `protocol` | real gRPC reflection framing over HTTP/2 and gRPC-Web, WebDAV authz, opt-in SMTP CRLF, HTTP/2 surface; not a full protocol state machine |
| `websocket` | upgrade/origin/CSWSH plus per-message authz, schema fuzz, frame validation; not a full protocol state machine |
| `offchain` | config-driven digest/signature-binding replay, unauth control endpoints, REST/WS parity and passive JS RPC-key scan; provider validation is a single read-only `eth_chainId` check (`anonymous` then spoofed `Origin`) and runs only when enabled and in scope. Not a full frontend/API model |
| `cache_poison` | key/parameter/header/deception probes; still not a CDN-specific cache-config auditor |
| `nextjs_rce` | React2Shell, middleware bypass, image optimizer, Server Action/RSC surfaces; still not a full App Router audit |
| `oauth_flow` | redirect/state/PKCE checks, not full IdP testing |
| `oidc` | realm/client discovery, redirect_uri canary, JWKS size, CORS calibration; metadata and one canary authorization request, not a full IdP auth-flow test |
| `database` | metadata-only unauth checks for Redis/Mongo/ES/CouchDB/Memcached; SQL banner reachability only. No auth attempts, writes, or document reads |
| `baas` | reads Firebase/Supabase config from bundles and probes read-only collection/table endpoints; reports only when rows with sensitive fields are returned. Public config alone is not a finding, and third-party BaaS hosts must be in scope |
| `mobile` | static APK/IPA only; AXML/Info.plist + string scanning. It does not install, run, or dynamically hook the app |
| `recon_api` | passive OSINT (CT/RDAP/DNS/Shodan). It writes a target list but does not probe discovered hosts |
| `subdomains` | active DNS brute-force; scope must include the subdomains (`*.example.com`), and wildcard answers are excluded |
| `ports` | connect scan + banner/certificate checks; not a full nmap service/version fingerprint |
| `tls` | leaf-certificate inventory and common misconfigurations; not a full chain/policy auditor |
| `vhost` | Host-header differential; candidates must be in scope, and a different response is an inventory candidate, not a vulnerability |

## Why this matters

Breadth without depth creates false confidence. The profile gate keeps the
shallow probes available for labs and targeted work without letting them
dominate a real engagement.

## Safety layers (P0)

These are cross-cutting and apply regardless of module maturity:

- **Scope egress guard** — `requests`, DNS (`getaddrinfo`), TCP
  `connect`/`connect_ex`, UDP `sendto`/`sendmsg`, browser route helpers, and
  `guarded_subprocess_run`. Private/loopback targets require an explicit IP
  literal or `allow_private: true`.
- **Mission/ROE** — `mission.yaml` / `mission.py` preflight, risk approvals,
  module allowlist, stop file, request/time budget.
- **Risk classification** — `risk.py` maps every module to a risk class and
  escalates config-driven modules to `state_change`.
- **Audit log** — `audit.py` append-only, hash-chained JSONL with redacted
  parameters; `audit.py --verify --summary`.
- **Report gate** — `case_ledger.py verify --report` still requires observation,
  reproduction, and impact evidence.
