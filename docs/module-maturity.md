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
`defi`, `defi_adv`, `defi_poc`.

## Known shallow areas

| Module | Limitation |
|---|---|
| `defi`, `defi_adv`, `defi_poc` | RPC/ABI probes, not a protocol auditor |
| `protocol` | gRPC/WebDAV/SMTP checks are heuristic |
| `websocket` | origin/replay checks, no full message fuzzing |
| `cache_poison` | canary-based, not full cache-key analysis |
| `nextjs_rce` | one CVE probe, not a Next.js audit |
| `oauth_flow` | redirect/state/PKCE checks, not full IdP testing |

## Why this matters

Breadth without depth creates false confidence. The profile gate keeps the
shallow probes available for labs and targeted work without letting them
dominate a real engagement.
