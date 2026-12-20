---
name: api-security
description: Authorized REST, GraphQL, WebSocket, and SOAP API testing beyond
  recon: authentication, BOLA/BFLA, token and OAuth flows, parser abuse,
  input validation, business logic, WebSocket, rate-limit trust, and data
  exposure. Use after the API surface is mapped.
---

# API Security Testing

This is the hunting counterpart of `api-recon`. Discovery maps API surface and
stops; this workflow tests that mapped surface under an authorized engagement.
The harness scope/ROE, rate limit, stop file, risk gates and evidence rules
still apply.

## Rules of engagement

- Use only accounts, objects, and records you own or are explicitly authorized
  to touch. Prove BOLA with a second account or role, not by dumping real users.
- Keep race tests to a few concurrent requests. Do not turn a rate-limit check
  into load, denial-of-service, or brute force.
- State-changing checks require the mission's `state_change` risk approval and
  should target disposable test objects with cleanup recorded.
- Every confirmed finding needs a replayable request/response and the identity
  context. Scanner/template hits are leads until reproduced.

## Harness workflow

```bash
# 1. Map the surface first (api-recon)
python3 discover_http.py -t https://api.example -o discovery/ --scope scope.yaml

# 2. Load the ordered API playbook
python3 harness.py -t https://api.example --scope scope.yaml \
  --identities identities.json --openapi openapi.json \
  --playbook playbooks/api-security.yaml --modules all --profile stable \
  --authz discovery/authz.json --max-rps 5 -o output/

# 3. Replay confirmed findings and require evidence before reporting
python3 retest.py output/reports/findings_*.json --scope scope.yaml \
  --identities identities.json -o retest/
python3 triage.py retest/findings_confirmed.json -o triage/ \
  --confirmed-only --require-retest --require-traffic-evidence \
  --evidence output/evidence
```

## Phases and module mapping

### 1. Discovery handoff

- Spec sources: `/swagger.json`, `/openapi.json`, `/api-docs`, `/graphql`,
  JS bundles, robots/sitemap, HAR captures.
- Route discovery: `openapi_drive`, `shadow_api`, `discovery`, `paths`.
- Keep the combined `site_map.json`, `routes.json`, and parameter confidence
  from `discover_http.py`.

### 2. Authentication

- `jwt_audit`: `alg:none`, algorithm confusion, weak HMAC, `kid`/`jku`, expiry
  and claim tampering.
- `oauth` / `oauth_flow` / `oidc`: redirect_uri manipulation, missing `state`,
  PKCE downgrade, token leakage, provider metadata and CORS.
- `auth` and `captcha`: auth bypass, method override, OTP/rate-limit replay.
- GraphQL mutations reachable over GET or batched requests: `graphql_authz` and
  `api_advanced`.

### 3. Authorization (BOLA / IDOR / BFLA)

- `authz` compares owner, tester and anonymous responses for the same request.
- `idor` enumerates numeric/UUID identifiers within the authorized test data.
- `graphql_authz` checks resolver/field-level ownership, not just endpoint auth.
- `objects` creates test objects as owner, then tests tester access and cleanup.
- `openapi_drive` derives requests from the schema for every operation.
- BFLA checks: low-privilege identity on admin routes, HTTP method swaps,
  version downgrade, and batch-body injection.

### 4. GraphQL-specific

- Introspection tiers: full schema, trimmed query, minimal `__typename`.
- Alias/batch amplification and operation-level authorization only within the
  written impact budget.
- Field-suggestion leaks, GraphiQL/playground exposure, trace/debug metadata.
- Use `graphql_authz` and `api_advanced`; persist queries as replay artifacts.

### 5. REST input validation

- Method swaps and Content-Type transitions (JSON/XML/form/multipart).
- NoSQL operator injection, HTTP parameter pollution, mass assignment.
- XXE/SSTI/SQLi where the parser accepts those formats.
- SSRF through URL-taking fields (webhooks, imports, avatar fetch) with the
  harness's OOB and scope controls.
- Modules: `injection`, `sqli`, `xss`, `api_advanced`, `coverage_fuzz`,
  `deser`, `fileupload`, `ssrf`.

### 6. Business logic and differential testing

- Version diff (`v1` vs `v2`), role matrix through the same workflow, coupon /
  credit / price manipulation on test accounts, and bounded TOCTOU races.
- Modules: `bizlogic`, `flow_engine`, `race_engine`.

### 7. WebSocket and protocol surfaces

- Endpoint discovery, upgrade authz, origin checks, frame replay/injection,
  type confusion, oversized frames, CSWSH.
- SOAP/XML parsing, JSONP, JSON interop, gRPC/WebDAV where present.
- Modules: `websocket`, `protocol`, `deser`.

### 8. Rate-limit trust confusion

- Header spoofing (`X-Forwarded-For`, `X-Real-IP`), path/version/case variants.
- Report the bypass mechanism, not a volume demonstration.
- Modules: `api_advanced`, `waf`, `captcha`.

### 9. Data exposure

- Compare API response fields with what the UI renders; check pagination
  limits, verbose errors, stack traces, internal paths, and exposed specs.
- Modules: `creds`, `api_advanced`, `protocol`, `shadow_api`.

### 10. Regression handoff

- Persist exact requests/responses, role identity, and retest-safe notes.
- Mark one-shot or nonce/state-dependent checks.
- Use `retest.py`, `triage.py --verify-report`, and the evidence ledger.

## Completion check

- [ ] Every selected phase produced request/response artifacts.
- [ ] Access-control findings were confirmed with a second session/role.
- [ ] Findings are reproduced, in scope, and backed by captured traffic.
- [ ] No report claim relies on a tool or output that was not run.
