# API authorization — BOLA / BFLA / mass assignment

> Distilled from RedCat skills: `api-security-general` (reference, no license),
> `broken-access-control` (MIT, copied), `api-misconfig` (reference). This is
> our own checklist, not upstream text.

## Hypotheses

- Object IDs are not bound to the authenticated subject.
- Tenant/owner IDs are trusted from the body, query, or nested object.
- The gateway checks route-level auth but the service does not re-check the object.
- GraphQL fields, node IDs, or mutations bypass the REST checks.
- A privileged field (`role`, `is_admin`, `verified`, `status`, `owner_id`,
  `tenant_id`, `balance`) is mass-assignable.
- Version drift: `/v1` enforces, `/v2` or a legacy route does not.
- Path/verb normalization reaches the same handler with weaker checks.

## Checks

1. Build a matrix: anonymous, tester, owner, admin. For each object endpoint,
   swap the object ID, tenant ID, owner ID, and nested IDs.
2. Encode IDs the way the app does (base64, JSON, GraphQL node ID, UUID,
   numeric, slug). Try the next/previous ID and a known owner object.
3. Try every verb: `GET`, `POST`, `PUT`, `PATCH`, `DELETE`, `HEAD`, `OPTIONS`,
   `X-HTTP-Method-Override`.
4. Try duplicate parameters, path normalization (`//`, `../`, `%2f`, `%00`),
   trailing slash, case changes, and version aliases.
5. Mass assignment: add `role`, `is_admin`, `verified`, `status`, `owner_id`,
   `tenant_id`, `balance`, `plan`, `permissions` to profile/account/checkout
   requests. Check whether the response echoes or persists them.
6. GraphQL: introspection, suggestions, field-level authz, node IDs,
   aliases/batching, mutations over GET, persisted-query IDs.
7. Use differential testing: same request as owner and tester; compare status,
   body, length, and side effects.

## Evidence

- Owner request and tester request for the same object.
- Proof the object belongs to the owner (ID taken from the owner's response).
- Status/body diff and the exact replay command.
- No third-party data retained; use accounts you own.

## Harness modules

`authz`, `idor`, `graphql_authz`, `openapi_drive`, `objects`, `flow_engine`.
