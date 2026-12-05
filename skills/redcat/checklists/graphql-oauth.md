# GraphQL and OAuth/OIDC

> Distilled from RedCat skills: `graphql` (reference, AGPL), `oauth`
> (reference, AGPL). This is our own checklist, not upstream text.

## GraphQL hypotheses

- Introspection/suggestions expose the schema or hidden fields.
- Field-level authorization is missing even when the endpoint is authenticated.
- Node IDs are global and not bound to the viewer.
- Batching/aliases bypass rate limits or per-request auth.
- Mutations accept privileged fields or run over GET.
- Depth/cost is unbounded (DoS).
- Filters reach SQL/Cypher/NoSQL injection.

## GraphQL checks

1. Introspection and suggestions; enumerate types, mutations, and arguments.
2. Owner vs tester vs anonymous on every field and node ID.
3. Alias/batch the same mutation or query to test rate limits and partial
   failures.
4. Try mutations over GET, persisted-query IDs, and `application/graphql`.
5. Test depth/cost limits with nested queries; stop before DoS.
6. Inject into filter/search arguments and observe errors/timing.

## OAuth/OIDC hypotheses

- `redirect_uri` is prefix-matched, path-traversed, or open-redirected.
- `state`/`nonce` is missing, reused, or not bound to the session.
- PKCE is absent or the verifier is not checked.
- Authorization codes are reusable or not bound to the client/redirect.
- `access_token` and `id_token` are confused; audience/issuer is not checked.
- Account linking trusts an unverified email or a mutable claim.
- Consent/scopes can be escalated.

## OAuth/OIDC checks

1. Read `/.well-known/openid-configuration` and the authorization/token
   endpoints.
2. Test exact `redirect_uri` matching: path traversal, extra path, subdomain,
   `@`, `%2f`, `#`, and an open redirect on the registered host.
3. Omit/reuse `state`; replay the callback; test login CSRF.
4. Downgrade/remove PKCE; reuse a code; exchange a code at a different client.
5. Decode tokens; test `aud`, `iss`, `exp`, `email_verified`, and account
   linking with an unverified email.
6. Prove ATO with a test victim account, not a third-party account.

## Evidence

- Field-level owner/tester diff for GraphQL.
- Redirect/callback capture, code/token reuse, or a login as the test victim.
- Exact requests and responses; redact secrets.

## Harness modules

`graphql_authz`, `api_advanced`, `oauth_flow`, `oauth_sso`, `auth`,
`jwt_audit`.
