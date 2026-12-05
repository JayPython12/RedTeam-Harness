# Authentication bypass and account takeover

> Distilled from RedCat skills: `auth-bypass` (MIT, copied), `ato` (MIT,
> copied), `jwt` (MIT, copied), `brute-force-ratelimit` (reference). This is our
> own checklist, not upstream text.

## Hypotheses

- Password reset trusts a header (`Host`, `X-Forwarded-Host`) or a weak token.
- Email change does not require re-authentication or a fresh OTP.
- OAuth `redirect_uri` is prefix-matched, path-traversed, or open-redirected.
- OAuth `state`/`nonce` is missing, reused, or not bound to the session.
- PKCE is absent or the `code_verifier` is not checked.
- JWT accepts `alg=none`, HS/RS confusion, `kid`/`jku` injection, weak HMAC, or
  a missing `aud`/`iss`/`exp` check.
- MFA/OTP can be skipped by response manipulation, reuse, race, or a fallback
  endpoint.
- Session fixation, logout non-invalidation, or cookie scope allows reuse.

## Checks

1. Password reset: request a reset for your own account; inspect the link and
   token. Try a second request, reuse the token, change the Host header, and
   check whether the token appears in Referer/logs.
2. Email change: change email without re-auth, then reset the password and log
   in. Test whether the old email can still receive a reset.
3. OAuth/OIDC: read `/.well-known/openid-configuration`; test exact
   `redirect_uri` matching, path traversal, subdomain, `@`, `%2f`, open-redirect
   chaining, `state` omission/reuse, PKCE downgrade, code reuse, and
   access_token/id_token confusion.
4. JWT: decode, try `alg=none`, HS256 with the public key, weak-secret wordlist,
   `kid` path traversal, `jku`/`x5u` to your host, claim tampering, and
   `aud`/`iss`/`exp` removal.
5. MFA/OTP: submit empty/static/replayed codes, try the backup code path, race
   two validations, and test whether the challenge is bound to the user/session.
6. Session: fixate a session ID, log out and replay, change the cookie domain,
   and check whether the token survives a password change.

## Evidence

- A clean-session login as the test victim, not just a 200 response.
- Exact request sequence and token/session proof.
- For blind steps, an OOB callback with the leaked token/cookie.
- Only accounts you own; redact third-party data.

## Harness modules

`auth`, `jwt_audit`, `oauth_flow`, `oauth_sso`, `bizlogic`, `captcha`,
`flow_engine`, `authz`.
