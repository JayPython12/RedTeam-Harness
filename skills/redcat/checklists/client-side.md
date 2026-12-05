# Client-side: XSS, CSRF, CORS, clickjacking

> Distilled from RedCat skills: `client-side-overview` (MIT, copied), `csrf`
> (MIT, copied), `cors` (reference, AGPL), `clickjacking` (reference, AGPL).
> This is our own checklist, not upstream text.

## Hypotheses

- A user-controlled value reaches an HTML, attribute, URL, JS, CSS, or DOM sink
  without context-aware encoding.
- A SPA route/hash/query parameter is read by client code and written to
  `innerHTML`, `eval`, `document.write`, `location`, or a template.
- `postMessage` accepts messages from any origin or lacks an origin check.
- Prototype pollution (`__proto__`, `constructor.prototype`) reaches a sink.
- CSRF protection is missing, token-only, or bypassable via `SameSite`,
  `text/plain`, method override, or a sibling subdomain.
- CORS reflects an arbitrary origin, `null`, or a subdomain/regex bypass with
  credentials.
- Framing is allowed (`X-Frame-Options` missing, `frame-ancestors` wildcard).

## Checks

1. Reflection: mark inputs with a unique token and find every reflection.
   Classify context: HTML, attribute, URL, JS string, JSON, CSS, DOM.
2. DOM: grep bundles for sources (`location`, `document.referrer`,
   `postMessage`, `localStorage`) and sinks (`innerHTML`, `outerHTML`, `eval`,
   `Function`, `document.write`, `setAttribute`).
3. Browser proof: use Playwright with dialog capture; try `<img onerror>`,
   `<svg onload>`, `<details open ontoggle>`, `javascript:` URLs, and
   DOM-clobbering variants. Test SPA hash routes too.
4. Stored XSS: profile name, address, portfolio/bank nickname, upload filename,
   SVG content, and admin-visible fields.
5. CSRF: check token presence and binding; try remove/empty/replay; change
   `Content-Type` to `text/plain`; use `X-HTTP-Method-Override`; test
   `SameSite=Lax` sibling-subdomain and WebSocket CSRF.
6. CORS: send `Origin: https://evil.example`, `null`, and a lookalike; check
   `Access-Control-Allow-Origin`, `-Credentials`, and `Vary`. Test preflight.
7. Clickjacking: check `X-Frame-Options` and CSP `frame-ancestors`; try a
   double-frame or sandbox bypass only if the policy looks weak.

## Evidence

- Browser execution (dialog/OOB callback) or a cross-origin read with the
  victim's data.
- For CSRF, a state change in the victim session from a cross-origin page.
- For CORS, the exact response headers and the credentialed read.
- Screenshots/console/network capture; no third-party data.

## Harness modules

`xss_context`, `xss_multi`, `dom_xss`, `upload_xss`, `blind_xss`, `csrf`,
`cors`, `csp`, `fileupload`.
