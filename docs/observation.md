# Observation spine

Phase 1 of surface independence: one request/response store and one route
graph, fed by static discovery, headless Chrome, and imported HAR traffic.

## Store

`transactions.py` writes SQLite (default `<output>/transactions.db`):

- `transactions` — method, URL, status, request/response headers and bodies,
  identity, source (`runtime`, `har`, ...), parent id, resource type.
- `routes` — method, path, params, transport, source, `object_hint`,
  `state_changing`, identity.

Credential headers (`Authorization`, `Cookie`, `Set-Cookie`, API keys, CSRF
tokens) are replaced with `<redacted>`. Bodies are capped at 512 KiB.

`object_hint` is true for numeric path segments and id/account/order/basket
style parameters. `state_changing` is true for POST/PUT/PATCH/DELETE. These
are the fields `authz --auto-authz` and route triage consume.

## Sources

```bash
# static JS/OpenAPI + headless Chrome, one store
python3 discover_http.py -t https://app.example -o discovery/ \
  --runtime --runtime-pages "/dashboard,/search" \
  --store discovery/transactions.db

# import existing Burp/mitmproxy/Chrome traffic
python3 har_ingest.py -i traffic.har -o discovery/ \
  --store discovery/transactions.db --scope scope.yaml
```

The browser pass aborts third-party and out-of-scope requests before they
leave the browser. HAR ingestion filters to the target host or scope.

## Harness usage

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --auto-routes --runtime --har traffic.har \
  --transactions output/transactions.db \
  --identities identities.json --auto-authz \
  --modules injection,authz --max-rps 3 -o output/
```

`--auto-routes` seeds static JS/OpenAPI routes, `--runtime` adds XHR/fetch/
WebSocket routes, and `--har` imports real traffic. All three feed the same
route list to injection/authz and the same store.

## Exit criterion

On a lab SPA, with only a base URL and a login:

- runtime capture discovers the API search endpoint;
- injection finds the SQLi without `--endpoints`/`--routes`;
- authz finds the object BOLA with owner/tester identities;
- the store contains the transactions and the object-shaped route.

Verified on OWASP Juice Shop: `CRITICAL SQLi` on
`/rest/products/search?q=` and `CRITICAL BOLA` on `/rest/basket/1`, with no
route seeds.
