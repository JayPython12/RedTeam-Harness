# Juice Shop lab configs

Local OWASP Juice Shop only. Start it with:

```bash
docker run -d --rm --name juice-lab -p 3000:3000 bkimminich/juice-shop:latest
```

## DOM XSS

Juice Shop is an Angular SPA; use the headed browser switch if headless Chrome
does not render the route:

```bash
HARNESS_BROWSER_HEADED=1 DISPLAY=:0.0 \
python3 harness.py -t http://localhost:3000 \
  --scope /tmp/juice-scope.yaml \
  --modules dom_xss \
  --dom-xss examples/labs/juice-shop/dom-xss.json \
  --module-timeout 300
```

The hash-route parameter support (`/#/search?q=`) injects into the fragment
query, which is what Juice Shop's router reads.

## CSRF

```bash
python3 harness.py -t http://localhost:3000 \
  --scope /tmp/juice-scope.yaml \
  --modules csrf --csrf examples/labs/juice-shop/csrf.json
```

## SSRF

```bash
python3 harness.py -t http://localhost:3000 \
  --scope /tmp/juice-scope.yaml \
  --modules ssrf_proof --ssrf examples/labs/juice-shop/ssrf.json
```

`ssrf` is discovery-based; `ssrf_proof` needs explicit URL-fetching endpoints.

Expected lab result: DOM XSS is confirmed at `/#/search?q=`; CORS and CSP
weaknesses are expected in this intentionally vulnerable app.
