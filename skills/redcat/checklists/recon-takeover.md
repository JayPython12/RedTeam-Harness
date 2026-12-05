# Recon, content discovery, and subdomain takeover

> Distilled from RedCat skills: `subdomain-takeover` (MIT, copied),
> `web-content-enum` (MIT, copied), `targeted-web-attack-recon` (MIT, copied).
> This is our own checklist, not upstream text.

## Hypotheses

- A public hostname has a dangling CNAME or cloud origin that can be claimed.
- A JS bundle exposes internal hosts, feature flags, API routes, source maps,
  or secrets.
- A sensitive path (`.git`, `.env`, backup, actuator, Swagger, source map) is
  reachable without auth.
- A vhost or alternate port serves a different, weaker app.
- A cloud storage bucket is public, writable, or referenced but unclaimed.

## Checks

1. Certificate transparency, DNS, and CNAMEs. For each host, check the provider
   fingerprint: S3 `NoSuchBucket`, Azure `cloudapp`, Vercel
   `cname.vercel-dns.com`, Fastly, Shopify, Zendesk, GitHub Pages.
2. Fetch HTML, JS chunks, source maps, and `manifest.json`. Grep for hosts,
   `/api/`, `graphql`, `ws`, `token`, `key`, `secret`, `bucket`, and feature
   flags.
3. Content discovery: `.git/HEAD`, `.env`, `backup.zip`, `debug.log`,
   `actuator`, `swagger`, `openapi.json`, `server-status`, `robots.txt`,
   `sitemap.xml`, source maps, and old API versions.
4. vhost: try `Host: internal.example`, `Host: old.example`, and alternate
   ports. Compare titles and auth behaviour.
5. Bucket checks: `?list-type=2&max-keys=0` (no object download) to prove
   public listing; test public write only if the program allows it.

## Evidence

- DNS/CNAME chain and the provider's unclaimed-resource response.
- For takeover, a harmless proof page or DNS record; never claim a third-party
  asset or intercept real traffic.
- For exposed files, a redacted excerpt and the exact URL; no customer data.
- For JS secrets, the public bundle URL and the exact line/context.

## Harness modules

`recon`, `infra`, `paths`, `creds`, `discover_http`, `coverage_fuzz`,
`cloud`, `subdomain` logic in `infra`.
