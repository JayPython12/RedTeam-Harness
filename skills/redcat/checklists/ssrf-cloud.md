# SSRF and cloud metadata / storage

> Distilled from RedCat skills: `ssrf` (reference, AGPL), `cloud-misconfig`
> (reference), `cloud-storage-enum` (Apache-2.0, reference). This is our own
> checklist, not upstream text.

## Hypotheses

- A URL-accepting feature fetches user input: webhook, image proxy, PDF render,
  import, URL preview, OAuth redirect, avatar, or feed.
- The fetcher follows redirects, allows gopher/dict/file, or trusts a
  user-controlled hostname.
- The fetcher can reach localhost, RFC1918, IPv6, or cloud metadata.
- A public bucket allows listing, public write, or content-type override.
- A presigned URL is not scoped to the user/object/content-type.
- A CSP or JS bundle references a bucket that is unclaimed (dangling origin).

## Checks

1. Identify every parameter that looks like a URL/host/path.
2. Use an OOB callback first: `https://<oob>/ssrf?x=1`. Confirm the request.
3. Test localhost bypasses: `127.0.0.1`, `127.1`, decimal, octal, IPv6,
   `localhost.`, DNS rebinding, redirects, and `@`/`#`/CRLF parsing tricks.
4. Cloud metadata: AWS `169.254.169.254/latest/meta-data/` (IMDSv1; try IMDSv2
   token if v1 is blocked), GCP `metadata.google.internal` with
   `Metadata-Flavor: Google`, Azure IMDS with `Metadata: true`.
5. Buckets: `?list-type=2&max-keys=0` to prove public listing without
   downloading objects. Test public write only if authorized. Check
   `Content-Type` override, presigned URL scope, and object ACLs.
6. Do not use customer data; use a canary file and stop after proof.

## Evidence

- OOB callback with timestamp and source IP.
- Metadata response (redact credentials; prove access, do not use them).
- Bucket listing response with zero objects, or a canary object you created.
- Exact payload and bypass used.

## Harness modules

`ssrf`, `ssrf_proof`, `cloud`, `infra`, `fileupload`, `oob`.
