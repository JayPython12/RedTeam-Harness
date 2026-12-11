# hunt-deserialization

**Objective:** find untrusted-deserialization sinks that reach code execution or
file write, and prove them with a harmless canary rather than a destructive
payload.

## 2026 additions

| Class | Identifier | Severity | Fixed |
|---|---|---|---|
| React Server Components Flight deserialization | CVE-2026-126187 / GHSA-xqc2-xf4c-x3h3 | 9.5 (CVSS 4.0) | react-server-dom 19.0.9 / 19.1.10 / 19.2.9 / 19.3.1; Next.js 16.4.1+ |
| RubyGems `!ruby/regexp` YAML | GHSA-7h7w-m82c-x2xg (no CVE) | Critical | hosted patched; self-hosted update |
| ERB Marshal gadget | CVE-2026-41316 | High | erb 4.0.3.1 / 4.0.4.1 / 6.0.1.1 / 6.0.4+ |
| Ruby2Shell string case conversion | CVE-2026-132825 | 7.4 official (some outlets 9.8) | Ruby 4.0.10 / 3.4.13 / 3.3.14 |
| Ruby regexp memory corruption (GitLab) | CVE-2026-89078, CVE-2026-93577, CVE-2026-97229, CVE-2026-110264 | up to 10.0 (GitLab) | Ruby 4.0.9 / 3.4.12 / 3.3.13 |
| Django4Shell GeoDjango RasterField | CVE-2026-124827 | 8.8 (CVSS 3.1), 8.7 (4.0); Django "high" | Django 5.2.20 / 6.0.11 / 6.1.4 |

> Naming note: `!ruby/regexp` YAML is a **deserialization** bug. Ruby2Shell and
> the regexp CVEs are **memory-corruption** bugs. Do not merge them into one
> claim.

## React Server Components — CVE-2026-126187

- **Class:** CWE-502, unauth RCE via crafted Flight payloads when responses
  carry multiple typed arrays and an attacker-controlled value.
- **Affected:** `react-server-dom-webpack`, `-parcel`, `-turbopack`
  19.0.0–19.0.8, 19.1.0–19.1.9, 19.2.0–19.2.8, 19.3.0; Next.js 16.0.0–16.4.0.
- **Fixed:** 19.0.9 / 19.1.10 / 19.2.9 / 19.3.1; Next.js 16.4.1+.
- **Detect (benign):**
  1. Fingerprint React/Next.js from `/_next/static/` manifests, build IDs,
     source maps, `package-lock.json`/`yarn.lock` leaks, and error pages.
  2. Identify RSC endpoints: `POST` with `RSC: 1`, `Next-Action`, or
     `Accept: text/x-component`; responses with `Content-Type:
     text/x-component` or Flight row prefixes (`0:`, `1:`).
  3. Compare the discovered `react-server-dom-*` / Next.js version to the
     fixed list. Prefer version proof over payload proof.
- **Do not:** send typed-array/Flight RCE payloads to production. A public PoC
  exists but no in-the-wild exploitation was reported as of 2026-11.
- **False positives:** client-only React, apps without RSC/server actions,
  patched builds, or a Next.js version outside the affected 16.0–16.4 range.

## Ruby

### Deserialization

- **RubyGems gem-push `!ruby/regexp`** (GHSA-7h7w-m82c-x2xg): a push-capable
  API key could reach attacker-controlled regexp compilation. Self-hosted
  RubyGems must update; the hosted service was patched. No CVE.
- **ERB / ActiveSupport gadget** (CVE-2026-41316): `Marshal.load` of a crafted
  proxy object reaches `ERB#def_module` and `eval`. Fixed ERB versions above.
- **Checks:** `Marshal.load`, `YAML.load`/`unsafe_load`, `!ruby/object`,
  `!ruby/regexp`, signed-cookie deserialization, and gem-push/YAML import
  endpoints. Use a benign object that only proves class instantiation; never
  ship a working `system()` gadget.

### Memory corruption (not deserialization)

- **Ruby2Shell** (CVE-2026-132825): string case conversion overflows a heap
  buffer in default Rails/Sinatra/Rack paths; official CVSS 7.4, some vendors
  claim 9.8.
- **Regexp CVEs** (CVE-2026-89078/93577/97229/110264): Onigmo compilation
  flaws used in GitLab RCEs; two are CVSS 10.0 and pre-auth in that product.
- **Detect:** Ruby version from `Server`/`X-Powered-By`/error pages, `Gemfile.lock`
  leaks, endpoints that compile user patterns (`Regexp.new`, `grep`, routing
  constraints) or perform case conversion. Send a lone `(`/`[` only as a
  benign parser probe; do not attempt heap shaping.
- **Fixed:** 4.0.10 / 3.4.13 / 3.3.14 (Ruby2Shell); 4.0.9 / 3.4.12 / 3.3.13
  (regexp set). Ruby 3.2 and older are EOL.

## Django4Shell — CVE-2026-124827

- **Class:** assigning an attacker-controlled raster definition to a GeoDjango
  `RasterField` makes GDAL write a file at an attacker-chosen path; a writable
  CWD/sys.path turns that into code execution.
- **Affected:** Django 5.2 < 5.2.20, 6.0 < 6.0.11, 6.1 < 6.1.4. GeoDjango +
  PostGIS + `RasterField` exposed through a ModelForm, admin, or serializer.
  The official score is 8.8 (CVSS 3.1) / 8.7 (4.0); some coverage says 9.0.
- **Also fixed in the same release:** CVE-2026-132092, SQL injection in
  `range`/`in` lookups (9.8).
- **Detect:** Django version, `django.contrib.gis`, `RasterField` models,
  admin/API write paths, GDAL driver and writable working directory. Do not
  send a file-write payload; version + exposed-field proof is enough for a
  report, with impact explained.
- **False positives:** no GeoDjango, no `RasterField`, read-only exposure,
  patched branch, or a deployment with a non-writable CWD.

## Baseline checklist (all languages)

1. Map every sink: `pickle`, `Marshal`, `YAML.load`, Java `readObject`,
   PHP `unserialize`, Node `node-serialize`, .NET `BinaryFormatter`, ViewState.
2. Find a controlled entry point and a trust boundary crossing.
3. Prove with a harmless marker (file read of a public file, DNS/HTTP OOB, or
   arithmetic in a template) — never a reverse shell.
4. Capture version + request + response + control in evidence.
5. Report the fixed version and the precondition, not just "deserialization".
