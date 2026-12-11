# wordpress-plugin-hunt

**Objective:** enumerate installed plugins and exact versions, then map them to
known vulnerabilities before spending time on manual testing.

## Workflow

1. **Confirm WordPress:** `/wp-json/`, `/wp-login.php`, `/readme.html`,
   `wp-content/`, generator meta, `Link: <.../wp-json/>` header.
2. **Harvest plugin slugs:**
   - `wp-content/plugins/<slug>/` references in HTML, CSS, JS, and source maps.
   - `wp-json/` namespaces and `wp-json/<namespace>/` routes.
   - `readme.txt`, `style.css`, `*.js?ver=`, `*.css?ver=`.
   - Directory listing, backup files, and debug logs (only if exposed).
3. **Get exact versions:** `wp-content/plugins/<slug>/readme.txt`
   (`Stable tag`), plugin main-file header, `?ver=` query strings, changelog.
   A slug alone is not a version.
4. **Map to advisories:** WPScan/Patchstack/NVD. Record CVE, affected range,
   fixed version, auth requirement, and required feature flags.
5. **Prioritize:** unauth RCE > auth RCE > SQLi > arbitrary file write >
   privilege escalation > XSS/CSRF. Prefer versions with a public, reliable
   check over "latest, unknown".
6. **Verify non-destructively:** version + endpoint/feature proof. Do not run
   an exploit chain on production; use a clone for state-changing proof.
7. **Evidence:** URL, plugin slug, version, advisory ID, fixed version, and a
   redacted response. State clearly if no patch exists.

## 2026 priority list

| Plugin | CVE | Severity | Affected | Action |
|---|---|---|---|---|
| Confection WordPress Cable (`confection`) | CVE-2026-115252 | 10.0 | 0.4.0–0.4.7 | no patch; deactivate and delete |
| WP Rocket | CVE-2026-125812 | 9.8 | < 3.24.2 | update to 3.24.2+; check for planted `wp-media-*.php` |
| WordPress core / other plugins | — | — | — | check current WPScan/Patchstack feeds |

- **Confection:** unauth missing capability/nonce; setting written to a public
  PHP file. Version proof is enough. Do not submit settings or fetch the
  generated file.
- **WP Rocket:** unauth path traversal via `rocket_beacon`; requires LazyLoad
  for CSS background images or Host Fonts Locally. Do not send the beacon
  payload. Exploited in the wild since 2026-11-25.

## False-positive guards

- Plugin folder present but plugin inactive/removed; check for the main PHP
  file and version, not just an empty directory.
- Cached `?ver=` from an old asset after an update; corroborate with
  `readme.txt`.
- Version hidden by a security plugin: do not assume vulnerable or patched.
- WAF blocking the endpoint does not mean the code is fixed.
- A public exploit existing does not prove this instance is exploitable;
  require the version and, where relevant, the feature flag.

## Output

```yaml
plugin: wp-rocket
version: "3.23.4"
cve: CVE-2026-125812
affected: "< 3.24.2"
fixed: "3.24.2"
auth: none
precondition: "LazyLoad for CSS background images enabled"
evidence: "readme.txt Stable tag + admin-ajax action present"
status: candidate   # or confirmed on a lab clone
```
