# hunt-wordpress

**Objective:** identify exploitable WordPress core/plugin surfaces and prove
impact without destructive plugin actions or webshell uploads.

## 2026 plugin RCEs

| Plugin | CVE | Severity | Affected | Fixed |
|---|---|---|---|---|
| Confection WordPress Cable (`confection`) | CVE-2026-115252 | 10.0 | 0.4.0–0.4.7 | none recorded as of 2026-11; deactivate + delete |
| WP Rocket | CVE-2026-125812 | 9.8 | < 3.24.2 (3.15–3.24.1) | 3.24.2+ (3.24.3 current) |

### Confection Cable — CVE-2026-115252

- **Mechanism:** missing capability and nonce checks when saving settings; one
  setting is written unmodified into a standalone PHP file served from the web
  root. Unauthenticated code execution.
- **Detect:** plugin directory `/wp-content/plugins/confection/`, `readme.txt`
  `Stable tag`/version, plugin assets, and any plugin-generated PHP endpoint.
  Version alone is enough to raise a High/Critical candidate.
- **Do not:** submit the settings form or request the generated PHP file. The
  proof is the installed vulnerable version plus the public write endpoint.
- **Mitigation:** deactivate **and delete** the plugin. Deactivation alone
  leaves the executable file on disk. There is no fixed release recorded; do
  not treat 0.4.7 as safe. Some third-party repos claim 0.4.8; not confirmed by
  the vendor.
- **False positives:** plugin present but disabled and files removed; a fork
  with the checks backported; a WAF blocking the endpoint (still vulnerable).

### WP Rocket — CVE-2026-125812

- **Mechanism:** insufficient URL validation in the public `rocket_beacon`
  action on `/wp-admin/admin-ajax.php` allows path traversal and an
  unauthenticated attacker-controlled fetch that is saved as a `.php` file in
  the web root, then executed.
- **Exposure:** WP Rocket < 3.24.2 **and** "LazyLoad for CSS background images"
  or "Host Fonts Locally" enabled.
- **Detect:** `wp-content/plugins/wp-rocket/readme.txt` or `wp-rocket.php`
  version; plugin settings/feature flags; `admin-ajax.php?action=rocket_beacon`
  presence. For compromise review (authorized), look for unexpected
  `wp-media-*.php` files and recent writes — do not request them.
- **Do not:** send the beacon/path-traversal request or upload a PHP file.
- **Fixed:** 3.24.2 (2026-11-19); 3.24.3 current. Exploited in the wild since
  2026-11-25, so treat exposed instances as potentially compromised.
- **False positives:** version patched, both features disabled, plugin not
  active, or a reverse proxy that rejects the action.

## General WordPress surface

1. **Fingerprint:** `/wp-json/`, `/readme.html`, `/wp-login.php`, generator meta,
   `?ver=` asset strings, `wp-content/plugins/<slug>/readme.txt`.
2. **Plugin inventory:** enumerate `wp-content/plugins/` names from HTML/JS and
   directory listings; read `readme.txt` `Stable tag` and changelog.
3. **REST authz:** list `/wp-json/` namespaces, then per-route methods/args.
   Read-only first; flag write routes that accept unauthenticated `{}` only
   with `allow_state_change` and a disposable test site.
4. **Users/XML-RPC:** `/wp-json/wp/v2/users`, `xmlrpc.php`
   `system.listMethods`; valid `methodResponse` proves XML-RPC, not a vuln.
5. **Files:** `.env`, `wp-config.php.bak`, `debug.log`, `wp-content/debug.log`,
   backups, source maps. Require content signatures, not just HTTP 200.
6. **Headers/CORS:** check `Access-Control-Allow-Origin` with credentials,
   `X-Frame-Options`, CSP, and mixed content.

## Verification gates

- Prefer version + feature proof over exploit traffic.
- Never upload a webshell or request an attacker-written PHP file.
- For state-changing plugin tests, use a lab clone and explicit authorization.
- Evidence: plugin slug/version, endpoint, response status, and the fixed
  version or absence of a patch. Redact cookies and nonces.
