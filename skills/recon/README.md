# Recon skill addenda (2026)

Focused updates to the upstream `uphiago/recon-skills` playbooks, kept here as
reference checklists. They are original adaptations, not verbatim copies, and
are MIT-compatible with the upstream pack (see `SOURCE.md`).

| File | Purpose |
|---|---|
| `hunt-deserialization/SKILL.md` | React Server Components, Ruby deserialization/regexp, Django4Shell |
| `hunt-wordpress/SKILL.md` | Confection Cable and WP Rocket 2026 plugin RCEs |
| `wordpress-plugin-hunt/SKILL.md` | Version-first plugin enumeration and CVE mapping |
| `hunt-http-smuggling/SKILL.md` | NGINX2Root HTTP/2 and HTTP/3 variants |

## Safety

- Authorized scopes only. These are detection and verification notes, not
  exploit kits.
- Prefer version/feature checks and benign canaries. Do not send RCE payloads,
  file-write payloads, or resource-exhaustion frames to production.
- State-changing checks (plugin deletion, file writes) require explicit
  authorization and a disposable test instance.
- CVEs and fixed versions change. Re-check the vendor advisory before reporting.

Last verified: 2026-12-11.
