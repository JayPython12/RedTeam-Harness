# Payload catalog

Data-driven payloads for the harness. Each file is one attack surface.

Schema:

```yaml
surface: xss
version: 1
entries:
  - id: xss-modern-input-focus
    payload: '<input autofocus onfocus=alert(1)>'
    context: html_text
    tags: [modern, event-handler]
    risk: read
    expected: dialog
    notes: Modern autofocus handler.
```

Required per entry: `id`, `payload`.
Optional: `context`, `tags`, `risk`, `expected`, `notes`, `source`.

Rules:

- `id` is unique within a surface.
- `payload` is unique within a surface.
- `risk` is one of `read`, `oob`, `credential`, `state_change`, `financial`,
  `destructive`.
- Tags are lowercase; use `aggressive`, `oob`, `waf-bypass`, `mxss`,
  `event-handler`, `framework`, `db-specific`, `nosql`, `metadata`,
  `parser-bypass`, etc.

Profiles:

| Profile | Includes |
|---|---|
| `safe` | `risk: read` only, no `aggressive` tag |
| `standard` | everything except `aggressive`, `destructive`, `financial` |
| `aggressive` | everything |

The loader is `payload_lib.py`, not a package named `payloads`:

```bash
python3 payload_lib.py --list-surfaces
python3 payload_lib.py --surface xss --profile safe --tags modern
python3 payload_lib.py --surface ssrf --tags metadata --json
```

`payloads/` is data only. Modules can adopt it incrementally; `injection`,
`ssrf`, and `graphql_authz` still carry their in-code lists for now.
