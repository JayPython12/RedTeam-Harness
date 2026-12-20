# Non-bounty assessments

The harness is engagement-agnostic. A bug bounty program is optional; what is
required is authorization for the assets you test. Use a scoped file for a
defined asset list, or explicit open mode (`mode: open` / `--unscoped`) when the
authorized engagement has no host allowlist.

## Scope file for a client/internal assessment

```yaml
engagement: acme-internal-2026
in_scope:
  - "app.acme.internal"
  - "10.20.0.0/24"
exclude:
  - "billing.acme.internal"
window: "2026-12-01T00:00:00Z/2026-12-15T23:59:59Z"
contacts: security@acme.example
max_rps: 5
assessment:
  type: client
  client: Acme Corp
  assessor: Your Name
  authorization: "SOW-2026-014, signed 2026-11-28"
  classification: Confidential
  methodology:
    - OWASP-WSTG
    - OWASP-API-Top10
    - PTES
```

Then run normally:

```bash
python3 harness.py -t https://app.acme.internal --scope acme.yaml \
  --identities acme-identities.json --modules all --profile stable
```

The Markdown report includes the assessment type, client, assessor,
authorization reference, classification and methodology.

## Open / unscoped assessments

When the engagement is an authorized pentest or vulnerability-discovery effort
without a host allowlist, open mode is explicit:

```yaml
engagement: acme-pentest-2026
mode: open            # or: unscoped: true
exclude:
  - "billing.acme.internal"
max_rps: 5
contacts: security@acme.example
assessment:
  type: client
  client: Acme Corp
  authorization: "SOW-2026-014, signed 2026-11-28"
  methodology:
    - PTES
    - OWASP-WSTG
```

or on the command line for a one-off internal assessment:

```bash
python3 harness.py -t https://app.acme.internal --unscoped \
  --max-rps 5 --identities acme-identities.json --modules all
```

Open mode removes only the `in_scope` host allowlist. Exclusions, the
engagement window, rate limits, request/DNS/socket/browser guards, stop file,
budget, audit chain, risk gates, and scope locks still apply. Leaving both
`--scope` and `--unscoped` off is refused. An open mission may omit `scope:`
when it sets `mode: open`; combining open mission mode with a scoped scope file
is rejected.

## Rules that still apply

- Only assets covered by the authorization may be tested.
- Open mode is not a substitute for authorization; record the SOW/ticket in
  `assessment.authorization` / mission `authorization` and the ROE.
- “Out of scope for a bounty” does not mean authorized.
- Do not use credentials or data you do not own.
- Keep rate limits and stop conditions from the engagement.

Fill in `docs/engagement-roe.md` before the first request. `scope.yaml` is the
enforced boundary; the ROE records authorization, data handling, escalation
and stop conditions that the tool cannot infer.
