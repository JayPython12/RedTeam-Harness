# Non-bounty assessments

The harness is engagement-agnostic. A bug bounty program is optional; what is
required is authorization for every host in the scope file.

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

## Rules that still apply

- Only assets covered by the authorization may be tested.
- “Out of scope for a bounty” does not mean authorized.
- Do not use credentials or data you do not own.
- Keep rate limits and stop conditions from the engagement.

Fill in `docs/engagement-roe.md` before the first request. `scope.yaml` is the
enforced boundary; the ROE records authorization, data handling, escalation
and stop conditions that the tool cannot infer.
