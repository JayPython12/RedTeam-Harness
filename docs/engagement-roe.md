# Engagement scoping and rules of engagement

This is a checklist, not legal advice. It complements `scope.yaml`,
`mission.yaml`, and the enforcement in `scope.py`/`mission.py`: the YAML files
are the machine-enforced target and behaviour boundaries, this document is the
human agreement behind them. Fill it in before any scan that touches a target
you do not own.

Structure adapted from The BlackHAT Roadmap, Phase 6 §4 (CC BY-SA 4.0); wording
and harness-specific fields are original. See `docs/methodology-sources.md`.

## 1. Pre-engagement questionnaire

Send this to the authorizing party and keep the answers with the engagement
record. Anything not explicitly authorized is out of scope.

### Authorization

- Legal entity that owns the target:
- Authorized signatory, title, and date:
- Contract / SOW / bug-bounty program reference:
- Written authorization stored at (path or ticket):
- Emergency contact (name, direct number, 24/7):
- Abort phrase or stop signal:

### Technical scope

- Hosts, CIDRs, URLs, and API bases in scope:
- Hosts and paths explicitly excluded:
- Cloud accounts/subscriptions in scope:
- Third-party services in scope (payment, analytics, identity providers):
- Environments: production / staging / lab (name them):
- State-changing tests authorized? (create, update, delete, invite, upload)
- Denial-of-service or load testing authorized? (default: no)
- Out-of-band callbacks authorized? Which domain/provider?
- Credentials supplied, and their permissions:
- Rate limit and quiet hours:

These map to `scope.yaml` as `in_scope`, `exclude`, `window`, `max_rps`, and
`assessment.authorization`, and to `mission.yaml` as `authorization`,
`allowed_risk`, `allowed_modules`, `stop_file`, and `budget`. State-changing
modules stay off unless the engagement explicitly opts in and the mission
allows `state_change` (plus `financial`/`destructive` where relevant).

### Data handling and evidence

- Sensitive data classes that may be encountered (PII, PHI, PCI, secrets):
- Rule: record type and location, never the content, unless the client asks
  for a redacted sample.
- Where evidence is stored, who can read it, and when it is destroyed:
- Password/token handling: no plaintext secrets in reports, tickets, or chat.
- Test objects created on the target: who owns cleanup, and by when?
  (`ledger.py` records them.)

### Detection and escalation

- Is the blue team / SOC aware of the test? Yes / No (blind)
- Deconfliction contact and check-in cadence:
- What happens if the target raises an incident:
  stop and call / continue and observe (choose one in writing)
- What happens if law enforcement is contacted:
- Stop conditions: service instability, data loss, unexpected access to
  another tenant, or any request from the client to halt.

## 2. Rules of engagement (fill-in)

```
Engagement:        <id>
Client:            <entity>
Tester:            <name / company>
Window:            <start> .. <end>, <hours>, <timezone>
Authorized by:     <name>, <title>, <contract ref>
Emergency:         <name>, <phone>

Authorized:
  - <hosts / APIs / accounts>
  - <test classes: authz, injection, business logic, ...>
  - <state-changing tests, if any>
  - <OOB provider, if any>

Prohibited:
  - Any host or path not listed above
  - Real data exfiltration; use synthetic records only
  - Destructive payloads, ransomware simulation, or wiper behaviour
  - Denial of service, stress testing, or unbounded fuzzing
  - Pivoting into third-party infrastructure
  - Social engineering or physical access (unless separately authorized)

Stop immediately if:
  - The client invokes the abort phrase
  - A test causes instability, data loss, or access outside the agreed scope
  - You are asked to stop by the client or by law enforcement

On stop: cease traffic, preserve logs, notify the emergency contact, and do
not resume without written approval.
```

## 3. Before the first request

- [ ] Authorization reference and signatory recorded.
- [ ] `scope.yaml` contains every host, exclusion, window, and rate limit.
- [ ] Credentials belong to the client and are stored outside the repo.
- [ ] State-changing modules, uploads, invites, and OOB are explicitly allowed
      or disabled.
- [ ] A baseline run with read-only modules has completed.
- [ ] Coverage/test-object ledger paths are writable and backed up.
- [ ] The client knows how to reach you during the window.

## 4. Report and close-out

The harness report already carries the engagement header, findings, evidence,
coverage outcomes, attack paths, and the test-object ledger. Before delivery:

- [ ] Every finding has a stable ID, severity rationale, and replayable request.
- [ ] Secrets are redacted (`redact.py`); no tokens or passwords in the report.
- [ ] Candidate-only results are labelled as candidates, not confirmed.
- [ ] Coverage says what was tested, what was not, and why.
- [ ] Created objects are listed with cleanup status.
- [ ] Remediation owners and re-test scope are agreed.
- [ ] Debrief scheduled; re-test uses `retest.py` against the fixed build.
- [ ] Evidence retention/destruction matches the agreement.

## 5. Re-test

- Re-run only the findings marked fixed, plus the regression modules that
  produced them.
- Keep the same scope, rate limit, and identities as the original run.
- Report fixed / still present / not reproducible separately; do not silently
  drop a finding that no longer reproduces.
