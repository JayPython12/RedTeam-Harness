# Reporting and evidence

> Distilled from RedCat skill: `bug-bounty-methodology` (MIT, reference) and
> RedCat's case-ledger/report-gate model. This is our own checklist, not
> upstream text.

## The three-role evidence chain

Every confirmed finding needs:

1. **Observation** — what you saw (request, response, screenshot, log).
2. **Reproduction** — the minimal sequence from a clean session/account.
3. **Impact** — the concrete security effect (read another user's object,
   logged in as victim, OOB callback, state change).

If any role is missing, the finding is `inconclusive`, not confirmed.

## Before writing

- [ ] Scope: asset is in scope; exclusions checked.
- [ ] Authorization: engagement window and rules of engagement checked.
- [ ] No third-party data, no persistence, no destructive action.
- [ ] Test objects recorded and cleaned up (`ledger.py`).
- [ ] Finding is reproducible from a clean session.
- [ ] Severity matches the program's language, not just CVSS.
- [ ] Chain edges are observed, not theoretical.

## Case ledger workflow

```bash
python3 case_ledger.py init case/
python3 case_ledger.py hypothesis case/ --text "..." --revisit "..."
python3 case_ledger.py evidence case/ --hypothesis H-... --role observation --file raw/obs.txt
python3 case_ledger.py evidence case/ --hypothesis H-... --role reproduction --file raw/repro.sh
python3 case_ledger.py evidence case/ --hypothesis H-... --role impact --file raw/impact.txt
python3 case_ledger.py verdict case/ --hypothesis H-... --status confirmed --finding F-...
python3 case_ledger.py verify case/ --report
python3 triage.py output/reports/findings_*.json -o triage/ --verify-report --case case/
```

## Writing

- Title: asset + vulnerability + impact.
- Summary: one paragraph a triager can act on.
- Steps: numbered, exact requests, placeholders for secrets.
- Evidence: redacted excerpts, not raw dumps.
- Impact: who can do what, from where, with what preconditions.
- Remediation: specific and testable.
- Attach the minimal PoC, not scanner output.

## Harness modules

`case_ledger.py`, `triage.py`, `findings.py`, `retest.py`, `redact.py`,
`ledger.py`.
