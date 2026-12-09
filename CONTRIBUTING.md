# Harness conventions

## Scope enforcement

    python3 harness.py -t <url> --scope scope.yaml --max-rps 10

Every HTTP request goes through a `requests.Session.request` guard and is
checked against `in_scope` / `exclude` before it is sent. Explicit targets
outside scope exit 2; a closed or not-yet-open window exits 2. `--max-rps`
spaces all requests globally.

Limits: raw-socket modules (`desync`, `websocket` handshakes) bypass the
request guard. Their top-level targets are still checked before dispatch, but
derived raw hosts are not. That is documented, not hidden.

## Seeded endpoints

    python3 harness.py -t https://api.example.test \
      --endpoints endpoints.txt --modules cors

One path or URL per line, `#` comments allowed. CORS tests seeded endpoints
first and skips its broad defi/CSRF sweep when seeds are supplied, so an
engagement can name the endpoints that matter instead of crawling.

## Running the suite

    python3 verify_all.py

Runs every `verify_*.py` with a per-suite timeout and summarises. This is
the gate: a change is not done until the suite is green. The end-to-end
test (`verify_harness_e2e.py`) covers CLI -> dispatch -> finding -> report.

Install the secret-scanning pre-commit hook once per clone:

    ./scripts/install-hooks.sh

`verify_no_secrets.py` scans tracked source and config files for high-signal
token shapes. `python3 verify_no_secrets.py --all` includes test/example
fixtures for a manual audit; use gitleaks for full git-history scanning.

## Vetting a module

A module is "vetted" only when BOTH hold:

1. A local behavioural test exists that varies the input the detector
   branches on, and passes.
2. `harness.py --modules <name>` prints `SCAN COMPLETE` under budget
   against the target.

`py_compile && echo OK` is NOT a success signal.

## Patches that touch code

- Assert every string-replace anchor exists; abort if zero edits landed.
- After patching: `import` the module, re-run the behavioural test,
  then run against the target.

## Differential baselines

A detector that fires on "suspicious response" must also fire on
"response differs between injected request and benign control."
`defi` and `desync` false positives were the same missing control.
`test_tete` Rule A in `modules/desync.py` must NOT be tightened — a
4xx extra response is real signal (verified 2026-11-26, evidence in
`output/desync_repro/`).

## Dispatcher contract

`harness.py` filters kwargs by each module's `run()` signature. A new
flag must be (1) added to `candidate_kwargs` and (2) declared in the
module's `run()` signature. Only one of the two is a silent no-op.

## Reachability exceptions

Every module in `MODULES` should call `probe_reachable` before scanning,
except two, by design:

- `recon` — its job is to discover whether anything is live. A dead apex
  must not abort subdomain enumeration, which may still find live hosts.
- `defi_poc` — its "target" is the fork RPC, not the web target; it probes
  `rpc_url` directly (non-HTTP transports are left to forge).

`verify_reachability.py` asserts the dead-target `[SKIP]` contract for all
generic modules.

## Verification anchors

A verification step is only as reliable as the string it searches
for. Every `grep`-based check must be paired with a positive control
(search for a string you know is present) to confirm the check itself
works.

Examples of anchor mismatches from this session:

- `_timed` patch: `src.replace("def run(url, findings, options):", …)`
  didn't match (real signature was different) but the appended loop
  was added anyway → NameError at import.
- Rule A comment restore: guard searched for `404 is MEANINGFUL` but
  the comment text says `4xx 'extra' … is MEANINGFUL` → false "not
  landed" report while the comment was already present.

Rule: before running a `grep`-based verification, run the same
`grep` against the known-good state and confirm it returns what you
expect. If the anchor itself is wrong, no amount of re-running the
check will tell you.

## Slices need bounded assertions, not just "faster"

Every time a loop is sliced for a time budget (COMMON_ID_PARAMS[:N],
GIT_PATHS[:8], BACKUP_FILES[:3]), the test must assert the *sliced*
behaviour is still sufficient, not just that the slice is faster.

Example: test_param_idor's test_range was sliced 5 -> 2 to fit the
budget. The bounded case "serve user_id=2 AND user_id=3, expect
exactly 2 findings" then failed (got 1) — because test_range=2 with
own_id=1 only tests {2} after the self-skip. That's a real detection
gap: user_id=3 would never be tested on a real target.

Fix: test_range=3 (still 78% fewer requests than 5, but covers
adjacent-user ids), not loosening the test to accept 1.

## When a safety check reports "missing," verify the anchor first

The grep anchor itself can be wrong. "404 is MEANINGFUL" doesn't match
a comment that says "4xx 'extra' response is MEANINGFUL".

When a verification returns 0, first test whether the string exists
in a slightly different form:

    git show HEAD:file.py | grep -c "MEANINGFUL"
    git show HEAD:file.py | grep -c "4xx"

If the broader grep finds it and the specific one doesn't, the check
was wrong, not the file. This pattern has caused multiple false
regressions in this session.

Verified 2026-11-27: three separate "desync comment missing" scares
were all caused by checking for "404 is MEANINGFUL" when the comment
says "4xx 'extra' response is MEANINGFUL".
