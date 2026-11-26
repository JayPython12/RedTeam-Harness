# Harness conventions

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
