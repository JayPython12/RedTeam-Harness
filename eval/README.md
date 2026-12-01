# Eval harness

Starts a local app in four modes and scores detection:

| Mode | Purpose |
|---|---|
| `vulnerable` | BOLA, alg=none JWT, SQLi, legacy API auth bypass, prompt leak, upload execution, payment skip |
| `fixed` | same routes with checks enforced |
| `spa` | catch-all 200 HTML shell (soft-404 noise) |
| `public` | public-by-design data and a version with identical behavior |

```bash
python3 eval/eval_run.py --json eval/results.json
```

Metrics: TP / FP / TN / FN, precision and recall. Non-zero exit means a missed
vulnerable case or any fixed-mode/false-positive hit.

Current baseline: `TP=7 FP=0 TN=11 FN=0`, precision 1.0, recall 1.0.
