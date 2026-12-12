# State / flow inference

Phase 2 finale: infer sequences from observed traffic, then assert that the
state after a sequence stays within its invariants.

## Inference

```bash
python3 flow_infer.py --store output/transactions.db -o flow.draft.json
```

The draft groups transactions by identity/source, finds response scalars
(ids, uuids) that reappear in a later request path or JSON body, and emits a
step sequence with `{variable}` substitutions and `extract` maps.

The draft is inert (`allow_state_change: false`) until reviewed. Inferred
steps are a starting point, not proof: confirm the order, remove unrelated
requests, and add the invariant that must hold.

## Invariants

`invariant.py` evaluates data-only assertions on the final response (and the
baseline body for before/after checks):

| op | meaning |
|---|---|
| `equals` / `not_equals` | exact value |
| `max` / `min` | numeric bound |
| `count_max` / `count_min` | array/object/string length |
| `unique` | list items must be unique |
| `unchanged` / `changed` | compare against the baseline body |

Example: a basket quantity must not go negative.

```json
{
  "allow_state_change": true,
  "flows": [{
    "name": "negative-basket-quantity",
    "expect": "allowed",
    "steps": [
      {"id": "add", "method": "POST", "path": "/api/BasketItems",
       "body": {"BasketId": 6, "ProductId": 1, "quantity": 1},
       "extract": {"item": "data.id"}},
      {"id": "neg", "method": "PUT", "path": "/api/BasketItems/{item}",
       "body": {"quantity": -1}}
    ],
    "invariants": [
      {"op": "min", "path": "data.quantity", "value": 0, "severity": "HIGH"}
    ]
  }]
}
```

Invariants are only evaluated when the final step is 2xx; a rejected flow is
not an invariant violation.

## Live proof — Juice Shop

```
[HIGH] Invariant violated: negative-basket-quantity (baseline)
       data.quantity min 0; actual=-1 (expected >= 0)
```

Juice Shop accepted `quantity: -1` and returned `-1` for the basket item.
This is the flow class the earlier BOLA/SQLi modules do not cover.

## Safety

- `allow_state_change: true` is mandatory for the module.
- Use a disposable identity and clean up created objects.
- Inference drafts are inert; do not run an inferred write flow without
  reviewing the body and paths.
- The invariant DSL has no `eval`; it can only compare data.
