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

### Per-step invariants

A step may carry its own `invariants`. They are checked immediately after that
step's 2xx response:

```json
{"id": "coupon", "method": "PUT", "path": "/rest/basket/6/coupon/CODE",
 "invariants": [{"op": "equals", "path": "applied", "value": 1}]}
```

`on_violation` controls the sequence:

- `continue` — record the finding and keep running (useful for read-only checks
  and for seeing downstream consequences)
- `stop` — record the finding and abort the sequence (default for POST/PUT/
  PATCH/DELETE, because continuing from an unexpected state produces noise)
- default for GET/HEAD is `continue`

Set it per step or on the flow:

```json
{"name": "coupon-stacking", "on_violation": "continue", "steps": [...]}
```

## Live proof — Juice Shop

The sequence was extended past the basket API to checkout and order history:

```json
"steps": [
  {"id": "add", "method": "POST", "path": "/api/BasketItems",
   "body": {"BasketId": 6, "ProductId": 1, "quantity": 1},
   "extract": {"item": "data.id"}},
  {"id": "neg", "method": "PUT", "path": "/api/BasketItems/{item}",
   "body": {"quantity": -1}},
  {"id": "checkout", "method": "POST", "path": "/rest/basket/6/checkout",
   "body": {"couponData": null, "orderDetails": {"paymentId": 1,
            "addressId": "{address}", "deliveryMethodId": 1}}},
  {"id": "orders", "method": "GET", "path": "/rest/order-history"}
],
"invariants": [
  {"op": "min", "path": "data.0.totalPrice", "value": 0,
   "severity": "CRITICAL"}
]
```

Result:

```
[CRITICAL] Invariant violated: negative-quantity-checkout (baseline)
           data.0.totalPrice min 0; actual=-1 (expected >= 0)
```

Checkout accepted the negative quantity and the order record showed
`totalPrice: -1` with a line `total: -1.99`. This is a payment bypass, not
just an input-validation bug. The earlier basket-only check is HIGH; the
checkout/order check is CRITICAL.

## Coupon stacking pattern

Apply the same coupon twice, then read the total. `apply2` uses
`on_violation: continue` so the sequence reaches the total check:

```json
"steps": [
  {"id": "apply1", "method": "GET", "path": "/coupon/apply",
   "invariants": [{"op": "count_max", "path": "appliedCoupons", "value": 1}]},
  {"id": "apply2", "method": "GET", "path": "/coupon/apply",
   "on_violation": "continue",
   "invariants": [{"op": "count_max", "path": "appliedCoupons", "value": 1,
                   "severity": "HIGH"}]},
  {"id": "total", "method": "GET", "path": "/coupon/total",
   "invariants": [{"op": "min", "path": "total", "value": 10,
                   "severity": "HIGH"}]}
]
```

Three verified behaviours:

| Behaviour | Result |
|---|---|
| Second application doubles the discount | HIGH on `apply2`, HIGH on `total` |
| Second application rejected | 0 findings; total is not read |
| Second application accepted but not doubled | 0 findings; total passes |

The test uses a synthetic coupon endpoint; Juice Shop's coupon codes are
server-side and were not confirmed live. The sequence and invariant shape are
the reusable part.

## Race config inference

`race_infer.py` drafts a barrier-synchronized race config from the store:

```bash
python3 race_infer.py --store output/transactions.db -o race.draft.json
```

It selects a successful one-shot `POST`/`PUT`/`PATCH` (checkout, redeem,
claim, transfer, ...), pairs it with a plausible GET state read (`order-history`,
`balance`, `wallet`, ...), and drafts:

- `expect_successes: 1`
- `read` + a `delta` invariant (order count +1, balance -1)
- `allow_state_change: false`

The draft is inert until reviewed. Change the body/read paths, keep the
invariant the application must satisfy, then enable the state-change gate.

Live validation (Juice Shop checkout):

```json
{
  "allow_state_change": false,
  "concurrency": 4,
  "requests": [{
    "method": "POST",
    "path": "/rest/basket/6/checkout",
    "expect_successes": 1,
    "read": {"method": "GET", "path": "/rest/order-history"},
    "invariants": [{"op": "delta", "path": "data", "value": 1}]
  }]
}
```

The inferred delta is **1**, not the concurrency (4). Running the approved
draft produced 4 successes and a `data delta 1` violation, i.e. the invariant
caught the duplicate-order race rather than passing on it.

## Safety

- `allow_state_change: true` is mandatory for the module.
- Use a disposable identity and clean up created objects.
- Inference drafts are inert; do not run an inferred write flow without
  reviewing the body and paths.
- The invariant DSL has no `eval`; it can only compare data.
