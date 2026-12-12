# Concurrent checkout creates duplicate orders (double-spend race)

| | |
|---|---|
| **Target** | OWASP Juice Shop (local Docker lab, `http://127.0.0.1:3000`) |
| **Date** | 2026-12-12 |
| **Severity** | **CRITICAL** |
| **Class** | Race condition / TOCTOU — duplicate checkout (double-spend) |
| **Status** | Confirmed; 4 concurrent requests created 4 orders |

## Summary

Four concurrent `POST /rest/basket/<id>/checkout` requests for the same basket
all returned `200` and created four separate orders. Checkout is not an atomic
state transition: the basket is not locked or marked consumed before the order
is written. A user can be charged multiple times, or receive duplicate
fulfilment, from one basket.

## Reproducer

```http
# 1. Authenticate and create an address
POST /rest/user/login
POST /api/Addresss

# 2. Add one item
POST /api/BasketItems
{"BasketId": 6, "ProductId": 5, "quantity": 1}

# 3. Fire four checkouts concurrently (same basket, same address)
POST /rest/basket/6/checkout
{"couponData": null,
 "orderDetails": {"paymentId": 1, "addressId": 7, "deliveryMethodId": 1}}

# 4. Read order history
GET /rest/order-history
```

The race configuration used `concurrency: 4`, barrier synchronization, and
`expect_successes: 1`.

## Observed

```text
[CRITICAL] Race condition: 4 successes, expected 1
           (POST /rest/basket/6/checkout)
```

Order history:

```json
{
  "count": 4,
  "orders": [
    {"orderId": "7dbd-4aaefecc198950e9", "totalPrice": 3.98, "productCount": 1},
    {"orderId": "7dbd-c9175b82c807bc31", "totalPrice": 3.98, "productCount": 1},
    {"orderId": "7dbd-b4fef3562af49751", "totalPrice": 3.98, "productCount": 1},
    {"orderId": "7dbd-91136ae940bbcf7c", "totalPrice": 3.98, "productCount": 1}
  ]
}
```

## Invariant

> At most one checkout may succeed for a given basket, and at most one order
> may be created.

Observed: 4 successes, 4 orders. The invariant is violated.

## Impact

- Duplicate charges for a single basket.
- Duplicate orders and fulfilment, inventory and accounting corruption.
- In a real storefront this is direct monetary loss and a customer-trust issue.

## Remediation

1. Make checkout an atomic state transition: lock the basket row
   (`SELECT ... FOR UPDATE`) or use a compare-and-set on a `checkedOut` flag.
2. Add a unique constraint or idempotency key on `(basket_id, checkout)` so a
   second request cannot create a second order.
3. Return the existing order for a replay instead of creating a new one.
4. Re-test with barrier-synchronized concurrent requests.

## Evidence

- Race config: `docs/reports/evidence/race-checkout.json`
- Harness output: `docs/reports/evidence/race-checkout.log`
- Order history: `docs/reports/evidence/race-order-history.json`
- Implementation: `modules/race_engine.py`, `invariant.py`

The lab is disposable; the four test orders remain in its database and are not
customer data.
