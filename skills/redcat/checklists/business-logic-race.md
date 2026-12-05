# Business logic and race conditions

> Distilled from RedCat skills: `business-logic` (reference, no license),
> `race` (MIT, copied), `brute-force-ratelimit` (reference). This is our own
> checklist, not upstream text.

## Hypotheses

- The client controls price, quantity, currency, discount, fee, or total.
- Negative/zero/fractional values or rounding create credit.
- Coupons, referrals, trials, or rewards can be stacked, reused, or replayed.
- A multi-step workflow can be skipped, reordered, or replayed.
- Check-then-act is not atomic (withdrawal, coupon, OTP, signup, vote).
- Idempotency keys are missing or not bound to the user/operation.
- Rate limits are per-IP only and bypassable with headers or concurrency.

## Checks

1. Price/quantity: negative, zero, huge, fractional, currency mismatch, and
   client-supplied totals. Compare the order/quote before and after.
2. Coupons/referrals: stack, reuse, self-refer, apply after expiry, apply to a
   different user, and replay the same code concurrently.
3. Workflow: skip KYC/2FA/approval, jump to the final step, replay a completed
   step, and change the step order.
4. Race: send N identical requests with a barrier (single-packet/HTTP2 where
   possible). Test coupon redemption, withdrawal, transfer, OTP validation,
   signup, and vote counts. Check invariants: balance, count, uniqueness.
5. Rate limit: test per-IP headers (`X-Forwarded-For`, `X-Real-IP`), param
   normalization, and concurrent requests. Distinguish hard lockout from soft
   throttling.
6. Compare server state before/after; do not rely on the UI.

## Evidence

- Before/after balances, order totals, duplicate objects, or invariant
  violations.
- The minimal request sequence and concurrency count.
- Stop at the first proof; do not drain funds, spam users, or exhaust quotas.

## Harness modules

`business_logic`, `flow_engine`, `race_engine`, `race_smuggling`,
`api_advanced`, `captcha`, `bizlogic`.
