# Decision layer

Phase 2 turns the observation graph into a testing order and a verdict.

## Route ranking

`route_rank.py` scores every route before modules see it:

- `+40` object-shaped (numeric path, id/account/order/basket parameter)
- `+25` state-changing (POST/PUT/PATCH/DELETE)
- `+20` sensitive path (`admin`, `billing`, `wallet`, `export`, ...)
- up to `+30` parameter density
- `+10` from runtime/HAR traffic rather than static guesses
- `+5` identity-bound
- penalties for landing pages, numeric-only paths, streaming, destructive

`injection` and `authz` consume the ranked list and still apply their own
safety filters (GET-only triage, unsafe-path skip). Ranking changes order,
not scope.

## Semantic oracle

`oracle.py` replaces byte comparison with:

- volatile-field normalisation (timestamps, nonces, UUIDs, request IDs)
- sensitive-key classification (email, phone, token, balance, wallet, KYC)
- explicit verdicts:
  - `bola` — tester got owner-equivalent JSON, anonymous denied
  - `candidate` — tester got a 2xx with sensitive fields, anonymous denied
  - `unauth` — anonymous got owner-equivalent JSON with sensitive fields
  - `public` — anonymous got the same JSON, but no sensitive fields
  - `none` — no baseline or no differential

Only `bola`/`unauth` are CRITICAL; `candidate` is HIGH. `public` is not a
finding by itself.

## Object creation

`object_plan.py` drafts an `objects.json` from observed traffic:

```bash
python3 object_plan.py --store output/transactions.db -o objects.draft.json
```

It finds a successful JSON `POST` and a matching numeric `GET`, extracts the
id path from the response, and templates the read route (`/api/orders/{id}`).
The draft is inert (`confirm: false`, `allow_state_change: false`) until an
operator reviews the body/paths and enables both gates. `objects` then runs
create-as-owner → read-as-tester → read-as-anonymous → cleanup.

## Provisioning

`--provision provision.json` creates owner/tester accounts (signup + email
verification + login) and writes `<output>/identities.json`. Requires
`confirm` and `allow_account_creation` in the config, plus a scope file.
CAPTCHA/phone/KYC flows stay manual.

```bash
python3 harness.py -t https://app.example --scope scope.yaml \
  --provision provision.json \
  --auto-routes --runtime --auto-authz \
  --modules injection,authz --max-rps 3 -o output/
```
