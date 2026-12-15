# Balance & Transactions (Phase 1: local store)

**Status: Phase 1 store only, awaiting test run and owner
review (December 15, 2026).** Not integrated with any
other service. Not production-ready.

Code: `control-plane/services/balance_service/`.
Tests: `tests/test_balance_store.py`.

## What exists

A standalone SQLite double-entry ledger, meant to be the
only authoritative monetary store in this design. Its
database is a logical, separate file. It is not a deployed
service: there is no RPC, no network endpoint, no service
identity and no live data.

### Amounts

- Integers only, counted in subunits of an asset.
- Each asset has a precision, fixed when the asset is
  defined. The approved initial precision is 9 decimal
  places (1 unit = 1,000,000,000 subunits). Other
  precisions (0 to 18) can be configured per asset or per
  store. No currency or experiment policy is built in.
- Floats, booleans, strings, Decimals, zero, negative
  values and values above 2^63 - 1 are refused.
- No rounding. `to_subunits` converts a decimal string
  only when it is exact. Conversion from external prices
  is out of scope.
- Arithmetic is done in Python with overflow checks, never
  in SQL. The schema also requires stored amounts to be
  integers, since SQLite turns an overflowing integer
  expression into a floating-point value.
- Each asset has a `max_supply` (at most 2^63 - 1).

### Accounts and balances

- `agent` and `system` accounts start at zero.
- One `issuance` contra account per asset, created with
  the asset. Its balance is minus the outstanding supply.
  It is used only for explicit issuance and for
  compensations of an issuance. It can never pay a
  transfer or hold.
- For agent and system accounts:
  - `posted` is the net of committed postings.
  - `held` is the sum of open holds.
  - `available` is `posted - held`.
  - `posted >= 0` and `0 <= held <= posted` always hold.
    They are checked before every write and again by
    database constraints. There is no overdraft, debt,
    subsidy or negative-balance exception.

### Operations

| Operation | Effect |
|---|---|
| `define_asset`, `open_account` | Explicit setup (`setup` capability). Repeating them with the same values is safe. Different values are refused. |
| `issue` | Needs the `issue` capability and a `funding_ref` for an authorized owner or system funding operation. Each `funding_ref` can be used once per asset. |
| `transfer` | Needs `amount <= available`. |
| `hold` | Reserves available funds for one fixed payee. No money moves. The hold exists once: a hold row plus the `held` counter. |
| `capture` | One capture per hold, `0 < amount <= hold`. Posts the captured amount to the payee and releases the rest. Final. |
| `void` | Releases the whole hold. Final. |
| `compensate` | Explicit correction (`correct` capability). Refers to an earlier issue, transfer or capture and posts the reverse, up to the amount not yet compensated. The reversed party must have the amount available. |

Every operation records:

- operation type and category
- initiator and actor
- payer and payee
- asset and amount
- references
- timestamps
- request id and request digest

Postings are balanced and use one asset. The operation,
its posting, the balance changes, the hold change and its
event are written in one SQLite transaction
(`common/dbutil.transaction`, `BEGIN IMMEDIATE`).

Operations, postings, accounts and assets cannot be
changed or deleted. Holds can only move from open to a
final status.

### Idempotency

Request ids are supplied by the caller and are scoped to
the trusted initiator. They are bound to a digest of the
normalized request, including the actor.

- The same request returns the original stored receipt,
  with no new posting or event. This also works after a
  restart or a lost response.
- A different request with the same id is refused.
- Refused requests are not recorded and can be retried.

### Verification

`verify()` rebuilds everything from the history, using
Python integers, and checks:

- every posting is balanced
- each operation is linked to its posting, hold, receipt
  and event
- posted and held balances match the history
- no balance breaks the limits above
- supply is conserved per asset
- no operation is compensated beyond its amount
- each asset has exactly its `balance.asset_defined` event,
  and each opened agent or system account exactly its
  `balance.account_opened` event. Both have the expected id,
  type, actor, timestamp and payload (asset code, precision,
  max supply, issuance account id; account id, asset, kind,
  owner), compared against the stored asset or account row.
  The issuance contra account is created with its asset and
  has no event of its own. Setup events without a matching
  row, and events of unknown type, are reported.

The payload's `initiator` is not stored in the setup rows,
so only its presence and form are checked, not its value.

`verify()` only reads one consistent snapshot. It finds
missing, changed or extra rows. It is not tamper-proofing:
anyone with write access to the database file can rewrite
history and events consistently, and it does not protect
against real disk failures.

### Interrupted transactions

The shared transaction helper (`common/dbutil.py`) rolls
back an open transaction on any exception, including
`KeyboardInterrupt` and `SystemExit` raised during the
writes or during COMMIT, and then re-raises the original
exception. The connection is usable again and nothing is
partly written. If COMMIT already succeeded, nothing is
rolled back; the caller recovers the result by replaying
the request.

### Local event records

Each committed operation, and each asset or account
setup, writes one event into the store's own
`audit_outbox` table, in the same transaction. Event ids
are derived from the operation id. The table layout
matches the Account & Authority outbox, so the same relay
pattern can be used later.

**These events are not delivered anywhere.** No relay is
running, and nothing here has reached the Trusted Log.

## Trust model

The store trusts the `TrustedCaller` context it is given.
Its capability and ownership checks only limit what each
caller may do. They are not authentication or
authorization security. Verified identity and
authorization must come from a future service boundary.

## Not in this phase

- RPC or network access, deployment, service identities
- integration with Auth, the Gateway or the Trusted Log
- event delivery
- external revenue, provider overruns, real settlement
- paid-service endpoints, orders, fulfilment, Provenance
  queries, real billing
- currency conversion
- hold expiry

## Future integration blockers

- **Verified caller identity and authorization** at the
  service boundary (Account & Authority) before any
  method is reachable from outside the store.
- **Trusted Log delivery.** This needs a relay, a log
  writer role for this producer, and a reserved `balance.`
  event namespace in the log. None of these exist, and
  adding them changes Trusted Log and service
  configuration.
- **existence-granted issue #13.** No independent
  emergency mechanism covers a whole-database failure.
  For this store, a database that cannot commit refuses
  every operation. That is safe for funds, but nothing
  else records or enforces anything while it lasts.
- **Spending that has already happened.** The existing
  Auth inference budget (`usage_reserve` / `usage_settle`)
  is separate and can settle above what was reserved.
  This store will not record such an overrun as a negative
  balance or as debt. A system policy must decide how
  external overruns are recorded and reconciled. Until
  then, the two budgets are not reconciled.
- Hold expiry and cleanup of abandoned holds.
- Real-disk, I/O and corruption failures. Failures are
  only simulated, with triggers and a wrapped connection.
  Interruptions are simulated by raising `KeyboardInterrupt`
  or `SystemExit` in-process; a killed process or power loss
  is left to SQLite's own journal recovery and is not tested
  here. Damaged setup events are simulated by dropping the
  outbox guards in disposable test databases only.
