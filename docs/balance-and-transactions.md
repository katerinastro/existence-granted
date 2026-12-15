# Balance & Transactions (Phase 1: local store)

**Status: Phase 1 store, plus opt-in Trusted Log delivery
and opt-in, read-only account reads bound to Account &
Authority identity (synthetic integration only), awaiting
test run and owner review (December 15, 2026).** No
monetary operation is reachable through Account &
Authority. Not integrated with the Gateway. Not
production-ready. Not deployed.

Code: `control-plane/services/balance_service/`.
Tests: `tests/test_balance_store.py`,
`tests/test_balance_log_integration.py`,
`tests/test_balance_account_reads.py`.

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
matches the Account & Authority outbox.

### Delivery to the Trusted Log (opt-in)

`delivery.py` sends committed events to the Trusted Log
after the fact. It uses the same relay as Account &
Authority (`common/outbox_relay.py`, extracted from the
Auth outbox without changing its behaviour) and the log's
existing stable-id receipts. No second delivery protocol
exists.

- **Post-commit, not a distributed transaction.** The
  Balance database stays the authoritative monetary
  store. A log outage, refusal, timeout or lost reply
  never changes balances, postings, holds or operations;
  the relay only updates the delivery columns of
  `audit_outbox` (status, attempts, last error, receipt),
  in short transactions, never while waiting on the
  network. Event content stays immutable.
- **Order and retries.** Events are sent in stream order.
  A transient failure keeps the event `pending`, retries
  with backoff and holds back later events. Each pass is
  bounded (batch size, per-send timeout, flush timeout).
- **At least once, recorded once.** The log stores each
  (producer, event id) once and answers a repeat with the
  original receipt, so a lost reply or a restart re-sends
  without creating a copy.
- **Receipts.** An event is marked `delivered` only when
  the receipt names its event id with a well-formed
  `seq`, `entry_hash` and `ts`. This checks the receipt,
  not the log: it does not prove the entry is in an
  intact chain. Use the log's `verify` for that.
- **Rejected.** A permanent refusal (for example an
  `event_id_conflict`) marks the event `rejected`. It is
  kept, cannot be deleted or edited, is reported, and is
  skipped. That leaves a gap in the log for that event.
- **Redaction.** Monetary events hold only identifiers
  and exact integers, and are never rewritten. If the
  shared redactor would change any part of one (a
  reference shaped like a token, a reference named like a
  secret), delivery rejects it locally without sending
  it, and the log would refuse it too. Such an event is
  then not in the Trusted Log at all.
- **Status.** `BalanceLogDelivery.status()` reports
  pending, delivered and rejected counts, the oldest
  pending event (id, type, attempts, last error) and the
  rejected events. It returns no payloads, amounts,
  actors, accounts or references, for delivered,
  rejected and pending events alike (covered by a
  regression test). It is an in-process call for owner/operator
  tooling; no RPC verb exposes it yet.

Delivery is off unless configured explicitly:

    service_users:
      balance: <unix user the Balance process runs as>
    balance:
      trusted_log_delivery: true

Without both, `BalanceLogDelivery` refuses to start, and
events stay `pending` in the Balance database. In
production it also refuses if the Balance uid is shared
with any other role, or the process does not run as that
uid. This is the same rule the Trusted Log applies to
every writer at startup, so the two cannot disagree.
The flag must be the boolean `true`; `"true"`, `1`,
`null` or a missing key count as off. The client
re-checks it before every delivery pass.

The Trusted Log enforces the same opt-in independently,
from its own configuration: without both settings it
refuses every `balance.*` append (`denied`), whatever
the client does, and the events stay `pending` here.

Optional tuning keys in `balance:` have the same names
and defaults as the Auth ones: `outbox_batch_size` (50),
`outbox_poll_seconds` (1), `outbox_retry_base_seconds`
(1), `outbox_retry_max_seconds` (300),
`outbox_flush_timeout_seconds` (2), plus
`outbox_send_timeout_seconds` (15). Unlike Auth, they
are checked strictly. The batch size must be an integer
from 1 to 10,000. Durations must be numbers above 0 and
at most 86,400 seconds. The retry maximum must not be
below the retry base. Any other `outbox_*` key counts as
a typo. A wrong value refuses delivery with a config
error instead of being converted or clamped. Auth's own
parsing is unchanged.

The shipped `control_plane.yaml` names no Balance user
and does not enable delivery.

See [Trusted Log](trusted-log.md) for the Balance
producer role and who may read monetary records.

### Account-scoped reads (opt-in, read-only)

`account_reads.py` lets an account read its own balances
and receipts, identified by Account & Authority. It is
internal and free. It is read-only and has no verb for
setup, issuance or any monetary change.

**Who is asking.** Account & Authority decides identity
and access. The Balance store decides amounts.

- The caller presents a `balance_read` token. Balance
  asks Auth's existing `introspect` verb, as the Balance
  uid over the auth socket, whether the token is valid
  for `balance_read` from the given source IP.
- Only the `account_id` Auth returns is used. It becomes
  the store's `TrustedCaller.principal`, with no
  capabilities (never `system`) and no actor.
- The execution id, display name and wallet (Balance
  account) id are never used as the identity. No request
  argument can name or override it; unexpected arguments
  are refused before Auth is asked.
- The store's existing checks decide access: the wallet
  owner (`owner_ref`) for balances; the initiator for
  receipts by request id; the initiator, payer owner or
  payee owner for operations. A wallet is linked to an
  account by opening it with `owner_ref` set to the Auth
  account id (setup, unchanged).

**Verbs** (`build_read_server`; arguments `token`,
`source_ip`, plus one of the following):

| Verb | Argument | Returns |
|---|---|---|
| `account_balance` | `account_id` (wallet) | one of the caller's own balances |
| `account_receipt` | `request_id` | the receipt of the caller's own request |
| `account_operation` | `operation_id` | an operation the caller took part in |

**Response contract.** Amounts are exact integers of
subunits, never floats, with the asset's `precision`.

- Balance: `account_id`, `asset_code`, `precision`,
  `posted`, `held`, `available`.
- Receipt, for any participant: `operation_id`,
  `op_type`, `asset_code`, `precision`, `amount`,
  `payer_account_id`, `payee_account_id`,
  `compensates_operation_id`, `created_at`, and
  `relation` (`initiator`, `payer`, `payee`). Captures
  and voids also have `hold_amount` and `released_amount`.
- The initiator also gets `request_id`, `category`,
  `refs` and `hold_id`.
- Never returned: owner refs, the initiator or actor
  principal, posting ids, event ids, funding refs,
  request digests, tokens or any credential. A
  counterparty sees the payer's and payee's wallet ids,
  but not the other account's identity, its request id,
  category or references.
- Receipts are read from the stored, immutable receipt,
  so the same question gets the same answer across
  repeats, replays and restarts.

**Errors** (stable codes): `unauthorized` (missing,
unknown, revoked or expired token, wrong capability or
source IP, system frozen; the reason is not given),
`auth_unavailable` (Auth could not be asked; nothing is
read), `not_found` (unknown, or not the caller's: the two
cannot be told apart), `bad_request`,
`balance_unavailable`, `denied` (not enabled, or an
unknown verb).

Reads are allowed while throttled and refused while
frozen. A freeze revokes every token, and unfreezing does
not revive them.

**Read-only connection.** The interface only accepts a
store opened with `BalanceStore.open_read_only`. That
connection never creates or migrates a database (a
missing file or another schema version is refused), is
opened by SQLite in read-only URI mode (`file:...?mode=ro`,
path percent-encoded), sets `query_only` on top as
defence in depth, and refuses setup and monetary methods
(`NotAuthorized`). Switching `query_only` off on that
connection still leaves it unable to write. Reads write
no event and change no row.

**Enablement.** Off unless configured explicitly, for
both the Balance process and Auth:

    service_users:
      balance: <unix user the Balance process runs as>
    balance:
      account_reads: true

The flag must be the boolean `true`. Both sides read it
through `common.config.balance_account_reads_enabled`.
With it, and only with it:

- Auth's owner verb `issue_token` accepts the
  `balance_read` capability (prefix `cpbrd_`, bound to an
  account and execution). Token refresh never mints it,
  so no automatic credential delivery includes it.
- The Balance uid may call Auth's `introspect`, and no
  other Auth verb. A uid that is only the Balance reader
  may introspect `balance_read` tokens only; any other
  capability is answered `capability_not_permitted`
  without reading anything.
- Auth enforces the opt-in when it receives a token, not
  only when it issues one: while it is off, `introspect`
  answers `capability_not_enabled` for `balance_read`, so
  tokens issued while it was on are refused. A
  `balance_read` token is valid only while its
  account/execution binding is still current and not
  blocked.
- In production, `BalanceAccountReads` also refuses if
  the Balance uid is shared with another role or the
  process does not run as it. Auth checks the same
  exclusivity independently and, if the uid is shared,
  refuses the opt-in as if it were absent.

`build_read_server` needs the internal caller role(s)
named explicitly. Each must be a configured role other
than Balance; in production each caller role's uid must
also belong to that role only. There is no default caller, and nothing
in the repository starts this server. The shipped
`control_plane.yaml` does not enable account reads, and
no token is issued automatically.

**Limits of this step.**

- Development mode (one shared uid) shows the plumbing
  over real sockets, not isolation. In that mode the
  Balance uid is also an ordinary introspect reader. The
  uid rules are tested with synthetic uids only.
- No listing of an account's wallets: the caller must
  know the wallet id.
- No history or statement queries, no pagination.
- Wallet ids of counterparties are visible to
  participants by design. If they must be private, that
  needs a separate decision.
- Not a distributed transaction: Auth and Balance are
  asked separately. A token revoked just after it was
  checked can still complete one read.
- Owner refs written before this step are compared as
  plain strings; nothing checks that they are Auth
  account ids.

### Future production provisioning (not done)

Nothing below has been created or deployed. Before this
can run in production, operations would need to:

- create a dedicated unix user for the Balance process
  (for example `cp-balance`), used by no other service,
  and name it in `service_users.balance` in the protected
  config for both the Balance process and the Trusted
  Log;
- give that user access to the Trusted Log socket
  (group membership or socket permissions) and to the
  Balance database only;
- set `balance.trusted_log_delivery: true` for both the
  Balance process and the Trusted Log;
- give the dashboard and Trusted Log their own unix
  users, shared with no other role: with Balance
  configured, or once the ledger holds `balance.*`
  records, the Trusted Log refuses to start in
  production otherwise;
- restart the Trusted Log so it learns the new writer.
  With the user named but unprovisioned, production
  startup fails closed (as for every other role).

## Trust model

The store trusts the `TrustedCaller` context it is given.
Its capability and ownership checks only limit what each
caller may do. They are not authentication or
authorization security. For account-scoped reads, the
context is built from Auth-verified identity (see
"Account-scoped reads"). For every other method, verified
identity and authorization must still come from a future
service boundary.

## Not in this phase

- RPC or network access (beyond the opt-in log
  delivery and the opt-in read interface), deployment,
  provisioned service users
- any monetary operation through Auth or the Gateway:
  transfer, funding, hold, capture or settlement APIs;
  spend grants or new spending authorization
- agent-facing or external endpoints for reads; choosing
  the internal caller of the read interface
- an owner-facing status verb for delivery
- separately authorized Provenance projections of
  monetary records (Provenance must not get raw log
  access)
- external revenue, provider overruns, real settlement
- paid-service endpoints, orders, fulfilment, Provenance
  queries, real billing
- currency conversion
- hold expiry

## Future integration blockers

- **Verified caller identity and authorization** at the
  service boundary (Account & Authority) before any
  setup or monetary method is reachable from outside
  the store. Account-scoped reads have it (opt-in);
  nothing else does.
- **Next steps for reads**, each needing separate
  approval: naming the internal caller (a future
  gateway) and its uid; provisioning the Balance user
  and enabling `balance.account_reads` for both
  processes; a process entry point that starts the read
  server; listing an account's own wallets; and an
  owner-facing way to issue `balance_read` tokens to an
  execution.
- **Generic paid services, cross-service monetary
  coordination and external settlement** are later,
  separately approved stages. Nothing here implies a
  distributed transaction between Auth and Balance.
- **Trusted Log delivery in production.** The relay, the
  Balance producer role and the reserved `balance.`
  namespace exist in code and are tested with synthetic
  uids only. Production use needs the provisioning above
  and owner approval. Development mode (one shared uid)
  shows the plumbing, not producer isolation.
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
