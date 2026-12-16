# Balance & Transactions (Phase 1: local store)

**Status: Phase 1 store, plus opt-in Trusted Log delivery,
opt-in read-only account reads, and an opt-in internal
account-to-account transfer bound to Account & Authority
identity, permission and limits (synthetic integration
only), awaiting test run and owner review (December 16,
2026).** Not integrated with the Gateway. Not
production-ready. Not deployed. Nothing enables or starts
the transfer interface.

Code: `control-plane/services/balance_service/`.
Tests: `tests/test_balance_store.py`,
`tests/test_balance_log_integration.py`,
`tests/test_balance_account_reads.py`,
`tests/test_balance_transfers.py`.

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

### Internal transfers (opt-in)

`transfers.py` lets an account move an exact number of
subunits from one of its own agent wallets to another agent
wallet of the same asset. It is internal (unix socket,
explicitly named caller roles), off by default, and nothing
in the repository starts it. Auth's half is in
`auth_service/transfer_authority.py` and `AuthStore`.

**Who decides what.**

- Account & Authority decides identity, permission and
  limits. The caller presents a `balance_transfer` token
  (prefix `cpbtx_`, owner-issued, bound to an account and
  execution, never minted by token refresh). A
  `balance_read` token is never accepted. Only the
  `account_id`, `execution_id` and `token_id` returned by
  `introspect` are used; no argument can name them.
- Balance decides funds. The paying wallet must be an
  `agent` wallet whose `owner_ref` is that account; the
  recipient must be an `agent` wallet of the same asset.
  Available funds must cover the amount. No overdraft,
  credit, minting or negative balance is possible: money
  moves only through the existing `hold` and `capture` (or
  `void`) operations, with their receipts and events.

**Permission and limits.** The owner creates a transfer
grant with `create_grant` (`capability: balance_transfer`,
`account_id`, `asset_code`, `max_total_subunits`, optional
`max_invocations` and `expires_in_days`).

- `max_total_subunits` is required: an exact integer of
  subunits of that one asset, the most the grant may ever
  authorize. Reserved, claimed and completed transfers
  count; denied and cancelled ones do not.
- A USD ceiling (`max_spend_usd`), delegation
  (`delegatable`, `delegate_grant`) and a non-empty scope
  are refused when the grant is created. A transfer grant
  of any other form (written by another path) is refused at
  use (`unsupported_grant`), never used with a limit
  ignored. Legacy USD limits are never read as monetary
  limits.
- Invocations are consumed at reservation, as for other
  grants. Expiry and revocation bind.
- There is no automatic entitlement, no standing transfer
  capability, and no per-transfer owner approval.

**Intent and request id.** A request id is scoped to the
verified paying account. It is bound to a digest
(`common/transfer_intent.py`) of the whole intent: account,
execution, capability, payer wallet, recipient wallet, asset
and amount. The same id with the same intent is a retry; the
same id with anything changed is `conflict`, on both sides.
A fresh token of the same execution is the same intent;
another execution is another intent. Request ids are 1 to 96
characters from `A-Z a-z 0-9 _ . -`.

**Protocol.** No network wait happens inside a SQLite
transaction, and no distributed commit is used. Each side
writes its own durable state:

| Step | Where | Effect |
|---|---|---|
| 1 | Balance | Record the intent (`reserving`). |
| 2 | Auth `transfer_reserve` | Durable authorization reservation against the grant, **before** any hold. Checks: not frozen, token valid for this account and execution, supported grant with room. → `reserved`, or `denied` (durable: Auth's one answer for this intent; consumes no invocation and counts against no grant). |
| 3 | Balance | Place the hold and record `held`, in one transaction. |
| 4 | Auth `transfer_claim` | **The authorization ordering point**, after funds are held and before capture. Single-use. Re-checks freeze, the reserving token and its binding, and the grant. → `claimed`, or `denied` (durable). |
| 5 | Balance | Capture the whole hold and record `completed`, in one transaction: one debit of the payer, one credit of the recipient, exactly the amount. |
| 6 | Auth `transfer_complete` | Records the capture operation id (bookkeeping only). |

A freeze, revocation (grant, execution, tokens) or expiry
committed before the claim denies it, and the hold is then
voided. A claim already made stands: reconciliation
completes it even after a later freeze. A claim is for one
intent only.

**States** (Balance, `transfer_requests`): `reserving` →
`reserved` → `held` → `claimed` → `completed`;
`reserving`/`held` → `denied`; `reserving`/`reserved`/`held`
→ `cancelling` → `cancelled` | `denied` | `claimed`.
Database triggers allow only these transitions, keep the
intent immutable, set links (reservation, hold, capture,
void) once, and refuse deletion. Auth's
`transfer_authorizations` allows only `reserved` →
`claimed` | `cancelled` | `denied` and `claimed` →
`completed`, with the same protections. Two rows are
written directly in a final state: a `cancelled` tombstone
(below) and a `denied` refusal of the initial reservation.

**Initial denials are durable.** When Auth refuses a
reservation (frozen, invalid credential, no supported grant
with room), it records the refusal, bound to the intent
digest, with no grant. Every later or concurrent
`transfer_reserve` of the same intent returns that same
denial, even after a freeze is lifted or capacity frees;
`transfer_claim` and `transfer_cancel` return it too; a
different intent under the same id is still `conflict`. So
two drivers of one request (a resubmission and
`reconcile()`, say) and delayed replies always see one
answer, and Auth cannot create a reservation for a request
Balance has already released on a denial: such a
reservation would never be resolved and would count against
the grant forever. The paying account uses a new request id
to try again. As defence in depth, if Auth nevertheless
answers `reserved` for a record Balance has already
released without a hold (an Auth from before this change),
Balance immediately asks Auth to cancel that reservation
(reason `released_without_hold`); its own record stays as
it was.

**Unknown outcomes and recovery.**

- A failed, timed-out or unanswered Auth call changes
  nothing on the Balance side: the state, and any hold,
  stay as they are. Every Auth step is idempotent, so the
  step is asked again: by resubmitting the same request,
  by a cancellation, or by `reconcile()`.
- A hold or a reservation is released only after Auth has
  durably answered `denied` or `cancelled` for that intent.
  Nothing is released because a reply was lost, and nothing
  expires on a timer (the legacy reservation sweep does not
  touch transfer reservations).
- `reconcile()` drives every unresolved request from
  durable state after a restart or outage. It needs no
  token: Auth re-checks the stored reservation's own
  credential at the claim, so recovery can complete an
  authorized transfer or release a denied one, never
  authorize a new one.
- `reconcile(limit=...)` is bounded (at most `limit`
  requests per pass) and fair. Passes rotate through all
  unresolved requests in a fixed order (`created_at`,
  account, request id): each pass resumes after the last
  request the previous pass selected and wraps around to
  the start. The position is stored in
  `transfer_reconcile_cursor` (one row: that ordering key,
  no amount or state), so a restart does not send the next
  pass back to the oldest requests. Requests that stay
  unresolved (Auth unreachable for them, or kept for
  review) therefore cannot keep newer ones from being
  examined: with N unresolved requests, each is examined in
  every ceil(N / limit) consecutive passes. The cursor
  moves before the batch is driven, so a request that
  makes a pass fail cannot pin later passes on itself. The
  cursor decides nothing about money.
- If the hold is refused (funds left after the intent was
  recorded), the authority reservation is cancelled first
  (`cancelling`) and then the record is final
  (`cancelled`, reason `insufficient_funds`).
- `verify_transfers()` checks each record against the
  ledger (complements `verify()`).

**Cancellation.** Only before the claim. Balance first asks
Auth to cancel the reservation; only then is the hold voided.
If Auth never saw the request, it writes a `cancelled`
tombstone bound to the intent, so a late reservation can
never revive it. If the claim already happened, the transfer
completes instead.

**Verbs** (`build_transfer_server`; arguments `token`,
`source_ip`, plus):

| Verb | Arguments | Effect |
|---|---|---|
| `transfer_submit` | `request_id`, `from_account_id`, `to_account_id`, `asset_code`, `amount` | Start or continue a transfer; returns its state |
| `transfer_status` | `request_id` | Current state of one of the caller's transfers (read-only) |
| `transfer_cancel` | `request_id` | Cancel if not yet claimed |

The answer has `request_id`, `state`, `final`, payer and
recipient wallet ids, `asset_code`, `precision`, `amount`
(exact integer), `reason`, `hold_id`, `operation_id`
(capture) and `void_operation_id`. Never: account, execution,
token, reservation, grant or digest. A non-final state means
an answer is still outstanding. Errors: `unauthorized`,
`auth_unavailable`, `not_found` (unknown, or not the
caller's wallet or request), `bad_request`, `conflict`,
`invalid_recipient`, `insufficient_funds` (nothing
recorded), `balance_unavailable`, `denied`. Denials of
authority (`no_active_grant`, `grant_exhausted`,
`unsupported_grant`, `frozen`, `invalid_credential`,
`grant_inactive`) are final states, not errors.

**Privacy.** Balances and receipts stay private and free:
the paying account reads them through account reads (the
capture receipt has category `transfer` and the reference
`transfer_request`). Auth's audit events
(`auth.transfer_reserved`, `_claimed`, `_denied`,
`_cancelled`, `_completed`) carry identifiers and state only:
no amount, wallet or asset. `auth.transfer_denied` is
written for a refused claim and for a refused initial
reservation.

**Enablement.** Off unless configured explicitly, for both
the Balance process and Auth:

    service_users:
      balance: <unix user the Balance process runs as>
    balance:
      account_transfers: true

The flag must be the boolean `true` (read by
`common.config.balance_account_transfers_enabled`). With it,
and only with it: the owner may issue `balance_transfer`
tokens and create transfer grants; the Balance uid may
introspect `balance_transfer` tokens and call
`transfer_reserve`, `transfer_claim`, `transfer_cancel` and
`transfer_complete` (no other uid may). Without it, those
verbs do not exist and `introspect` answers
`capability_not_enabled`. In production the Balance uid must
be exclusive (checked by both sides) and be the uid the
process runs as; `build_transfer_server` caller roles must be
named and exclusive, as for reads. The coordinator needs a
writable store connection; the read interface keeps its
read-only one.

**Schema.** Balance schema version 2 adds
`transfer_requests` (migrated additively from version 1);
version 3 adds `transfer_reconcile_cursor` (migrated
additively from version 1 or 2; no existing row changes).
Older code refuses to open a newer version, so the
writable store and any read-only reader must run the same
code. Auth adds `transfer_grant_limits` and
`transfer_authorizations` with `CREATE TABLE IF NOT
EXISTS`; its schema version (7) is unchanged. A
`transfer_authorizations` table created before initial
denials were recorded (its CHECK required a grant on every
non-tombstone row) is rebuilt in place when Auth opens the
database: in one transaction, every row is copied
unchanged and in order, the row count is checked, and the
guards (triggers, index) are recreated; any failure rolls
the whole rebuild back. Reservations, claims and
completions still require a grant.

**Limits of this step and remaining gates.**

- If transfers are switched off (or Auth is unreachable)
  while a transfer is in flight, its hold stays held until
  Auth answers again; nothing releases it. Operators must
  run `reconcile()`; nothing schedules it.
- A transfer whose reserving token expires or is revoked
  before the claim is denied, even if the caller retries
  with a fresh token.
- A request id denied at reservation stays denied: retrying
  after the cause is gone (a freeze lifted, a new grant)
  needs a new request id.
- No owner RPC verb reports transfer limits yet
  (`AuthStore.transfer_limits` is in-process only), and
  `grants` shows no subunit figures.
- No listing of an account's transfers, no history.
- Development mode (one shared uid) shows the plumbing,
  not isolation; uid rules are tested with synthetic uids.
- Deployment gates are unchanged: independent emergency
  enforcement (existence-granted issue #13), incurred-cost
  reconciliation, provisioning of the Balance user, owner
  approval of activation.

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
"Account-scoped reads"). For internal transfers, it is
built from Auth-verified identity, and every hold and
capture is authorized by Auth first (see "Internal
transfers"). For every other method, verified identity and
authorization must still come from a future service
boundary.

## Not in this phase

- RPC or network access (beyond the opt-in log
  delivery and the opt-in read interface), deployment,
  provisioned service users
- any monetary operation through the Gateway, and any
  monetary operation through Auth other than the opt-in
  internal transfer above: funding, settlement or paid
  service APIs; spend grants other than transfer grants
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
  the store. Account-scoped reads and internal transfers
  have it (opt-in); nothing else does.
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
