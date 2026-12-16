# Balance & Transactions (Phase 1: local store)

**Status: Phase 1 store, plus opt-in Trusted Log delivery,
opt-in read-only account reads, an opt-in internal
account-to-account transfer bound to Account & Authority
identity, permission and limits, and an opt-in fixed-price
purchase from a trusted internal service (synthetic
integration only), awaiting test run and owner review
(December 16, 2026).** Not integrated with the Gateway. Not
production-ready. Not deployed. Nothing enables or starts
the transfer or purchase interfaces.

Code: `control-plane/services/balance_service/`.
Tests: `tests/test_balance_store.py`,
`tests/test_balance_log_integration.py`,
`tests/test_balance_account_reads.py`,
`tests/test_balance_transfers.py`,
`tests/test_balance_purchases.py`.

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
| `issue` | Needs the `issue` capability and a `funding_ref` for an authorized owner or system funding operation. Each `funding_ref` can be used once per asset (an `external:` one once in any asset). The `external_income` category, `external:` funding references and the `external_receipt` / `external_mapping` refs are reserved for verified external receipts and refused here for any new request (and the category and refs by every other operation too); the identical replay of a request recorded before schema version 7 still returns its receipt. See "External receipt evidence". |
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
- each metered incident has exactly its
  `balance.metered_incident_opened` event, and a
  `balance.metered_incident_resolved` event exactly when it
  is resolved, with the expected id, type, actor, timestamp
  and payload; incident events without an incident are
  reported.
- each external receipt's identity is its canonical digest,
  checked in full against every observation's native
  reference (not only the truncated receipt id); each
  observation has the id its evidence digest gives and
  belongs to its channel binding and receipt; replaying a
  receipt's observations in order gives exactly its stored
  outcomes, status and review flag; a credited receipt has
  exactly one matching `external_income` issuance whose
  amount is its confirmed net amount converted exactly under
  its mapping; no operation written after the version 7
  migration uses the external-income reservation without a
  credited receipt (operations legal under version 6 are not
  flagged); each observation (recorded or held) has exactly
  its event, and no external event is orphaned.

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
  limits, and the legacy `usage_reserve` path refuses the
  `balance_transfer` capability (`unsupported_grant`): it
  never selects, counts against or consumes an invocation
  of a transfer grant.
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
additively from version 1 or 2; no existing row changes);
version 4 adds the purchase tables (see "Fixed-price
purchases").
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

### Fixed-price purchases (opt-in)

`purchases.py` lets an account pay the exact,
service-configured price of one offer to a trusted internal
service, from one of its own agent wallets, for one
fulfillment by that service. It reuses this ledger (hold,
capture, void, receipts, events), Auth identity and grants,
and the transfer protocol's durable, idempotent shape. It is
not a second ledger. It is internal (unix socket, explicitly
named caller roles), off by default, and nothing in the
repository starts it. Auth's half is in
`auth_service/purchase_authority.py` and `AuthStore`; the
synthetic service is `services/synthetic_service/`.

**Who decides what.**

- Auth decides identity, permission and limits: a
  `balance_purchase` token (prefix `cpbpu_`, owner-issued,
  never minted by refresh) names the account and execution.
  Read and transfer tokens are never accepted, and a
  purchase token cannot read or transfer.
- Balance alone decides funds: the paying wallet must be
  an `agent` wallet owned by that account, with the price
  available.
- The service decides fulfillment and owns the result. The
  coordinator never certifies content; it only records the
  service's durable answer and its result reference.

**Offers.** Price, asset, service and beneficiary come only
from an offer in `purchase_offers`, written by an explicit
setup caller (`define_offer`, `setup` capability), never
from the payer. The beneficiary must be a `system` wallet
of the offer's asset whose `owner_ref` is the service id, so
a purchase can only pay the service it buys from. Offers are
immutable; a new price is a new offer id. `retire_offer`
stops new purchases under an offer; purchases already
recorded under it continue. The service also checks each
order against its own offer configuration and refuses (a
confirmed failure, not charged) an offer it does not sell at
that price. Offers write no ledger operation or event: they
move no money.

**Intent and purchase id.** The payer sends only
`request_id` (the purchase id), `from_account_id`,
`offer_id` and `request_ref` (an opaque reference to what is
requested from the offer). Any other argument, such as an
amount, price, recipient, asset or account, is refused
(`bad_request`). The purchase id is scoped to the verified
account and bound by a digest (`common/purchase_intent.py`)
to the whole intent: account, execution, paying wallet,
service, offer, request reference, asset, price and
beneficiary. The digest includes the purchase capability,
so it can never equal a transfer digest. The same id with
anything changed is `conflict`. The fulfillment reference
(`fulfillment_id`) is derived from the digest, so it is
bound to the intent and stable across retries and restarts.

**Separation from transfers.** There is a separate
capability, grant type and limit table, separate Auth and
Balance request tables, and separate Auth verbs and events.
The ledger request ids have their own namespace
(`purchase:<id>:hold|capture|void` vs `transfer:...`), and
the operations their own category (`purchase`). The same id
used for a transfer and a purchase gives two unrelated
requests.

**Protocol.** No network wait happens inside a SQLite
transaction:

| Step | Where | Effect |
|---|---|---|
| 1 | Balance | Record the intent (`reserving`) after the wallet and funds pre-check. |
| 2 | Auth `purchase_reserve` | Durable authority reservation against a purchase grant for this asset **and service**, before any hold. → `reserved`, or `denied` (durable, final for the intent). |
| 3 | Balance | Hold the price for the beneficiary (`held`). |
| 4 | Auth `purchase_claim` | **The authorization ordering point.** Single-use. Re-checks freeze, the reserving token and binding, and the grant. → `claimed`, or `denied` (hold voided). Fulfillment may only begin after this. |
| 5 | Service `fulfill` | Idempotent per fulfillment reference. Only a well-formed answer naming this purchase's `fulfillment_id` and `order_digest` is applied. A confirmed success with a durably stored result is applied by capturing the whole hold (`completed`, charged). A confirmed failure is applied by voiding the hold (`failed`, not charged). Anything else changes nothing. |
| 6 | Auth `purchase_complete` / `purchase_release` | Bookkeeping: the price stays counted (charged), or is released from the grant (not charged). |

**Fulfillment contract.** Service side, implemented by the
synthetic service:

- `fulfill(order)` durably records `started` before any
  work. Only after the result is durably stored does it
  record `succeeded` with a `result_ref`. A definitive
  refusal is recorded as `failed` with a reason
  (`unsupported_offer`, `unsupported_request`, `no_result`,
  `interrupted`).
- A repeated `fulfill` never redoes work: it answers from
  the durable record. A `started` record without an outcome
  answers `in_progress`.
- After a crash, the service's own `recover()` resolves each
  `started` record from durable evidence only. A stored
  result means `succeeded`; no stored result means `failed`
  (`interrupted`). The work is never attempted again.
- `result(order)` returns the stored result of a succeeded
  fulfillment, bound to the same order digest.
- **Correlation.** Every `fulfill` and `result` answer about
  a recorded fulfillment carries its `fulfillment_id` and
  `order_digest` (`common/purchase_intent.py`, a SHA-256
  over exactly the order fields). Before charging or
  releasing anything, the coordinator re-derives the
  fulfillment reference from the stored intent, recomputes
  the order digest from its own record, and requires the
  answer to have exactly the expected fields for its outcome
  (`succeeded`: `result_ref`; `failed`: a well-formed
  `reason`; `in_progress`: nothing more) with both
  correlation values equal. The capture or void transaction
  checks the fulfillment reference once more. A
  `purchase_result` answer must likewise name this
  fulfillment, order and settled `result_ref`. An answer
  about another purchase, or a malformed one (missing or
  extra fields, wrong types, unknown outcome, malformed
  result reference or reason), is never applied: the
  purchase stays unresolved, as for no answer. A record
  whose fulfillment reference is not bound to its own
  intent is never sent to the service.
- **Durable results.** Triggers in the service's store, not
  only its code, enforce that a fulfillment is recorded as
  `started` first; a result is stored only for a `started`
  fulfillment, under that fulfillment's id, one per
  fulfillment; `succeeded` needs a stored result of that
  same fulfillment; outcomes, identity and order digest are
  final; and neither fulfillments nor results can be
  modified or deleted. The guards are added with
  `IF NOT EXISTS`, so an existing service database gains
  them when it is next opened. The result is read by both
  `result_ref` and `fulfillment_id`.

**Ambiguity.** A timeout, lost reply, outage, `in_progress`,
malformed or uncorrelated answer from the service (or a
malformed answer from Auth) is not proof of anything. The
record stays where it was and the hold stays held: nothing
is charged and nothing is released.
The step is asked again by a resubmission, a status-driven
retry or `reconcile()`. Because the service answers from its
own record, asking again never re-runs work.

**Release semantics.**

- Before the claim (`denied` or `cancelled`), the hold is
  voided after Auth durably answered. The reservation stops
  counting against the grant, and an invocation is consumed
  only if a reservation was made.
- After the claim, a confirmed failure leads to `failed`:
  the hold is voided first (Balance's own decision, on the
  service's durable evidence), then Auth `purchase_release`
  frees the price from the grant. If that Auth call is lost,
  the funds are already free and `reconcile()` repeats the
  release. This is distinct from transfers, where a claim
  always completes.
- A charged purchase is never released, and a released one
  is never charged. Auth answers `conflict` to either.
- **Monetary vs invocation limits.** `max_total_subunits`
  counts reserved, claimed and charged prices.
  `max_invocations` counts reservations and is never given
  back.

**Freeze and revocation.** A freeze, or a revocation of the
grant, the execution or the token, committed before the
claim denies the claim. The hold is voided and the service
is never called. A purchase claimed before a freeze is
reconciled normally (fulfillment outcome, then capture or
void). A freeze revokes every token, so status and result
reads stop too until a new token is issued.

**Paid result retrieval.** `purchase_result` returns the
service's stored result (`result_ref` and content) only for
a `completed` purchase. Before that it answers `not_settled`
and fetches nothing. It is free and repeatable, and reads
the service's durable store, so a lost response is recovered
by asking again. `purchase_status` is free and read-only.
The capture receipt (category `purchase`; references
`purchase_request`, `offer`, `fulfillment`, `result`) is
readable through account reads. Results are opaque
synthetic references; nothing is delivered externally.

**Verbs** (`build_purchase_server`; arguments `token`,
`source_ip`, plus):

| Verb | Arguments | Effect |
|---|---|---|
| `purchase_submit` | `request_id`, `from_account_id`, `offer_id`, `request_ref` | Start or continue a purchase; returns its state |
| `purchase_status` | `request_id` | Current state (read-only, free) |
| `purchase_cancel` | `request_id` | Cancel if not yet claimed |
| `purchase_result` | `request_id` | The paid result, after settlement only (free) |

The answer has `request_id`, `state`, `final`, `charged`,
the paying and beneficiary wallet ids, `service_id`,
`offer_id`, `request_ref`, `asset_code`, `precision`,
`amount` (an exact integer), `reason`, `hold_id`,
`operation_id` (capture), `void_operation_id` and
`result_ref`. It never includes the account, execution,
token, reservation, grant, digest, fulfillment reference or
content. Errors: `unauthorized`, `auth_unavailable`,
`not_found` (unknown, retired or unregistered-service offer;
someone else's wallet or purchase; these cannot be told
apart), `bad_request`, `conflict`, `insufficient_funds`
(nothing recorded), `not_settled`, `service_unavailable`,
`balance_unavailable`, `denied`.

**States** (`purchase_requests`): `reserving` → `reserved` →
`held` → `claimed` → `completed` | `failed`;
`reserving`/`held` → `denied`;
`reserving`/`reserved`/`held` → `cancelling` → `cancelled` |
`denied` | `claimed`. Triggers allow only these transitions.
They keep the intent and offer immutable, set links (hold,
capture, void, result reference) once, and refuse deletion.
`completed` requires a capture and a result reference;
`failed` requires a void.

**Recovery.** `reconcile(limit=...)` drives every unresolved
purchase from durable state, with a durable rotating cursor
(`purchase_reconcile_cursor`), exactly as for transfers. It
needs no token: Auth re-checks the stored reservation's
credential at the claim, so recovery never authorizes anew,
and the service answers from its own record, so recovery
never re-runs work. `verify_purchases()` checks each record
against its offer and the ledger, and checks that its
fulfillment reference is bound to its intent.

**Enablement.** Off unless configured explicitly, for both
the Balance process and Auth:

    service_users:
      balance: <unix user the Balance process runs as>
    balance:
      account_purchases: true

The flag must be the boolean `true`. `BalancePurchases` also
needs the trusted services registered explicitly
(`services={service_id: service}`); an offer for a service
that is not registered cannot be bought. The production uid
rules are the same as for transfers. The shipped
`control_plane.yaml` does not enable purchases, and no token
or grant is issued automatically.

**Schema.** Balance schema version 4 adds `purchase_offers`,
`purchase_requests` and `purchase_reconcile_cursor`. It is
migrated additively from versions 1 to 3, in one transaction
with the version change: if any statement fails, nothing is
created and the version stays as it was. Older code refuses
to open version 4. Auth adds `purchase_grant_limits` and
`purchase_authorizations` with `CREATE TABLE IF NOT EXISTS`;
its schema version (7) is unchanged.

**Limits of this step and remaining gates.**

- Fixed prices only. Variable, metered or incurred costs,
  inference or provider settlement, and the next step
  (incurred-cost settlement) are not covered.
- The only service is synthetic, in-process, with an
  in-memory catalog. A real service needs its own process,
  uid, socket client and durable store meeting the
  fulfillment contract. Choosing it, and its trust, needs
  separate approval.
- A purchase whose fulfillment stays `in_progress` (the
  service has not recovered) keeps its hold indefinitely.
  There is no hold expiry and no timeout-based release, by
  design. Operators must run the service's recovery and
  `reconcile()`; nothing schedules either.
- No refunds or compensation of a charged purchase through
  this interface. No listing or history of an account's
  purchases. No owner RPC verb reports purchase limits
  (`AuthStore.purchase_limits` is in-process only).
- Offers have no Trusted Log event. Retirement is recorded
  only in the row.
- The legacy `usage_reserve` path (`AuthStore.reserve`)
  refuses both `balance_transfer` and `balance_purchase`
  (`unsupported_grant`) before reading any grant, and its
  grant selection refuses them again. It writes no
  reservation and consumes no invocation for either; its
  behaviour for every other capability is unchanged.
- Development mode (one shared uid) shows the plumbing, not
  isolation; uid rules are tested with synthetic uids.
- Deployment gates are unchanged: independent emergency
  enforcement (existence-granted issue #13), incurred-cost
  reconciliation, provisioning of the Balance user, owner
  approval of activation, and actual pricing policy.

### Metered activity settlement (opt-in)

`metered.py` charges an account for resource consumption
(inference and other metered work) at the **verified cost
actually incurred**, up to an authorized maximum, from one
of its own agent wallets to a trusted metering service's
beneficiary wallet. It reuses this ledger (hold, single
partial capture, void, receipts, events), Auth identity and
grants, the durable request state and bounded
reconciliation of transfers and purchases, and the
transactional outbox. It is not a second ledger. It is
internal (unix socket, explicitly named caller roles), off
by default, and nothing in the repository starts it. Auth's
half is `auth_service/metered_authority.py` and
`AuthStore.metered_*`; the synthetic metering service is
`services/synthetic_service/metering.py`.

**How it differs from purchases.** A purchase is priced on
success. Here the action outcome is **not** cost evidence:
a failed action may have consumed resources and is charged
for them; a successful one may cost zero. Only the metering
service's usage evidence decides the charge.

**Who decides what.**

- Auth: identity, permission and limits. A
  `balance_metered` token (prefix `cpbmt_`) and a metered
  grant for this asset **and service** with room for the
  authorized **maximum** (see Account & Authority). Read,
  transfer and purchase tokens and grants, and the legacy
  USD reservation path, never authorize metered work.
- Balance: funds. The paying wallet must be the account's
  own `agent` wallet with the maximum available.
- The trusted metering service: dispatch and cost evidence.
  The agent supplies no cost, maximum, asset, service or
  beneficiary.

**Quotes.** The maximum cost, asset, service and
beneficiary come only from a quote in `metered_quotes`,
registered for the metering service by an explicit setup
caller (`define_quote`, `setup` capability). The
beneficiary must be a `system` wallet of that asset owned
by the service. Quotes are immutable; `retire_quote` stops
new activity under one. The service checks every dispatch
against its own quote configuration and refuses (not
dispatched, zero cost) one it does not honour. Quotes move
no money. Real provider price tables and currency
conversion are later integration decisions.

**Intent.** The payer sends only `request_id`,
`from_account_id`, `quote_id` and `request_ref`; anything
else is `bad_request`. The request id is scoped to the
verified account and bound by a digest
(`common/metered_intent.py`) to account, execution, wallet,
service, quote, request reference, asset, maximum and
beneficiary, plus the metered capability, so it never
equals a transfer or purchase digest. The dispatch
reference (`dispatch_id`) is derived from the digest. Ledger
request ids are `metered:<id>:hold|capture|void`, category
`metered`.

**Protocol.** No network wait inside a SQLite transaction:

| Step | Where | Effect |
|---|---|---|
| 1 | Balance | Record the intent (`reserving`) after the wallet, funds and gate pre-checks. |
| 2 | Auth `metered_reserve` | Authority for the maximum, before any hold. → `reserved` or `denied`. |
| 3 | Balance | Hold the maximum for the beneficiary (`held`). |
| 4 | Auth `metered_claim` | **The ordering point.** Single use; re-checks freeze, token binding and grant. → `claimed`, or `denied` (hold voided). |
| 5 | Balance + service | In ONE transaction: gate check and `claimed` → `dispatching`. Only then is `dispatch` called, **once**. Later attempts only call `status`. A closed gate instead settles at zero (not dispatched). |
| 6a | Balance | Evidence first: commit verified overrun evidence (the `overrun` incident with its **proposed** charge) and any additional or conflicting statements, with their outbox events. The service's gate is closed from here on. |
| 6b | Balance | Then, in one transaction: the capture or void, the **committed** charge on the overrun incident, and `dispatching` → `settled`. If it fails, 6a stays and `reconcile()` retries 6b from the persisted evidence. |
| 7 | Auth `metered_settle` | Records the exact charge; the rest of the maximum is released from the grant. |

**Outcomes.**

| Evidence | Effect |
|---|---|
| Not dispatched (service refused before work, or its durable tombstone for an id it never received) | Definitive zero: hold voided, `settlement_basis = not_dispatched`. |
| Dispatched, cost unknown (`running`, timeout, lost reply, no telemetry, uncorrelated answer) | Nothing changes. The hold stays. Never released on a timeout. |
| Final verified cost C ≤ maximum (zero allowed) | Charge exactly C: one partial capture that releases the rest of the hold; C = 0 voids it. |
| Final verified cost C > maximum (overrun) | Record the evidence first: an `overrun` incident with C, the proposed charge (the held maximum) and the unfunded C − maximum in full; the gate closes. Then charge exactly the held maximum and record that committed charge on the incident. |
| Correlated but malformed or ambiguous evidence | Nothing applied; `ambiguous_evidence` incident. |

The settled record binds the final statement's id, its
digest (`evidence_digest`), the verified `actual_cost`, the
`charged_amount` and the `action_outcome`. Triggers keep it
immutable. A replay, a duplicate submission or the same
evidence again never charges twice: there is one capture
request id per activity, and settlement only happens from
`dispatching`.

**Dispatch contract** (service side, implemented by the
synthetic service):

- `dispatch(d)` is idempotent per `dispatch_id`; the same
  id with a different request is `conflict`. A refusal is
  recorded as `not_dispatched` before any work. Otherwise
  `running` is recorded durably **before** work. The cost
  is known only from a `final` cost statement (exact
  integer, zero allowed, plus the action outcome) recorded
  when telemetry arrives. Later telemetry is appended as
  `amendment` statements, never replacing the final one.
- `status(d)` answers from the record. For an id it has
  never seen, it first records a durable `not_dispatched`
  tombstone (`never_received`), so a delayed dispatch
  arriving later is refused, not run. That is why "not
  dispatched" is safe to act on, and why the coordinator
  never calls `dispatch` twice.
- Every answer carries `dispatch_id` and `dispatch_digest`
  and must have exactly the fields of its outcome
  (`not_dispatched`: `reason`; `running`: nothing more;
  `final`: `statements`, exactly one `final` first).
- Triggers in the service store enforce: created only as
  `running` or `not_dispatched`; only `running` → `metered`,
  with a final statement already stored; one final
  statement per dispatch; amendments only after it;
  nothing updated or deleted.

**Overruns and the gate.** An overrun never creates agent
debt, credit, a negative balance, new issuance, a
subsidy or any posting beyond the authorized hold. The
agent pays the held maximum. The full verified cost, the
**proposed** charge (`proposed_charge`, the held maximum)
and the unfunded difference are committed in
`metered_incidents` **before** any money moves, so the
gate is closed even if the capture then fails. The
**committed** charge (`charged_amount` and
`charge_operation_id`) is recorded on the incident only in
the transaction of the capture, whose refs name the
incident. A failed capture therefore leaves: the incident,
the closed gate, the open hold of the maximum, nothing
captured, and the request in `dispatching`. `reconcile()`
retries the capture from the persisted evidence (the
service is not asked again; settlement is bound to that
evidence) until it commits. An overrun cannot be resolved
before its charge has committed. There is at most one
overrun per activity (unique index), and one capture
request id, so nothing is charged twice. Any **open**
incident of a service (overrun,
conflicting, additional or ambiguous evidence) closes that
service's metered gate for **every** account and quote:

- new intents are refused (`service_gated`, nothing
  recorded);
- held, unclaimed activity is cancelled (`service_gated`);
- claimed but not yet dispatched activity settles at zero
  as not dispatched (`service_gated`), with no call to the
  service;
- already dispatched activity continues to settle on its
  evidence.

The gate opens only when an owner resolves every open
incident of the service with `resolve_incident` (`correct`
capability, a short resolution code). Resolution records the
decision only: it posts nothing, changes no charge and keeps
the evidence. Any remedy, such as a referenced compensation
or provider follow-up, is a separate explicit act. Payers
cannot read or resolve incidents; `list_incidents` needs the
`correct` or `system` capability.

**Late and conflicting evidence.** `review_evidence(limit)`
re-reads the service's answer for settled activity in
bounded, rotating batches (own durable cursor). Cost
evidence is identified by its **content**: the statement
bound to its dispatch (`evidence_digest`), not just its
statement id. Each statement that differs from the
evidence the settlement is bound to is recorded:

- a new amendment: `additional_evidence`;
- another final statement, or **changed content under a
  statement id already seen** (the settled final or an
  earlier amendment): `conflicting_evidence`;
- any statement about activity settled as not dispatched:
  `conflicting_evidence`.

Identical evidence is recorded once per activity (unique
index on the digest), however often or wherever it is seen;
different content is never suppressed. An answer that
conflicts as a whole (other outcome) is
`conflicting_evidence`, and a malformed one
`ambiguous_evidence`, one per distinct answer. Nothing is
charged again and the original receipt is never
overwritten. Amendments already present at settlement are
recorded the same way, before the money moves. An answer
that cannot be attributed to the dispatch (wrong id or
digest) is only logged, never applied.

**Incident records in the Trusted Log.** Every incident
writes `balance.metered_incident_opened` in the transaction
that creates it, and `balance.metered_incident_resolved` in
the transaction that resolves it, through the store's
existing transactional outbox; the existing opt-in relay
delivers them (at least once, recorded once). Event ids are
stable (derived from the incident id, itself derived from
the incident's content-bound dedupe key). Payloads have one
exact shape (`common/metered_incident_events.py`), checked
by Balance before enqueueing, by the delivery before sending
(`malformed_financial_event`, kept and reported) and by the
Trusted Log before recording (`bad_request`):

| Event | Payload |
|---|---|
| `balance.metered_incident_opened` | `incident_id`, `kind`, `account_id`, `request_id`, `service_id`, `asset_code`, `max_amount`, `actual_cost`, `proposed_charge`, `unfunded_amount`, `evidence_digest` |
| `balance.metered_incident_resolved` | `incident_id`, `kind`, `account_id`, `request_id`, `service_id`, `asset_code`, `resolution` |

Only identifiers, a short resolution code, a SHA-256 digest
and exact integers: no statement id, service answer,
incident detail or dispatch reference. The opened event
states the **proposed** charge; the committed charge is the
metered capture event, whose refs name the incident. Like
every `balance.*` record, they can be written only by the
Balance producer and read only by the financial readers
(dashboard and log operator). `BalanceStore.verify()` checks
that each incident has exactly its events, with exactly the
expected content, and that no incident event is orphaned.

**Accounting.** Three amounts are kept apart:

- `actual_cost`: the verified cost incurred (from evidence);
- `charged_amount`: what the agent paid, `min(actual_cost,
  maximum)`, the only amount posted;
- the system-side discrepancy, `actual_cost −
  charged_amount` (> 0 only on an overrun), recorded in the
  incident and never posted.

On an overrun incident, `proposed_charge` (recorded with the
evidence) and `charged_amount` (set only with the committed
capture) are kept apart, so a proposed charge is never
mistaken for money that moved.

Conservation holds: agent plus system balances always equal
the issued supply.

**Freeze and revocation.** A freeze or revocation committed
before the claim denies it: the hold is voided and nothing
is dispatched. Activity claimed before a freeze is settled
on its evidence by `reconcile()`, which needs no token.

**Verbs** (`build_metered_server`; `token`, `source_ip`,
plus):

| Verb | Arguments | Effect |
|---|---|---|
| `metered_submit` | `request_id`, `from_account_id`, `quote_id`, `request_ref` | Start or continue; returns its state |
| `metered_status` | `request_id` | Current state (read-only, free) |
| `metered_cancel` | `request_id` | Cancel if not yet claimed |
| `metered_receipt` | `request_id` | Settlement receipt and its ledger operation (free; `not_settled` before) |

The answer has `request_id`, `state`, `final`, the wallet
ids, `service_id`, `quote_id`, `request_ref`, `asset_code`,
`precision`, `max_amount`, `settlement_basis`,
`actual_cost`, `charged_amount`, `released_amount`,
`uncharged_cost`, `action_outcome`, `under_review` (an
incident exists for it; no detail), `reason`, `hold_id`,
`operation_id` and `void_operation_id`. Never the account,
execution, token, reservation, grant, digests, dispatch
reference or incident details. Other accounts' activity
looks unknown (`not_found`). Errors as for purchases, plus
`service_gated` and `not_settled`.

**States** (`metered_requests`): `reserving` → `reserved` →
`held` → `claimed` → `dispatching` → `settled`; `claimed` →
`settled` (not dispatched); `reserving`/`held` → `denied`;
`reserving`/`reserved`/`held` → `cancelling` → `cancelled`
| `denied` | `claimed`. CHECK constraints tie the settlement
columns together (charge = capped cost; positive charge ⇔
capture; zero ⇔ void; cost above the maximum ⇔ overrun
incident).

**Recovery.** `reconcile(limit=...)` drives unresolved
activity from durable state with a durable rotating cursor.
Lost replies, outages and restarts are recovered by asking
`status`; acknowledgments lost on the way to Auth are
repeated. `verify_metered()` checks each record against its
quote, the ledger and its incidents.

**Enablement.**

    service_users:
      balance: <unix user the Balance process runs as>
    balance:
      account_metered: true

The flag must be the boolean `true`; services must be
registered explicitly (`services={service_id: service}`).
Production uid rules are those of transfers. The shipped
`control_plane.yaml` does not enable it.

**Schema.** Balance schema version 5 adds `metered_quotes`,
`metered_requests`, `metered_incidents` and
`metered_reconcile_cursor`, migrated additively from
versions 1 to 4 in one transaction with the version change
(all or nothing). Older code refuses version 5.
Version 6 rebuilds `metered_incidents` in place (every row,
id, dedupe key and resolution kept): it adds
`statement_id`, `evidence_digest`, `proposed_charge` and
`charge_operation_id`, unique indexes for identical evidence
and for one overrun per activity, and triggers that allow
only the one-time committed charge and `open` → `resolved`.
Existing overruns get their proposed and committed charge
from their capture; existing statement incidents get their
digest; each existing incident gets its outbox event(s).
All of it commits with the version, or none of it (a
version-5 row that does not check out refuses the
migration). Older code refuses version 6. Auth adds
`metered_grant_limits` and `metered_authorizations` with
`CREATE TABLE IF NOT EXISTS` in one transaction, as for
purchases; its schema version (7) is unchanged.

**Limits and remaining gates.**

- Synthetic metering service only, in-process, with a fixed
  catalog of costs. No provider, price table, currency
  conversion, inference Gateway integration, or callers of
  the legacy USD inference budget are connected.
- Activity whose cost evidence never arrives keeps its hold
  indefinitely, by design (no timeout release, no hold
  expiry). Operators must deliver telemetry, run
  `reconcile()` and `review_evidence()`; nothing schedules
  them.
- Incidents are durable Balance rows, and their opening and
  resolution are Trusted Log records (two approved
  `balance.*` types, above) once delivery is enabled; until
  then they stay pending in the outbox. The incident detail
  itself stays in Balance only. Answers that cannot be
  attributed to a dispatch are only logged.
- A capture that keeps failing keeps the maximum held and
  the service gated until it commits; there is no automatic
  release. Operators see it as an open, uncommitted overrun
  (`charged_amount` null) and must remove the cause and run
  `reconcile()`.
- The gate is per service and conservative; there is no
  finer scope and no owner RPC verb yet for listing or
  resolving incidents (in-process functions only).
- Deployment gates are unchanged: independent emergency
  enforcement, provisioning, owner approval, real pricing
  policy and database integrity checks.

### External receipt evidence (opt-in, internal, synthetic)

The smallest provider-neutral workflow for crediting funds
received outside the ledger, on trusted evidence and an
explicit owner approval
(`control-plane/services/balance_service/external_receipts.py`,
schema and rules in `external_schema.py`). In-process
functions only: no RPC verb, no agent-facing interface, no
provider SDK or integration, no network, no real funds or
credentials. Nothing in this repository calls it. Not a
second ledger: the only money movement is the existing
`issue` operation, through its existing transaction plan.

**Three separate steps.**

| Step | Function | Capability | Effect |
|---|---|---|---|
| Register / observe | `record_external_observation` | `external_observe` | Records one trusted channel's observation (native transaction reference, reported `pending` / `confirmed` / `failed`, exact gross, fee and net in external minor units). Never issues anything. |
| Verify settlement | (a `confirmed` observation) | `external_observe` | `pending` → `confirmed`. Still nothing issued. |
| Approve issuance | `approve_external_issuance` | `external_approve` **and** `issue` | The approver states mapping, asset, recipient and amount; they must equal what the confirmed receipt and its active mapping give. Then one issuance and the receipt's `credited` link commit in one transaction. |

No caller that owns an agent wallet (as principal or actor)
may configure, observe, approve or read; agents' assertions
are never evidence.

**Owner configuration** (`setup` capability, by a principal
and actor that own no agent wallet; immutable,
idempotent for identical values, no events, like offers and
quotes):

- `register_external_source(source_id, namespace)`: the
  account funds arrive in, under an opaque id (never a raw
  account number), and the namespace in which its
  provider's native transaction references are unique.
- `bind_external_channel(binding_id, channel_id, observer,
  account_ref, source_id)`: one channel's own reference to
  that account (stored only as a digest) and the one trusted
  principal allowed to report through it. A manual channel
  and an adapter channel each get their own binding to the
  same source. Retirable once.
- `define_external_mapping(mapping_id, source_id, currency,
  currency_exponent, asset_code, recipient_account_id,
  units_num, units_den)`: how that source's receipts in one
  currency are credited: which asset, the exact fraction of
  whole internal units per external major unit, and the ONE
  recipient (an agent or system wallet of that asset). At
  most one active mapping per (source, currency).
  Retirable once.

**Canonical identity.** A receipt is identified by (source
namespace, provider's native transaction reference) only:

    native_ref_fingerprint = sha256("eg-external-native-ref|v1|" + native_ref)
    native_ref_digest      = sha256("eg-external-transaction|v1|" + namespace
                                    + "|" + native_ref_fingerprint)
    receipt_id             = "xr_" + native_ref_digest[:32]

It does not depend on the channel, adapter, observer,
credited account, amount or internal asset. A manual entry
and an adapter observation of the same movement are the same
receipt when both channels' bindings point to sources of the
same namespace and both report the native reference
verbatim (adapters must not rewrite it). Different native
references are different receipts: nothing is deduplicated
across unrelated identifiers. An observation through an
unbound (or retired) account reference is **held for
review** (`external_held_observations`, outcome
`held_unlinked`): it creates no receipt and can never be
credited; once the owner binds the account, the same
evidence can be submitted again and is then linked.

One exception: a channel's later report of the same native
reference on the same account stays linked to the receipt
its first report was linked to, even after the account is
re-bound to a source of another namespace. Its source then
differs from the receipt's, so it is a `conflict` (the
receipt is held for review, or flagged if credited), never a
second creditable receipt for one movement.

**Receipts and observations.** `external_receipts` holds the
immutable identity and material facts (source, currency,
gross, fee, net) set by the first observation, plus a
constrained status; `external_observations` is append-only
(id = digest of the evidence: channel, observer, account and
transaction digests, reported status, amounts, and the
binding and source it was accepted through).

| Receipt status | Reported `pending` | `confirmed` | `failed` |
|---|---|---|---|
| `pending` | corroborated | → `confirmed` | → `failed` |
| `confirmed` | stale | corroborated | conflict → `unresolved` |
| `failed` | stale | conflict → `unresolved` | corroborated |
| `unresolved` | under review | under review | under review |
| `credited` | stale | corroborated | conflict, flagged (no debit) |

Changed material facts (amount, fee, currency, or another
account of the same provider) are a `conflict`: never
overwritten, the receipt becomes `unresolved` (or, if
already credited, is flagged `review_required`). Only
`confirmed` receipts not under review can be approved;
`pending`, `failed`, `unresolved`, flagged or zero-net
receipts are refused (`receipt_not_creditable`). Identical
evidence through the same, still active binding returns the
original observation (`replayed`); the binding is checked
first, so evidence through a retired binding is held and an
observer that is no longer the bound one is refused, never
answered from the receipt. An observation call returns the
owner's receipt details only to a caller with owner read
authority; an observer gets the receipt id, status and
review flag. The same approval (by any approver) returns the original
ledger receipt; different terms for a credited receipt are
refused (`idempotency_conflict`). Triggers refuse changes to
identity and facts, invalid transitions, clearing the review
flag, deletion, and linking a credit to anything but the
receipt's own matching issuance from a confirmed receipt.
All of this survives restarts and lost replies.

**Amounts and conversion.** External amounts are exact
integers of minor units with `gross > 0`, `0 <= fee <=
gross`, `net = gross - fee`; anything else (floats, bools,
text, overflow, inconsistent arithmetic) is refused and not
recorded. The credit is the confirmed **net** amount:

    subunits = net * units_num * 10**precision
               / (units_den * 10**currency_exponent)

A remainder refuses (`unsupported_mapping`); a zero or
out-of-range result refuses (`invalid_amount`); the asset's
`max_supply` applies. "1 internal unit = 1 USD" is just the
configuration `units_num = units_den = 1` (tests use it with
a synthetic USD-cents source); it is not a policy of this
code. Gross and fee are recorded for review only: how fees
are allocated, and any non-USD conversion policy, are not
decided here.

**Ledger.** The credit is an ordinary `issue` (issuance
contra account → recipient) with category
`external_income`, funding reference `external:<receipt_id>`
and refs `external_receipt` / `external_mapping`, posted
through the existing issuance plan inside the approval's
transaction. The plan's external mode is itself the credit
gate, whoever calls it: it needs `external_approve` and
`issue` from a principal and actor that own no agent wallet,
and in the same transaction it re-checks
that the receipt is confirmed, not under review and that
this status is what the receipt's own observation history
gives (the stored status alone is not trusted); that asset,
recipient and amount are exactly the active mapping's and
its exact conversion; and that no issuance in any asset used
the funding reference. It then marks the receipt `credited`
and links it in that same transaction. A database trigger
also refuses any new `external_income` / `external:`
issuance without its own confirmed receipt, or a second one
in any asset, and the credit link only accepts an issuance
debiting the asset's issuance contra account. An existing
issuance (an idempotent replay of the approver's request) is
adopted only if it is the only issuance, in any asset, under
the receipt's funding reference; verification flags a credit
whose funding reference another issuance also used, even one
from before version 7. The ordinary `issue` refuses all three
reserved markers for new requests.

**Events** (exact shapes in
`common/external_receipt_events.py`, checked before
enqueueing, by the delivery and by the Trusted Log):

| Event | Payload |
|---|---|
| `balance.external_observation_recorded` | `observation_id`, `receipt_id`, `source_id`, `channel_id`, `reported_status`, `outcome`, `status_before`, `status_after`, `currency`, `gross_minor`, `fee_minor`, `net_minor`, `evidence_digest` |
| `balance.external_observation_held` | `review_id`, `channel_id`, `reason`, `reported_status`, `currency`, `gross_minor`, `fee_minor`, `net_minor`, `evidence_digest` |

No native transaction reference, account reference or free
text: only ids, codes, a digest and exact integers. The
`observation_id` / `review_id` must be derived from the
`evidence_digest`, and (`reported_status`, `outcome`,
`status_before` → `status_after`) must be a transition the
receipt state machine can produce (one shared table). The
credit itself is the ordinary `balance.issued` event of its
operation. Like every `balance.*` record they can be
written only by the Balance producer and read only by the
financial readers.

**Reads.** `get_external_receipt` and
`list_external_review` (owner: `setup` or
`external_approve`, held by a principal and actor that own
no agent wallet) return ids, statuses and amounts, never
raw references or digests of them. The recipient agent sees
only its ordinary credit (receipt id and mapping id in its
refs).

**Schema.** Balance schema version 7 adds
`external_sources`, `external_channel_bindings`,
`external_asset_mappings`, `external_receipts`,
`external_observations` and `external_held_observations`,
additively, in one transaction with the version change. It
also records in `external_reservation_floor` the last
operation that existed before the external-income names
became reserved: those operations (legal under version 6)
stay valid and replayable, and the capture or void of such
a hold keeps its category. Older code refuses version 7.

**Limits.**

- The `TrustedCaller` contexts and capabilities are trusted
  scoping rules, **not** external service authentication.
  Verified owner identity and authenticated adapters must
  come from a future service boundary before any of this is
  reachable from outside the process.
- Synthetic only: no provider, bank, SDK, webhook, real
  money or credentials. Channels and observers are
  configuration; nothing authenticates an adapter.
- Raw account and transaction references are stored only as
  unsalted SHA-256 digests in private Balance tables. That
  is not encryption: someone holding the database (or an
  `evidence_digest` plus the other inputs) can confirm a
  guessed low-entropy reference.
- No owner resolution of `unresolved` receipts or flagged
  credits, no refunds, chargebacks or debits, no automatic
  shortfall handling: they need separate approval. A
  reported negative, failed or ambiguous outcome is never
  treated as settled revenue.
- Material facts are fixed by the first observation: a fee
  that legitimately changes between `pending` and
  `confirmed` makes the receipt `unresolved`.
- One active mapping per (source, currency), with one fixed
  recipient; per-agent routing needs separate sources.
- Configuration (sources, bindings, mappings) writes no
  Trusted Log event.
- Deployment gates are unchanged: independent emergency
  enforcement and the final integrity acceptance gate remain
  mandatory before any activation; this does not close them.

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
transfers"). For fixed-price purchases the same holds, and
a capture additionally requires the registered service's
durable confirmation of fulfillment (see "Fixed-price
purchases"). For metered activity, a capture additionally
requires the registered metering service's correlated,
verified cost evidence, and never exceeds the authorized
hold (see "Metered activity settlement"). External receipt
evidence and its approval use trusted contexts only, with no
service boundary at all (see "External receipt evidence").
For every other method, verified identity and
authorization must still come from a future service
boundary.

## Not in this phase

- RPC or network access (beyond the opt-in log
  delivery and the opt-in read interface), deployment,
  provisioned service users
- any monetary operation through the Gateway, and any
  monetary operation through Auth other than the opt-in
  internal transfer and fixed-price purchase above:
  funding, incurred-cost or provider settlement, real paid
  service APIs; spend grants other than transfer and
  purchase grants
- agent-facing or external endpoints for reads; choosing
  the internal caller of the read interface
- an owner-facing status verb for delivery
- separately authorized Provenance projections of
  monetary records (Provenance must not get raw log
  access)
- real external revenue, provider overruns, real settlement
  (only the synthetic, in-process external receipt evidence
  workflow above exists)
- real paid-service endpoints, real fulfilment or metering
  (only the synthetic services exist), Provenance queries,
  real billing, provider price tables (the opt-in metered
  settlement above charges synthetic verified costs only)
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
- **Real paid services, incurred-cost settlement and
  external settlement** are later, separately approved
  stages. The fixed-price purchase protocol coordinates
  Auth, Balance and one service through durable,
  idempotent steps, not a distributed transaction.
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
