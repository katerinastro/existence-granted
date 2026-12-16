# Account & Authority

## What it does

Account & Authority controls what agents are allowed to do.

It runs outside the agent. Changing the agent's model,
runtime, or instructions does not change its permissions.

An agent can use the permissions it has been given,
but cannot give itself more.

## How it works

### Account

An account holds permissions. It stays the same even
when the agent changes its runtime.

### Execution

An execution is a running instance associated with
an account. Its credentials can be revoked without
deleting the account.

### Credentials

Credentials allow an execution to authenticate itself.
They can expire, be renewed, or be revoked.

Credentials are not the agent's identity.

### Grants

A grant gives an account permission to use a capability.
It can limit how much the account can spend, how many
times it can use the capability, and for how long.

### Delegation

An account can pass some of its permissions to another
account if the original grant allows it.

It cannot delegate more authority than it holds.

### Revocation

Permissions can be withdrawn according to the
revocation rules of the grant.

### Reservations and freeze

A reservation checks the system state, the credential,
the grant and the budget, and records the reservation,
all in one write transaction. A freeze committed before
that transaction denies it (`frozen`) and nothing is
reserved or consumed. A freeze committed after it does
not undo the reservation, but the reservation cannot be
claimed: claiming re-checks the state, the credential
and the grant. Neither check can recall an action that
was already sent before the freeze.

### State checks and throttle expiry

Every decision that depends on the system state reads it
inside the same write transaction as the change it
allows: reservations, claims, rate consumption, token
refresh, delegation and owner token issue. A missing
state record counts as frozen. Only a freeze denies these
actions; a throttle does not, as before.

- A throttle ends on its own when its time runs out. The
  change back to active is made only if the system is
  still throttled and the time has still run out when the
  change is saved. A freeze, unfreeze or new throttle
  saved in the meantime is kept.
- A freeze never ends on its own. Only the owner's
  `unfreeze` ends it, as before.
- A new throttle never shortens a throttle that is still
  running. It can only extend it.

### Numerical inputs

Spend ceilings, invocation counts, grant durations,
reservation and settlement amounts, rate costs and meter
amounts are checked before anything is written
(`authority_inputs.py`). The following are refused: NaN,
infinities, negative values, booleans, strings, and
values out of range. An amount must be at most 2^53; a
count must fit a 64-bit integer. A duration must be a
whole number of days, at least 1. Over RPC the error is
`bad_request`; over HTTP delegation it is 400. Refusing
an input changes nothing. It writes no audit event or
denial, and does not trigger an automatic freeze or
throttle.

- A missing or `null` ceiling, count or duration on a
  grant keeps its existing meaning: no limit of that
  kind.
- A reservation or settlement amount is required. It
  never defaults to zero.
- Zero is accepted wherever it was before.
- A settlement larger than the reservation is still
  recorded.
- The configured limits in `control_plane.yaml` are
  checked at startup. An invalid value stops the
  service.

These USD figures are SQLite REAL authority limits,
not balances, and are never converted into Balance
amounts.

### Audit events (transactional outbox)

Every authority change listed below writes its audit
event into the `audit_outbox` table of the auth database,
in the same transaction as the change. For changes that
give authority, either both are saved or neither is: if
the event cannot be saved, the change is undone and the
request fails. Changes that take authority away are
handled differently when only the event cannot be saved;
see "When the audit event cannot be written" below.

A relay inside the auth service sends saved events to the
[Trusted Log](trusted-log.md). Its delivery code now lives
in `common/outbox_relay.py`, shared with Balance &
Transactions; Auth's behaviour, settings and status
report are unchanged:

- Right after each change, and in the background every
  second. The "right after" attempt never waits behind a
  delivery that is already running, and gives up after
  2 seconds (`auth.outbox_flush_timeout_seconds`); the
  event stays pending and the background relay sends it.
- In the order the changes were saved. If an event
  cannot be sent, later events wait behind it.
- On failure it waits before trying again, starting at
  1 second and doubling up to 5 minutes.
- An event is marked delivered only after the log
  returns a receipt for that same event: the receipt's
  `event_id` must match the pending event, `seq` must be
  a positive integer, `entry_hash` a 64-character
  lowercase hex hash, and `ts` an ISO 8601 time. A
  receipt that fails these checks is not treated as
  delivery; the event stays pending with the error
  `malformed_receipt` or `receipt_mismatch` and is tried
  again later.
- If the log refuses an event for good (for example the
  id is already used with different content), the event
  is marked `rejected`, kept, and skipped. That one event
  is then missing from the log.
- Events still waiting are kept across restarts.

Delivery is at least once. If the log stored an event but
the confirmation was lost (crash, timeout, shutdown), the
event is sent again; the log recognises its id and
returns the original receipt, so it is stored once.

Each event has a random stable id, a content version, and
the time the change was made (`occurred_at`). The log's
own `ts` is when it arrived. Order in the log matches the
order of changes in this service, apart from rejected
events. It says nothing about the order relative to other
services' events.

Secrets are removed before the event is saved: issued
tokens and refresh credentials are never passed to the
event, and other values go through the same redaction as
the log.

The owner can call `audit_outbox_status` over the Unix
socket to see how many events are pending, delivered and
rejected, the oldest pending event with its last error,
and every rejected event. Payloads are not shown.

Rows are never deleted automatically. Database triggers
stop event content from being changed, delivered and
rejected rows from going back to pending, and
undelivered rows from being deleted.

#### When the audit event cannot be written

Three different situations are handled differently.

**1. The Trusted Log is down.** Nothing special happens.
Changes and their events are saved together; events stay
pending in the outbox and are delivered when the log is
back. This is not an audit gap.

**2. Only the audit event cannot be saved** (for example
the outbox insert hits a constraint or trigger, or the
event payload cannot be built), while the auth database
can still save the change itself.

- Changes that **give** authority are undone and the
  request fails, as before: creating accounts,
  executions and grants, delegation, issuing tokens and
  refresh credentials (including `/token/refresh`),
  unfreezing, and marking a commit trusted. Inference
  settlement is also kept all-or-nothing.
- Changes that **take** authority away still take effect:
  `freeze`, automatic freeze (budget) and automatic
  throttle (rate), `revoke_all_tokens`,
  `revoke_refresh_credential`,
  `revoke_execution_credentials`, `revoke_grant`,
  `/authority/revoke`, and `revoke_commit_trust`.

  For these, the failed event write is undone to a
  savepoint, so no partial event is left behind. In its
  place, a row is written to the `audit_gaps` table in
  the same transaction as the change. The change and the
  gap row are saved together or not at all. Gap rows
  cannot be changed or deleted (database triggers).

  The response says so explicitly: it gains
  `"audit_degraded": true` and an `audit_gap` object
  (`gap_id`, `action`, `event_type`, `error`,
  `recorded`). A CRITICAL line is written to the service
  log. If the gap row cannot be written either, the
  change still takes effect, `recorded` is `false`, a
  CRITICAL `AUDIT GAP NOT RECORDED` line is written, and
  an in-memory counter is raised (lost on restart).

  Which changes may use this fallback is fixed per store
  method, not chosen by the caller. Only outbox errors
  and SQLite errors from the audit step use it. Any other
  error undoes the whole change and fails the request.

**3. The auth database itself fails** (the change cannot
be written, the commit fails, or SQLite abandons the
transaction, e.g. disk full). The request fails and
nothing is reported as done; no gap row is written.
There is no separate emergency path for this case yet;
see Limitations.

Mandatory enforcement happens before any network wait.
When a reservation or rate limit is refused, or a
settlement crosses a budget, the automatic freeze or
throttle is saved first. Only then does the service send
the best-effort denial event to the log and nudge the
relay. A slow or stalled Trusted Log cannot delay it.

`audit_outbox_status` also reports:

- `audit_gaps`: number of gap rows, and
  `audit_gap_events`: the most recent ones (no summary).
- `unrecorded_audit_gaps_since_start`: gaps whose gap
  row could not be written, since the service started.
- `degraded`: true if either of the above is non-zero.
  It stays true while any gap row exists; there is no
  command to acknowledge a gap.

Changes that were saved with a gap are **not** in the
Trusted Log and are not sent there later.

#### What is recorded

| Path | Event | Recorded when |
|---|---|---|
| `create_account` (owner) | `account.created` | Always |
| `create_execution` (owner) | `execution.created` | Always |
| `revoke_execution_credentials` (owner) | `execution.credentials_revoked` | Execution exists |
| `create_grant` (owner) | `grant.created` | Always |
| `revoke_grant` (owner) | `grant.revoked` | Always, with `ok` |
| `freeze` (owner, killswitch) | `system.freeze` | Always |
| `unfreeze` (owner) | `system.unfreeze` | Always |
| `issue_token` (owner) | `auth.token_issued` | Always |
| `revoke_all_tokens` (owner) | `auth.tokens_revoked` | Always, with count |
| `issue_refresh_credential` (delivery) | `auth.refresh_credential_issued` | Always |
| `revoke_refresh_credential` (delivery) | `auth.refresh_credential_revoked` | Always, with `revoked` |
| `mark_commit_trusted` (owner) | `git.commit_trusted` | Always |
| `revoke_commit_trust` (owner) | `git.commit_trust_revoked` | Always, with `ok` |
| `usage_settle` (inference spend) | `inference.settled` | First settlement only |
| Budget limit reached | `auth.auto_freeze` | Always |
| Rate limit reached | `auth.auto_throttle` | Always, also if already frozen |
| POST /token/refresh | `auth.token_issued` (actor `SUPERVISOR`) | One per token |
| POST /authority/delegate | `grant.delegated` | Delegation made |
| POST /authority/revoke | `grant.delegation_revoked` | Revocation made |

"Always, with `ok`" means the attempt is recorded even if
nothing matched, as before.

Sent directly and best-effort, as before (lost if the log
is down, not stored in the outbox):

- `auth.token_rejected`, `auth.reserve_denied`,
  `auth.rate_denied`.

Changes that have never been recorded and still are not:

- A throttle ending on its own when its time runs out.
- Reservations being made, claimed, released or expired,
  and the grant invocation counts they use.
- Rate and denial counters.
- Settlement of non-inference (fetch) spend.
- Renaming an account (not reachable through the service).

### Balance account reads (opt-in)

Off by default. When `service_users.balance` is set and
`balance.account_reads` is the boolean `true` (see
[Balance & Transactions](balance-and-transactions.md),
"Account-scoped reads"):

- The owner's `issue_token` accepts the `balance_read`
  capability. Such a token is bound to an account and an
  execution, like the others, and is revoked by freeze,
  `revoke_all_tokens` and `revoke_execution_credentials`.
  `/token/refresh` never mints it.
- The Balance uid may call `introspect`, and nothing
  else. If that uid has no other reader role, it may
  only ask about `balance_read` tokens.
- `introspect` re-checks a stored `balance_read` token
  before calling it valid: its account/execution binding
  must still be present, consistent and not blocked
  (otherwise `invalid_binding`).
- In production the Balance uid must belong to no other
  role. If it is shared, this service refuses the opt-in
  (logged as an error): it behaves exactly as if the
  setting were absent.

This service still decides identity; it is never told
about balances. Nothing else changes: other verbs, uid
rules, token types, budgets and audit events are as
before. Without the setting, `balance_read` is an unknown
capability and the Balance uid can call no verb. The
opt-in is enforced where tokens are received, not only
where they are issued: `introspect` answers
`capability_not_enabled` to any caller asking about
`balance_read`, without reading anything, so a token
issued while reads were enabled is invalid while they are
not. (Tokens are not revoked by switching the setting
off; if it is switched on again before they expire, they
are accepted again. Revoke them explicitly if that is not
wanted.)

### Internal transfer authorization (opt-in)

Off by default. When `service_users.balance` is set and
`balance.account_transfers` is the boolean `true` (see
[Balance & Transactions](balance-and-transactions.md),
"Internal transfers"):

- The owner's `issue_token` accepts the `balance_transfer`
  capability (prefix `cpbtx_`). It is bound to an account
  and execution, revoked like other tokens, and never
  minted by `/token/refresh`. It is separate from
  `balance_read`; neither can stand in for the other.
- The owner's `create_grant` accepts
  `capability: balance_transfer` with `asset_code` and
  `max_total_subunits` (an exact integer of subunits,
  required), plus optional `max_invocations` and
  `expires_in_days`. `max_spend_usd`, `delegatable` and a
  scope are refused, and `delegate_grant` refuses transfer
  grants. The limit lives in `transfer_grant_limits`; the
  REAL USD columns are never used for it. The legacy
  `usage_reserve` path refuses the `balance_transfer`
  capability outright (`unsupported_grant`, nothing
  written, no invocation consumed), so it can never consume
  or count against a transfer grant.
- The Balance uid may introspect `balance_transfer` tokens
  and call four verbs that exist only with the opt-in:
  `transfer_reserve` (durable reservation against the
  grant, before funds are held; a refusal is recorded too,
  as a grant-less `denied` row that is the final answer
  for that intent, so a concurrent or delayed retry can
  never turn it into a reservation), `transfer_claim` (the
  single-use ordering point: re-checks freeze, the
  reserving token and binding, and the grant; `claimed` or
  durably `denied`), `transfer_cancel` (only before the
  claim; writes a tombstone for an unseen request) and
  `transfer_complete` (records the capture operation). All
  are idempotent per (account, request id) and bound to
  the intent digest; another intent under the same id is
  `conflict`.
- Transfer reservations never expire on a timer and are
  not touched by the reservation sweep.
- Events `auth.transfer_reserved`, `auth.transfer_claimed`
  and `auth.transfer_completed` are written with their
  change (all-or-nothing). `auth.transfer_denied` (a
  refused reservation or claim) and
  `auth.transfer_cancelled` restrict authority and use the
  audit-gap fallback. Payloads carry identifiers and state,
  never amounts, wallets or assets.
- In production the Balance uid must belong to no other
  role, as for reads.

Without the setting nothing changes: `balance_transfer` is
an unknown capability for tokens and grants, and the
transfer verbs do not exist. This service still never sees
balances; Balance never decides permission.

### Fixed-price purchase authorization (opt-in)

Off by default. When `service_users.balance` is set and
`balance.account_purchases` is the boolean `true` (see
[Balance & Transactions](balance-and-transactions.md),
"Fixed-price purchases"). Separate from transfers in every
respect: capability, grants, limit and authorization
tables, request ids and audit events.

- The owner's `issue_token` accepts the `balance_purchase`
  capability (prefix `cpbpu_`), bound to an account and
  execution, never minted by `/token/refresh`. A read or
  transfer token is never accepted for a purchase, and a
  purchase token is never accepted for a read or transfer.
- The owner's `create_grant` accepts
  `capability: balance_purchase` with `asset_code`,
  `service_id` and `max_total_subunits` (all required),
  plus optional `max_invocations` and `expires_in_days`.
  `max_spend_usd`, `delegatable` and a scope are refused,
  and `delegate_grant` refuses purchase grants. A purchase
  grant of any other form is refused at use
  (`unsupported_grant`). The limit lives in
  `purchase_grant_limits`. The legacy `usage_reserve` path
  refuses the `balance_purchase` capability outright, so it
  can never consume or count against a purchase grant.
- **Monetary limit vs invocation limit.** The price of a
  `reserved`, `claimed` or `completed` (charged) purchase
  counts against `max_total_subunits`; a `released`,
  `cancelled` or `denied` one does not. One invocation is
  consumed per successful reservation and is never
  returned, also not on release: `max_invocations` bounds
  authorized attempts, not charges.
- The Balance uid may introspect `balance_purchase` tokens
  and call five verbs that exist only with the opt-in:
  `purchase_reserve`, `purchase_claim` (the single-use
  ordering point, before any fulfillment begins),
  `purchase_cancel` (only before the claim),
  `purchase_complete` (records the capture: charged) and
  `purchase_release` (a claimed purchase whose fulfillment
  the service confirmed as not done: the price is released
  from the grant). A claimed purchase ends `completed` or
  `released`, never `denied` or `cancelled`; a completed
  one is never released and a released one never completed.
  All are idempotent per (account, purchase id) and bound
  to the purchase intent digest.
- Events `auth.purchase_reserved`, `auth.purchase_claimed`
  and `auth.purchase_completed` are written with their
  change. `auth.purchase_denied`, `auth.purchase_cancelled`
  and `auth.purchase_released` restrict authority and use
  the audit-gap fallback. Payloads carry identifiers, the
  service id and state; never prices, wallets or assets.

### Metered activity authorization (opt-in)

Off by default. When `service_users.balance` is set and
`balance.account_metered` is the boolean `true` (see
[Balance & Transactions](balance-and-transactions.md),
"Metered activity settlement"). Separate from transfers and
purchases in every respect: capability, grants, limit and
authorization tables (`metered_grant_limits`,
`metered_authorizations`, in `metered_authority.py`),
request ids and audit events.

- The owner's `issue_token` accepts the `balance_metered`
  capability (prefix `cpbmt_`), bound to an account and
  execution, never minted by `/token/refresh`. No other
  token is accepted for metered work, and a metered token
  is accepted for nothing else. No token or grant is issued
  automatically.
- The owner's `create_grant` accepts
  `capability: balance_metered` with `asset_code`,
  `service_id` and `max_total_subunits` (all required; an
  exact lifetime limit in integer subunits), plus optional
  `max_invocations` and `expires_in_days`. A USD ceiling,
  delegation and a scope are refused, `delegate_grant`
  refuses metered grants, and any other metered grant form
  is refused at use (`unsupported_grant`). The legacy
  `usage_reserve` path refuses `balance_metered` outright:
  legacy floating-point USD budgets are never read as, or
  converted into, metered monetary authority.
- **Monetary limit.** A `reserved` or `claimed` activity
  counts its full authorized maximum; a `settled` one counts
  only the amount actually charged (the unused remainder is
  released); `cancelled` and `denied` count nothing. A
  verified cost above the maximum is never counted or
  charged beyond the maximum; Balance records the
  difference as a system-side incident.
- **Invocation limit.** One invocation is consumed per
  successful reservation and never returned, also at zero
  cost: `max_invocations` bounds authorized attempts.
- The Balance uid may introspect `balance_metered` tokens
  and call four verbs that exist only with the opt-in:
  `metered_reserve` (authority for the maximum, before any
  hold), `metered_claim` (the single-use ordering point,
  before any dispatch; re-checks freeze, token binding and
  grant), `metered_cancel` (only before the claim) and
  `metered_settle` (records the capture or void and the
  exact `charged_amount`, 0 to the maximum). A claimed
  activity always ends `settled`, never `denied`: dispatched
  work is reconciled on evidence without a fresh token. A
  recorded charge is never changed (`conflict`). All verbs
  are idempotent per (account, request id) and bound to the
  metered intent digest.
- Events `auth.metered_reserved` and `auth.metered_claimed`
  are written with their change. `auth.metered_denied`,
  `auth.metered_cancelled` and `auth.metered_settled` only
  reduce authority and use the audit-gap fallback.
  Payloads carry identifiers, the service id and state;
  never amounts, costs, wallets or assets.

## Example

Suppose Account A has permission to spend up to $100
on model inference.

If delegation is allowed, Account A can delegate
part of that permission to Account B.

Account B does not receive an additional budget.
Its spending remains subject to the original grant's
limits.

The agents cannot change these limits themselves.

## Security

- Permissions are enforced outside the agent.
- Administrative operations are restricted by Unix
  user permissions.
- Agents need valid credentials to delegate or revoke
  authority.
- Network connections outside localhost require HTTPS.
- Source IP restrictions provide an additional check.
- The system can be frozen in an emergency.
- Only authorized administrators can unfreeze it.
- Authority events are recorded in the
  [Trusted Log](trusted-log.md). Only this service
  can write them there.

## API

| Method | Endpoint | What it does |
|---|---|---|
| POST | /authority/delegate | Delegate permissions |
| POST | /authority/revoke | Revoke delegated permissions |
| POST | /token/refresh | Renew access tokens |
| GET | /state | Read the system state from an allowed IP |

Internal services communicate through a Unix socket.
The owner-only `audit_outbox_status` command reports
audit event delivery (see above).

## Implementation

Language: Python

Database: SQLite

HTTP API: FastAPI and Uvicorn

Source: control-plane/services/auth_service/

Configuration: control-plane/policy/control_plane.yaml

Run tests:

    python -m pytest -q

## Current status

As of December 9, 2026:

- Independent repository and Python environment.
- 59 automated tests passed.
- Local service startup verified.
- TLS configuration enforcement tested.

As of December 14, 2026:

- Connected to the Trusted Log. Integration tests
  check that authority actions are recorded in order,
  with the right accounts, without secrets, and in a
  hash chain that verifies.
- 116 automated tests passed in the full suite.

As of December 15, 2026 (pending test run and owner
review):

- Authority events go through a transactional outbox and
  are no longer lost when the Trusted Log is down.
- The auth database schema is version 6. Older code
  refuses to open it, so it cannot make changes without
  recording them.
- HTTP delegation, revocation and token refresh are
  tested with the Trusted Log by calling the web
  application directly in the test process.

As of December 15, 2026, later (pending test run and
owner review):

- Restrictive changes take effect with an explicit audit
  gap record when only the audit event cannot be saved.
  Changes that give authority still undo on that failure.
- Automatic freeze and throttle are saved before any
  network call to the log.
- Delivery receipts are checked against the pending
  event.
- The auth database schema is version 7 (adds
  `audit_gaps`).

As of December 15, 2026, pre-integration hardening
(pending test run and owner review):

- The freeze check in `reserve` is inside the
  reservation transaction (see "Reservations and
  freeze").
- Numerical authority inputs are validated, so they
  fail closed (see "Numerical inputs"). Behaviour
  changes for invalid input only. Before this change:
  - a NaN spend ceiling was stored as NULL, which
    means unlimited;
  - `expires_in_days=0` meant no expiry;
  - a missing reserve or settle amount was 0;
  - an infinite reservation triggered an automatic
    freeze;
  - a negative rate cost or meter amount reduced
    recorded usage.
- No schema change. Existing data is not migrated.

As of December 15, 2026, state consistency follow-up
(pending test run and owner review):

- State checks for rate consumption, delegation and owner
  token issue are made inside the transaction that makes
  the change (see "State checks and throttle expiry").
- Throttle expiry cannot replace a state saved after it
  was read, and a new throttle never shortens a running
  one.
- Behaviour changes: rate consumption with no state
  record is refused as `frozen`, as reservations already
  were. Delegation refused by the in-transaction check
  returns 423 `frozen`, the same answer as the earlier
  check. No schema or configuration change.

## Limitations

- **Grants written before input validation are not
  re-checked.** A grant created with a NaN ceiling has
  NULL (unlimited) and cannot be told apart from a
  deliberate unlimited grant. The `grant.created` event
  does not record the ceiling either. The same applies
  to `expires_in_days=0`, which was stored as no expiry.
  Rows holding infinities, strings or negative values
  are not detected. Review existing grants before
  integration.
- `record_meter` (proxy uids) may still write positive
  amounts to any meter, including `usd`. That can only
  use up budget, not add to it, but the meter names are
  not restricted.
- `create_grant`'s `request_id` and `experiment_id` are
  informational and still not validated.

- **Whole auth database failure is not covered.** If the
  auth database cannot save anything, a freeze or
  revocation fails and is reported as failed. Nothing
  else enforces it. An independent emergency mechanism
  for this case is tracked separately
  (existence-granted issue #13) and is required before
  deployment.
- This service changes only its own database. It does
  not reach into the proxies or other services: a
  revocation takes effect there only when they next ask
  this service (token introspection, reservations).
- Changes saved with an audit gap never reach the
  Trusted Log. The gap is visible only in this service's
  database, its status command and its service log. No
  alert is sent, and gaps cannot be acknowledged.
- A gap whose own gap row also failed is counted only in
  memory and in the service log; the count is lost on
  restart.
- The fallback is tested by injecting failures with
  SQLite triggers and a wrapped connection. Real disk,
  I/O and corruption failures have not been tested.
- Denial events are still sent directly and are lost if
  the Trusted Log is down. Some changes are not recorded
  at all; see "What is recorded" above.
- An event the log refuses is kept and shown, but there
  is no command to resend it.
- Pending or refused events are visible on request; no
  alert is raised.
- Delivered outbox rows are kept indefinitely.
- Store methods called directly (outside the service, as
  some unit tests do) record no event unless given an
  audit hook.
- HTTP endpoints are not yet tested over a real network
  connection or HTTPS.
- Production deployment has not been verified.
- End-to-end HTTPS and service access controls
  still require integration testing.
- Freezing currently affects the entire system.
- A full Balance & Transactions module is not
  yet implemented.
