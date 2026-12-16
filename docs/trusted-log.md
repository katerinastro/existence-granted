# Trusted Log

## What it does

The Trusted Log keeps a permanent record of what the
system did.

Other services send it events: an account was created,
a grant was given, the system was frozen, a page was
fetched. The log stores them in order and links them
together so that changes can be noticed later.

Agents cannot write to the log. Only control-plane
services can.

## How it works

### Two separate records

The log keeps two kinds of entries, and never mixes them.

**Trusted events** describe what the infrastructure saw
or did. They are the official record.

**Agent claims** describe what an agent said about
itself, such as "I spent $20". They are kept for
analysis. They are never treated as true, and they
cannot change the official record.

Every agent claim names the account it came from.

### Adding only

The log has commands to add entries and to read them.
It has no command to change or delete an entry.

### Linking entries

Each trusted event includes a SHA-256 hash of its
contents and of the event before it. This makes a chain.

If someone changes or removes one event, the chain
breaks at that point, and the `verify` command reports
where.

### Removing secrets

Before anything is stored, the log removes secrets such
as API keys, access tokens and passwords. It does this
even if the sending service already did it.

Fields used to look things up, such as event types and
account ids, are refused if they look like a secret,
instead of being changed.

### Who can write what

Services connect through a Unix socket. The operating
system tells the log which Unix user is calling. The
message itself cannot change this.

Each service runs as its own Unix user. The log uses
this to decide:

- which commands a service may use;
- which events a service may write. Only the Account &
  Authority service can write authority events, such as
  `account.*`, `grant.*`, `auth.*` and `system.freeze`.
  Only the fetch service can write `research.fetch`;
- which service is recorded as the producer of an event.
  The log decides this itself. It does not trust the
  name the service sends.

In production, the log refuses to start if a writing
service shares its Unix user with any other service.

### Monetary records (Balance producer)

`balance.*` events are reserved for an optional Balance
producer role. That role exists only if the config names
a user for it under `service_users.balance`; there is no
default user, so an existing configuration gains no new
writer. The log accepts `balance.*` events only when that
role is configured AND `balance.trusted_log_delivery` is
the boolean `true` in the log's own configuration. If
either is missing, or the flag is `false` or not a
boolean (`"true"`, `1`, `null`), or the `balance` section
is not a mapping, nobody may write `balance.*` events
(`denied`; the Balance outbox keeps them pending). The
log still starts and serves every other producer.

The Balance producer has the least rights of any writer:

- it may call `append` and nothing else (no `query`,
  `verify`, `stats`, claims or citation check);
- only for the approved monetary types:
  `balance.asset_defined`, `balance.account_opened`,
  `balance.issued`, `balance.transferred`,
  `balance.hold_placed`, `balance.hold_captured`,
  `balance.hold_voided`, `balance.compensated`,
  `balance.metered_incident_opened`,
  `balance.metered_incident_resolved`,
  `balance.external_observation_recorded`,
  `balance.external_observation_held`. Any other
  type, including unreserved ones, is refused, and no
  other type exists in the `balance.` namespace;
- the two metered incident types only with exactly their
  approved payload (`common/metered_incident_events.py`):
  identifiers, a short resolution code, an evidence digest
  and exact integers, never raw evidence or free text;
  anything else is refused (`bad_request`), not rewritten;
- the two external receipt types likewise only with exactly
  their approved payload
  (`common/external_receipt_events.py`): ids, status and
  outcome codes, a currency code, an evidence digest and
  exact integer minor units, never a native transaction
  reference, account reference or free text;
- only with a stable event id;
- only if the redactor would leave the actor and payload
  unchanged. Monetary records are refused rather than
  rewritten, so a stored amount, account or reference is
  never silently changed.

Its producer is derived from its Unix user like any
other ("balance"), and its event ids are scoped to it.
In production the log refuses to start if the Balance
user is shared with any other role.

Who may read monetary records: `query` returns
`balance.*` events only to the dashboard (owner) and the
log's own user (operator). For every other caller they
are left out of every query, including broad and prefix
queries, as if they did not exist. In production a
caller sees them only if its Unix user belongs to exactly
one configured role and that role is the dashboard or the
log: a user shared with any other role never reads them.
The log also refuses to start in production if the
dashboard or log user is shared with another role,
whenever the Balance role is configured (delivery on or
off) or the ledger already holds `balance.*` records, so
disabling delivery or removing the Balance user later
does not relax this. Receipts of a Balance
operation stay with the Balance store. A future
Provenance service would need its own, separately
authorized projection, not raw log access.

### Events with a stable id (deduplication)

A service may send an event with three extra fields:
`event_id`, `occurred_at` and `event_version`. The
Account & Authority outbox always does.

- The log stores a given event id once per producer. The
  producer is the one the log works out from the Unix
  user, not the name in the message.
- If the same event arrives again, the log stores
  nothing new and returns the original receipt (`seq`,
  `entry_hash`, `ts`, with `duplicate: true`).
- If the same id arrives with different content (event
  type, actor, payload, occurrence time or version), the
  log refuses it with `event_id_conflict` and stores
  nothing.
- The permission checks (who may write which event type)
  run first. A refused caller never gets a receipt and
  learns nothing about existing ids.
- The duplicate check, the new entry, its hash-chain link
  and its receipt are saved in one transaction.

The id, the original occurrence time and the version are
saved inside the payload under `_event`. The hash chain
therefore covers them, and the hash format is unchanged.
Callers may not set `_event` themselves.

`ts` is when the log appended the event. `_event.occurred_at`
is when the sending service made the change. They come
from different clocks and mean different things.

Events sent without an id are stored exactly as before.

### Schema version

The log database records a schema version. Version 1
adds the `event_receipts` table. An older database is
upgraded at startup by adding that table only; no
existing entry is changed, so existing hashes and
`verify` results stay the same. A database with a newer
version than the code knows is refused.

### Citation check

When an agent cites a web page, a service can ask the
log whether that same account really fetched it.

An account cannot rely on pages that another account
fetched.

### Export

Every hour, by default, the log copies new events to
separate storage. This is called the export.

## Security

What the log does protect against:

- Agents cannot write to the log.
- No service can change or delete entries through the
  log's commands.
- A change to, or removal of, one event in the middle of
  the record is detected by `verify`.
- Only the Account & Authority service can write
  authority events.
- Only the fetch service can write fetch records.
- The recorded producer comes from the operating system,
  not from the message.
- Known kinds of secrets are removed before storage.
- In production, writing services must use separate
  Unix users.

What the log does **not** protect against yet:

- Someone who can write the database file can rewrite
  the whole chain and recompute every hash. The result
  passes `verify`. Only a comparison with a copy kept
  elsewhere would show it, and nothing does that yet.
- Removing the newest events is not detected by
  `verify`.
- The export does not check the chain first. Altered
  events are exported in their altered form.
- The export remembers its progress in the same
  database. Someone who can change that database can
  stop events from being exported.
- Events that have not been exported yet have no
  outside copy.
- The default export storage is ordinary files. S3
  storage is unchangeable only if the bucket has Object
  Lock with a retention period. This code does not set
  or check that.
- The log records the actor, account and execution ids
  that the sending service gives it. It cannot check
  them.
- Secret removal catches registered secrets and known
  formats. It cannot catch every possible secret.
- The `event_receipts` table that makes deduplication
  work is not part of the hash chain. Someone who can
  write the database can delete a receipt; a later retry
  would then store a second copy of the event. Both
  copies carry the same `_event.id` in the chain, so the
  duplicate can be found, but nothing looks for it
  automatically. A forged receipt could make the log
  return a wrong receipt or refuse a real event.
- In development mode the producer is
  `unverified:<name>`, so deduplication is scoped to the
  name the service sends, not to a verified identity.
- Monetary records are kept out of `query` results for
  other services, but `stats` (dashboard, killswitch)
  still counts them, and the export copies them in clear
  text to export storage, which is inside the operator
  boundary. Anyone who can read `ledger.db` or the export
  directly can read them.
- If the log's own user is shared with a non-writing
  service, that service can read monetary records. In
  production only writing roles are checked for sharing.

## Commands

Services call these over the Unix socket.

| Command | What it does | Who may call it |
|---|---|---|
| `append` | Add a trusted event, optionally with a stable id | Inference, fetch, capability, package, auth, dashboard, killswitch; Balance (if configured, monetary types only) |
| `append_claim` | Add an agent claim | Inference, capability, fetch |
| `query` | Read trusted events (`balance.*` only for dashboard and the log itself) | All writing services except Balance, and the log itself |
| `fetched_urls` | Citation check for one account | Capability, dashboard |
| `verify` | Check the hash chain | Dashboard |
| `stats` | Counts and latest hash | Dashboard, killswitch |

Any other command is refused.

## Development mode

In development mode every service runs as the same Unix
user. The log cannot tell services apart, so:

- any service can write any event (monetary events still
  need an approved type, a stable id and unchanged
  redaction);
- any reader can see monetary records;
- the producer is recorded as `unverified:<name>`.

A warning is printed at startup. Use development mode
only for local testing.

## Implementation

Language: Python

Database: SQLite (`ledger.db`)

Source: control-plane/services/log_service/

Shared code: common/hashchain.py, common/redact.py,
common/clients.py, common/storage.py,
common/outbox_relay.py (outbox delivery, used by Account
& Authority and Balance)

Tests: tests/test_log_service.py,
tests/test_log_auth_integration.py,
tests/test_audit_outbox.py,
tests/test_balance_log_integration.py

Run tests:

    python -m pytest -q

## Current status

As of December 14, 2026:

- Moved from an earlier single-agent experiment and
  adapted for many accounts.
- Account & Authority writes its events to the log.
- 116 automated tests passed in the full suite.
- Local service startup verified.

As of December 15, 2026 (pending test run and owner
review):

- Events with a stable id are deduplicated.
- Account & Authority sends its authority events through
  a transactional outbox (see
  [Account & Authority](account-and-authority.md)).
- New and updated tests are in
  tests/test_audit_outbox.py and
  tests/test_log_auth_integration.py. They have not yet
  been run.

Later on December 15, 2026 (not yet run, pending owner
review):

- Optional Balance producer role, reserved `balance.`
  namespace and owner/operator-only visibility of
  monetary records. Synthetic integration tests are in
  tests/test_balance_log_integration.py. Not deployed; no
  service user has been created.

## Limitations

- See "What the log does not protect against yet" above.
- Account & Authority events are no longer lost when the
  log is unavailable: they wait in the auth database and
  arrive later. Delivery is at least once; the log
  records each event once. This is not exactly-once
  delivery.
- If Account & Authority cannot save an audit event in
  its own database (not a log outage), a change that
  takes authority away still takes effect without its
  event. It leaves an explicit gap record in the auth
  database, not in this log. See "When the audit event
  cannot be written" in
  [Account & Authority](account-and-authority.md).
- Account & Authority marks an event delivered only when
  the receipt names the same `event_id` and has a valid
  `seq`, `entry_hash` and `ts`. This checks the receipt's
  form and id, not that the entry exists in the chain.
- Other services still send events directly. If the log
  is unavailable, their events are lost, and so are
  Account & Authority denial events (rejected tokens,
  refused reservations and rate limits).
- Production deployment has not been verified.
- Delegation and revocation over HTTP are tested by
  calling the web application directly in the test
  process, not through a real network connection or
  HTTPS.

Planned work is listed in the
[Trusted Log roadmap](trusted-log-roadmap.md).
