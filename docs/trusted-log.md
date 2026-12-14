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

## Commands

Services call these over the Unix socket.

| Command | What it does | Who may call it |
|---|---|---|
| `append` | Add a trusted event | Inference, fetch, capability, package, auth, dashboard, killswitch |
| `append_claim` | Add an agent claim | Inference, capability, fetch |
| `query` | Read trusted events | All writing services and the log itself |
| `fetched_urls` | Citation check for one account | Capability, dashboard |
| `verify` | Check the hash chain | Dashboard |
| `stats` | Counts and latest hash | Dashboard, killswitch |

Any other command is refused.

## Development mode

In development mode every service runs as the same Unix
user. The log cannot tell services apart, so:

- any service can write any event;
- the producer is recorded as `unverified:<name>`.

A warning is printed at startup. Use development mode
only for local testing.

## Implementation

Language: Python

Database: SQLite (`ledger.db`)

Source: control-plane/services/log_service/

Shared code: common/hashchain.py, common/redact.py,
common/clients.py, common/storage.py

Tests: tests/test_log_service.py,
tests/test_log_auth_integration.py

Run tests:

    python -m pytest -q

## Current status

As of December 14, 2026:

- Moved from an earlier single-agent experiment and
  adapted for many accounts.
- Account & Authority writes its events to the log.
- 116 automated tests passed in the full suite.
- Local service startup verified.

## Limitations

- See "What the log does not protect against yet" above.
- If the log is unavailable, the sending service carries
  on, and the event is lost.
- Production deployment has not been verified.
- Delegation and revocation over HTTP are not yet
  covered by integration tests.

Planned work is listed in the
[Trusted Log roadmap](trusted-log-roadmap.md).
