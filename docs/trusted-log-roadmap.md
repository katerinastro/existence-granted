# Trusted Log Roadmap

This page lists work that has been agreed but not yet
done, plus follow-ups from finished work.

The current behaviour is described in
[Trusted Log](trusted-log.md).

## Transactional Outbox: implemented for Account & Authority

**Status: implemented, awaiting test run and owner
review (December 15, 2026).**

Account & Authority saves each authority event in its own
database, in the same transaction as the change. A relay
in the auth service sends saved events to the log and
retries with increasing delays. The log stores each event
id once per producer. Events the log refuses stay in the
auth database and are shown by the owner-only
`audit_outbox_status` command. Details are in
[Account & Authority](account-and-authority.md) and
[Trusted Log](trusted-log.md).

### Follow-ups (not done)

- **Other services.** Only Account & Authority uses the
  outbox. The fetch, inference, capability and package
  services still send events directly and lose them if
  the log is down.
- **Denial events.** Account & Authority still sends
  denials (rejected tokens, refused reservations, rate
  limits) directly. They are lost if the log is down.
- **Unlogged changes.** Some Account & Authority changes
  have never been logged: a throttle ending on its own,
  reservations being made, claimed, released or expired,
  rate and denial counters, fetch settlements. Deciding
  which should become events is a separate decision.
- **Refused events.** There is no command to resend an
  event the log refused. It stays visible but needs a
  manual decision.
- **Outbox size.** Delivered rows are kept forever. A
  retention rule for delivered rows needs to be agreed.
- **Receipt check.** Nothing yet compares the
  `event_receipts` table with the `_event.id` values in
  the chain to detect deleted or forged receipts.
- **Alerting.** Pending and refused events are visible on
  request but do not raise an alert.
- **Audit gaps.** A restrictive change saved without its
  event (because only the outbox write failed) leaves an
  `audit_gaps` row in the auth database. Gaps are not
  sent to the log, raise no alert, and cannot be
  acknowledged. Whether and how to forward a gap notice
  to the log once the outbox works again needs a
  decision.
- **Whole auth database failure.** Not covered by the
  outbox or the gap fallback. An independent emergency
  mechanism is tracked in existence-granted issue #13 and
  is a pre-deployment safety gate.

## Verification before export

### Problem

The export copies events without checking the hash chain
first. If events were changed in the database, the
changed versions are exported.

### What is needed

Before each export, check the chain from the last
exported event onwards. If the check fails, do not
export, and raise an alert.

### Done when

A test that changes an unexported event shows that the
export is refused.

## Protection of export progress markers

### Problem

The export remembers how far it got in the same database
it exports from. Someone who can change that database can
move the marker forward, and the skipped events are never
exported.

### What is needed

Keep the progress record somewhere the database cannot
change, for example with the exported files, and compare
the two before each export.

### Done when

A test that moves the marker forward is detected.

## Independent cryptographic anchoring and verification

### Problem

The hash chain uses plain SHA-256 with no secret key.
Someone who can write the database can rewrite the whole
chain and recompute every hash. Removing the newest
events is also not detected.

### What is needed

- Regularly record the latest hash somewhere the log
  host cannot change. Alternatively, sign it with a key
  the log host cannot read.
- Regularly and automatically compare the live chain
  with that record and with the export.

### Done when

- A fully rewritten chain is detected.
- Removing the newest events is detected.

## S3 Object Lock configuration and validation

### Problem

Exported files can be changed. The default storage is
ordinary files. On S3, files are protected only if the
bucket has Object Lock with a retention period, and this
code neither sets nor checks that. The `object_lock`
setting only hides a warning.

### What is needed

- Set a retention period on every exported object.
- At startup in production, check that the bucket has
  Object Lock enabled. Refuse to start if it does not.

### Done when

- A production setup without Object Lock refuses to
  start.
- Exported objects cannot be changed or deleted during
  their retention period.

## Verified account and execution attribution

### Problem

The log records the producer from the operating system,
but it records the actor, account id and execution id
exactly as the sending service gives them. A wrong or
compromised service could attribute events or claims to
the wrong account.

### What is needed

A way for the log to confirm the account and execution
ids, for example from a credential issued by Account &
Authority that the log can check.

### Done when

An event or claim with an account or execution id that
the sending service cannot prove is refused.

## HTTP delegation and revocation integration tests

### Problem

Delegation, revocation and token refresh through HTTP
(`/authority/delegate`, `/authority/revoke`,
`/token/refresh`) are now tested together with the
Trusted Log by calling the web application directly in
the test process. No new package was needed. These tests
do not open a network connection or use HTTPS, so the
real listener, TLS and source-address handling are still
untested end to end.

### What is needed

Approve an HTTP test client (or a test that starts the
real server), then test the endpoints over a real
connection.

### Done when

Tests over a real connection show that delegation and
revocation record the correct events, with the correct
accounts, in a chain that verifies.
