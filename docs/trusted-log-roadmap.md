# Trusted Log Roadmap

This page lists work that has been agreed but not yet
done. None of it is implemented.

The current behaviour is described in
[Trusted Log](trusted-log.md).

## Next: Transactional Outbox

**Priority: next implementation.**

### Problem

Services send events to the log after they act. If the
log is unavailable, the action still happens but its
event is lost. The only trace is an error message in the
sending service's own output.

The same happens when the log refuses an event.

### What is needed

- **Durable delivery.** A service saves the event in its
  own database, in the same transaction as the action.
  A separate step sends saved events to the log and
  retries until the log accepts them.
- **Duplicate prevention.** Each event gets a unique id.
  The log ignores an event it has already stored, so
  retries do not create copies.
- **Visible failure.** Events that cannot be delivered,
  or that the log refuses, stay recorded and can be
  seen. They are never silently dropped.

### Done when

- Stopping the log loses no events. They arrive once the
  log is back.
- Sending the same event twice stores it once.
- Tests cover both cases.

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

Delegation and revocation through the HTTP endpoints
(`/authority/delegate` and `/authority/revoke`) are not
tested together with the Trusted Log. The HTTP test
client needs a package that is not installed yet.

### What is needed

Approve the test dependency, then test both endpoints
and the events they record in the log.

### Done when

Tests show that delegation and revocation through HTTP
record the correct events, with the correct accounts,
in a chain that verifies.
