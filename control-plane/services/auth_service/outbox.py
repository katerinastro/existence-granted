"""Transactional outbox for Account & Authority audit events.

Why this exists: the auth service used to change authority first and then send
the event to the Trusted Log. If the log was down, or refused the event, the
change stood and its record was lost.

Now each material change writes its audit event into `audit_outbox`, in the
same SQLite transaction and on the same connection as the change itself
(`enqueue` refuses to run outside an open transaction). Either both commit or
neither does. A relay then sends committed events to the Trusted Log and marks
them delivered only after the log returns a receipt for a committed append.

Delivery is at least once. The log makes recording idempotent: each event has
a stable id, and the log stores a given (producer, id) once, returning the
original receipt when the same event is sent again (see log_service). That is
idempotent recording, not exactly-once transport.

Ordering. `stream_seq` is the authority stream order. Writers take the
database write lock up front (BEGIN IMMEDIATE), so rows are inserted in commit
order. The relay sends rows strictly in `stream_seq` order and stops at the
first row that fails transiently, so a later event is never appended ahead of
an earlier one that is still pending. A row the log permanently refuses is
marked `rejected`, kept, reported, and skipped; that leaves a gap in the log
for that one event. `occurred_at` is the authority clock when the change was
made; the log's own `ts` is when the event was appended. Neither says anything
about ordering relative to other producers' events or to the best-effort
events the auth service still sends directly (denials, rejected tokens).

Nothing here deletes rows. Triggers make the event content immutable,
`delivered` and `rejected` terminal, and refuse deletion of rows that are not
delivered.

Three different failures, handled differently:

* Trusted Log outage. The outbox works; events are committed with their
  changes and stay `pending` until the log is back. Nothing is lost and no
  change is refused.
* Isolated enqueue failure. The authority database still commits, but the
  audit event itself cannot be written (a bad payload, a constraint or trigger
  on `audit_outbox`, ...). Changes that GIVE authority (grants, delegation,
  tokens, credentials, unfreeze, trust marks, accounts) still roll back: no
  new authority without its record. Changes that TAKE authority away (freeze,
  automatic freeze and throttle, revocations, trust withdrawal) go through
  `restrictive_audit`: the failed audit write is undone to a savepoint, an
  `audit_gaps` row is written in its place, and the restriction commits. The
  gap is explicit and permanent; it is never reported as a delivered event.
* Whole authority database failure. The change itself, or its COMMIT, fails.
  The error is raised and nothing is reported as done. An independent
  emergency mechanism for this case is NOT provided here (deferred to a
  separate pre-deployment safety gate).
"""

from __future__ import annotations

import json
import logging
import re
import secrets
import sqlite3
from collections.abc import Callable
from typing import Any

from common import outbox_relay as _relay
from common.dbutil import utc_now
from common.outbox_relay import (  # noqa: F401  (re-exported, unchanged names)
    ENTRY_HASH_RE,
    MAX_ERROR_TEXT,
    MAX_RECEIPT_TS_LEN,
    PERMANENT_ERRORS,
    RECEIPT_MALFORMED,
    RECEIPT_MISMATCH,
    STATUS_DELIVERED,
    STATUS_PENDING,
    STATUS_REJECTED,
)
from common.redact import default_redactor

log = logging.getLogger(__name__)

#: Version of the event content written to the outbox and sent to the log.
#: Bump when the meaning or shape of a payload field changes.
EVENT_SCHEMA_VERSION = 1

#: Key the Trusted Log uses for the delivery envelope inside a stored payload.
#: An outbox payload may not use it itself.
ENVELOPE_KEY = "_event"

#: Same rule as the log service: lowercase dotted names.
EVENT_TYPE_RE = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)*$")

_EVENT_SAVEPOINT = "audit_event"
_GAP_SAVEPOINT = "audit_gap"

OUTBOX_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS audit_outbox (
        stream_seq      INTEGER PRIMARY KEY AUTOINCREMENT,
        event_id        TEXT NOT NULL UNIQUE,
        event_version   INTEGER NOT NULL,
        event_type      TEXT NOT NULL,
        actor           TEXT NOT NULL,
        payload         TEXT NOT NULL,
        occurred_at     TEXT NOT NULL,
        status          TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'delivered', 'rejected')),
        attempts        INTEGER NOT NULL DEFAULT 0,
        next_attempt_at TEXT NOT NULL,
        last_attempt_at TEXT,
        last_error      TEXT,
        delivered_at    TEXT,
        log_seq         INTEGER,
        log_entry_hash  TEXT,
        log_ts          TEXT
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_audit_outbox_status ON audit_outbox(status, stream_seq)",
    """
    CREATE TRIGGER IF NOT EXISTS audit_outbox_content_immutable
    BEFORE UPDATE OF event_id, event_version, event_type, actor, payload,
                     occurred_at, stream_seq
    ON audit_outbox
    BEGIN
        SELECT RAISE(ABORT, 'audit_outbox event content is immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_outbox_terminal_status
    BEFORE UPDATE OF status ON audit_outbox
    WHEN OLD.status != 'pending'
    BEGIN
        SELECT RAISE(ABORT, 'audit_outbox status is terminal');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_outbox_no_unresolved_delete
    BEFORE DELETE ON audit_outbox
    WHEN OLD.status != 'delivered'
    BEGIN
        SELECT RAISE(ABORT, 'unresolved audit_outbox rows cannot be deleted');
    END
    """,
)

#: Evidence that a restrictive change committed WITHOUT its audit event.
#: Written in the change's own transaction, so a gap row exists exactly when
#: the restriction committed. Rows are never updated or deleted.
AUDIT_GAP_SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS audit_gaps (
        gap_id      INTEGER PRIMARY KEY AUTOINCREMENT,
        action      TEXT NOT NULL,
        event_type  TEXT NOT NULL,
        actor       TEXT NOT NULL,
        occurred_at TEXT NOT NULL,
        error       TEXT NOT NULL,
        summary     TEXT NOT NULL
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_gaps_immutable
    BEFORE UPDATE ON audit_gaps
    BEGIN
        SELECT RAISE(ABORT, 'audit_gaps rows are immutable');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS audit_gaps_no_delete
    BEFORE DELETE ON audit_gaps
    BEGIN
        SELECT RAISE(ABORT, 'audit_gaps rows cannot be deleted');
    END
    """,
)


class OutboxError(RuntimeError):
    """An audit event could not be written. Raised inside the mutation's
    transaction, so the mutation rolls back with it."""


#: Called by AuthStore inside the mutation's transaction with the connection
#: and a result dict that never contains an issued secret.
AuditHook = Callable[[sqlite3.Connection, dict[str, Any]], None]


def _canonical(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def new_event_id() -> str:
    return f"evt_{secrets.token_hex(16)}"


def enqueue(
    conn: sqlite3.Connection,
    event_type: str,
    *,
    actor: str,
    payload: dict[str, Any],
) -> str:
    """Write one audit event into the caller's open transaction.

    Redaction happens here, before anything is durable: plaintext credentials
    and secret-looking values never reach the outbox table or its WAL.
    """
    if not conn.in_transaction:
        raise OutboxError(
            "audit events must be enqueued inside the mutation's transaction"
        )
    if not EVENT_TYPE_RE.fullmatch(event_type or ""):
        raise OutboxError(f"invalid audit event type {event_type!r}")
    if not isinstance(payload, dict):
        raise OutboxError("audit payload must be an object")
    if ENVELOPE_KEY in payload:
        raise OutboxError(f"audit payload may not use the reserved key {ENVELOPE_KEY!r}")

    try:
        body = _canonical(default_redactor.scrub(payload))
        actor_text = default_redactor.scrub_text(str(actor or "SYSTEM"))
    except (TypeError, ValueError, RecursionError) as exc:
        raise OutboxError(
            f"audit payload could not be redacted or serialised: {type(exc).__name__}"
        ) from exc

    event_id = new_event_id()
    now = utc_now()
    conn.execute(
        "INSERT INTO audit_outbox (event_id, event_version, event_type, actor, "
        "payload, occurred_at, status, next_attempt_at) "
        "VALUES (?,?,?,?,?,?,?,?)",
        (
            event_id,
            EVENT_SCHEMA_VERSION,
            event_type,
            actor_text,
            body,
            now,
            STATUS_PENDING,
            now,
        ),
    )
    return event_id


class BoundAuditHook:
    """An AuditHook bound to an event type and actor.

    The payload is built from the mutation's result inside the transaction. A
    payload builder that returns None means "this outcome is not an audit
    event" (e.g. a non-inference settlement). A builder that raises is
    reported as an OutboxError, i.e. as a failure to write the audit event.

    `gap` is set by `restrictive_audit` when the event could not be written
    and a restrictive change was committed without it. The service reads it
    after the store call to report the degraded outcome. One instance per
    request.
    """

    __slots__ = ("event_type", "actor", "_payload", "gap")

    def __init__(
        self,
        event_type: str,
        *,
        actor: str,
        payload: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
    ) -> None:
        self.event_type = event_type
        self.actor = actor
        self._payload = payload
        self.gap: dict[str, Any] | None = None

    def __call__(self, conn: sqlite3.Connection, result: dict[str, Any]) -> None:
        if self._payload is None:
            body = dict(result)
        else:
            try:
                body = self._payload(result)
            except Exception as exc:
                raise OutboxError(
                    f"audit payload for {self.event_type} could not be built: "
                    f"{type(exc).__name__}"
                ) from exc
        if body is None:
            return
        enqueue(conn, self.event_type, actor=self.actor, payload=body)


def audit_hook(
    event_type: str,
    *,
    actor: str,
    payload: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
) -> BoundAuditHook:
    """Bind an event type and actor; see BoundAuditHook."""
    return BoundAuditHook(event_type, actor=actor, payload=payload)


_short_error = _relay.short_error


def _undo_to(conn: sqlite3.Connection, savepoint: str) -> None:
    """Undo everything since `savepoint` and drop it. Raises if that is not
    possible, so the caller can abandon the whole transaction instead."""
    conn.execute(f"ROLLBACK TO {savepoint}")
    conn.execute(f"RELEASE {savepoint}")


def _gap_summary(result: Any) -> str:
    """Redacted copy of what the store says changed (ids and counts; issued
    secrets are never in it). Best effort: evidence of the gap must not be
    lost because the summary cannot be serialised."""
    try:
        return _canonical(default_redactor.scrub(result))
    except (TypeError, ValueError, RecursionError):
        return _canonical({"_summary_unavailable": True})


def restrictive_audit(
    conn: sqlite3.Connection,
    audit: AuditHook | None,
    result: dict[str, Any],
    *,
    action: str,
) -> dict[str, Any] | None:
    """Write the audit event of a RESTRICTIVE change, falling back to an
    explicit gap record if the event alone cannot be written.

    Must be called inside the change's open transaction, after the change.
    Only for changes that remove or limit authority: the fallback lets the
    change commit without its event, which would be wrong for anything that
    grants authority.

    Returns None when the event was enqueued normally. Otherwise returns a
    gap description (`recorded` says whether the `audit_gaps` row could be
    written) and the caller proceeds to COMMIT. Whether the restriction is in
    force is decided by that COMMIT alone: if it fails, the caller's
    transaction raises and nothing is reported as done.

    Narrow on purpose:

    * Only OutboxError and sqlite3.Error from the audit step are handled.
      Anything else propagates and rolls the whole change back.
    * If SQLite has already abandoned the transaction (disk full, I/O error),
      the change is gone too; the original error is raised.
    * If the savepoint cannot be rolled back, the original error is raised
      and the whole change rolls back. Partial audit writes never commit.
    """
    if audit is None:
        return None
    if not conn.in_transaction:
        raise OutboxError(
            "restrictive audit must run inside the change's transaction"
        )

    conn.execute(f"SAVEPOINT {_EVENT_SAVEPOINT}")
    try:
        audit(conn, result)
    except (OutboxError, sqlite3.Error) as exc:
        if not conn.in_transaction:
            # SQLite rolled back the whole transaction: the restriction is
            # not applied. Report the failure as it is.
            raise
        try:
            _undo_to(conn, _EVENT_SAVEPOINT)
        except sqlite3.Error:
            raise exc
        event_error = exc
    else:
        conn.execute(f"RELEASE {_EVENT_SAVEPOINT}")
        return None

    event_type = default_redactor.scrub_text(
        str(getattr(audit, "event_type", None) or "unknown")
    )[:200]
    actor = default_redactor.scrub_text(str(getattr(audit, "actor", None) or "unknown"))
    error = _short_error(event_error)
    now = utc_now()
    gap: dict[str, Any] = {
        "gap_id": None,
        "action": action,
        "event_type": event_type,
        "occurred_at": now,
        "error": error,
        "recorded": False,
    }

    conn.execute(f"SAVEPOINT {_GAP_SAVEPOINT}")
    try:
        cursor = conn.execute(
            "INSERT INTO audit_gaps (action, event_type, actor, occurred_at, "
            "error, summary) VALUES (?,?,?,?,?,?)",
            (action, event_type, actor, now, error, _gap_summary(result)),
        )
    except sqlite3.Error as gap_exc:
        if not conn.in_transaction:
            raise
        try:
            _undo_to(conn, _GAP_SAVEPOINT)
        except sqlite3.Error:
            raise gap_exc
        log.critical(
            "AUDIT GAP NOT RECORDED: restrictive action %s proceeds without "
            "its audit event and without a gap record. event_type=%s "
            "event_error=%s gap_error=%s",
            action, event_type, error, _short_error(gap_exc),
        )
    else:
        conn.execute(f"RELEASE {_GAP_SAVEPOINT}")
        gap["gap_id"] = cursor.lastrowid
        gap["recorded"] = True
        log.critical(
            "AUDIT GAP: restrictive action %s proceeds without its audit "
            "event; gap_id=%s recorded in audit_gaps. event_type=%s error=%s",
            action, gap["gap_id"], event_type, error,
        )

    if isinstance(audit, BoundAuditHook):
        audit.gap = dict(gap)
    return gap


class OutboxRelay(_relay.OutboxRelay):
    """The Auth relay: the shared relay (common/outbox_relay.py, extracted
    unchanged from here), reporting through this module's logger, plus the
    `audit_gaps` part of the status report.

    One pass delivers at most `batch_size` rows. The post-commit `flush`
    never waits behind a running pass and gives up after `flush_timeout`
    seconds: a stalled log must not hold request handlers.
    """

    def __init__(self, db: sqlite3.Connection, log_client: Any, **kwargs: Any) -> None:
        kwargs.setdefault("logger", log)
        kwargs.setdefault("label", "audit")
        super().__init__(db, log_client, **kwargs)

    def status(self, *, rejected_limit: int = 100) -> dict[str, Any]:
        """Counts and the rows needing attention. No payloads (or gap
        summaries) are returned.

        `audit_gaps` counts restrictive changes that committed without their
        audit event. Those changes are not, and will not be, in the Trusted
        Log through the outbox; `degraded` stays true while any exist.
        """
        outbox = self.outbox_status(rejected_limit=rejected_limit)
        gap_count = self.db.execute("SELECT COUNT(*) AS n FROM audit_gaps").fetchone()["n"]
        gaps = self.db.execute(
            "SELECT gap_id, action, event_type, actor, occurred_at, error "
            "FROM audit_gaps ORDER BY gap_id DESC LIMIT ?",
            (max(1, min(int(rejected_limit), 1000)),),
        ).fetchall()
        return {
            "degraded": gap_count > 0,
            "audit_gaps": gap_count,
            "audit_gap_events": [dict(row) for row in gaps],
            **outbox,
        }
