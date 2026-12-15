"""Local durable event records for monetary operations (Phase 1).

Each committed monetary operation writes exactly one event row into
`audit_outbox`, in the same SQLite transaction and on the same connection as
its postings and balance changes. Either all of it commits or none of it does.

The table layout deliberately matches the Account & Authority outbox
(control-plane/services/auth_service/outbox.py), so these rows are delivered
by the same shared relay (common/outbox_relay.py), wired up in delivery.py.
Auth's `enqueue` is not reused: it generates random event ids, whereas
monetary events use ids derived from the operation id so that the link
operation -> event is checkable.

Notes:

* Delivery is opt-in and post-commit (delivery.py). Without it, rows stay
  `pending`; nothing may then be described as recorded in the Trusted Log.
  The relay only changes delivery columns (status, attempts, errors,
  receipt); event content stays immutable.
* No redaction pass here. Payloads are built only from validated
  identifiers, integers and timestamps (no free text), so there is nothing to
  redact, and scrubbing could silently alter a reference and break linkage.
  Instead, delivery refuses (and keeps, as `rejected`) an event the redactor
  would change, and so does the Trusted Log.
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from typing import Any

from .errors import LedgerInvariantError

EVENT_SCHEMA_VERSION = 1
STATUS_PENDING = "pending"

#: Reserved by the Trusted Log for its delivery envelope.
ENVELOPE_KEY = "_event"

#: Same rule as the log service: lowercase dotted names.
EVENT_TYPE_RE = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)*$")
EVENT_PREFIX = "balance."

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
    # Stricter than the Auth outbox: no deletion at all in this phase, since
    # nothing has been delivered anywhere.
    """
    CREATE TRIGGER IF NOT EXISTS audit_outbox_no_delete
    BEFORE DELETE ON audit_outbox
    BEGIN
        SELECT RAISE(ABORT, 'audit_outbox rows cannot be deleted');
    END
    """,
)


def canonical(payload: Any) -> str:
    """Canonical JSON. No `default=`: anything not plain JSON is a bug."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), allow_nan=False)


def event_id_for(operation_id: str) -> str:
    """Stable event id for an operation (or setup record). Matches the
    Trusted Log's event id format."""
    digest = hashlib.sha256(f"balance-event|{operation_id}".encode()).hexdigest()
    return f"evt_bal_{digest[:32]}"


def enqueue(
    conn: sqlite3.Connection,
    event_type: str,
    *,
    source_id: str,
    actor: str,
    payload: dict[str, Any],
    occurred_at: str,
) -> str:
    """Write one event inside the caller's open transaction."""
    if not conn.in_transaction:
        raise LedgerInvariantError("events must be enqueued inside the operation's transaction")
    if not EVENT_TYPE_RE.fullmatch(event_type or "") or not event_type.startswith(EVENT_PREFIX):
        raise LedgerInvariantError(f"invalid event type {event_type!r}")
    if not isinstance(payload, dict) or ENVELOPE_KEY in payload:
        raise LedgerInvariantError("event payload must be an object without the envelope key")
    event_id = event_id_for(source_id)
    conn.execute(
        "INSERT INTO audit_outbox (event_id, event_version, event_type, actor, payload, "
        "occurred_at, status, next_attempt_at) VALUES (?,?,?,?,?,?,?,?)",
        (
            event_id,
            EVENT_SCHEMA_VERSION,
            event_type,
            actor,
            canonical(payload),
            occurred_at,
            STATUS_PENDING,
            occurred_at,
        ),
    )
    return event_id
