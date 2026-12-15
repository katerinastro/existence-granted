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
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from common.dbutil import transaction, utc_now
from common.redact import default_redactor
from common.sockrpc import RpcError

log = logging.getLogger(__name__)

#: Version of the event content written to the outbox and sent to the log.
#: Bump when the meaning or shape of a payload field changes.
EVENT_SCHEMA_VERSION = 1

STATUS_PENDING = "pending"
STATUS_DELIVERED = "delivered"
STATUS_REJECTED = "rejected"

#: Key the Trusted Log uses for the delivery envelope inside a stored payload.
#: An outbox payload may not use it itself.
ENVELOPE_KEY = "_event"

#: Same rule as the log service: lowercase dotted names.
EVENT_TYPE_RE = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)*$")

#: Log error codes that will not change on retry. Anything else (unavailable,
#: timeout, internal_error, denied by a misconfigured uid, ...) is retried
#: with backoff, and stays visible as pending with its last error.
PERMANENT_ERRORS = frozenset({
    "bad_request",
    "event_id_conflict",
    "message_too_large",
    "malformed_request",
})

MAX_ERROR_TEXT = 500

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
            default_redactor.scrub_text(str(actor or "SYSTEM")),
            _canonical(default_redactor.scrub(payload)),
            now,
            STATUS_PENDING,
            now,
        ),
    )
    return event_id


def audit_hook(
    event_type: str,
    *,
    actor: str,
    payload: Callable[[dict[str, Any]], dict[str, Any] | None] | None = None,
) -> AuditHook:
    """Bind an event type and actor; the payload is built from the mutation's
    result inside the transaction. A payload builder that returns None means
    "this outcome is not an audit event" (e.g. a non-inference settlement)."""

    def hook(conn: sqlite3.Connection, result: dict[str, Any]) -> None:
        body = dict(result) if payload is None else payload(result)
        if body is None:
            return
        enqueue(conn, event_type, actor=actor, payload=body)

    return hook


def _short_error(exc: BaseException) -> str:
    if isinstance(exc, RpcError):
        text = f"{exc.code}: {exc.detail}" if exc.detail else exc.code
    else:
        text = f"{type(exc).__name__}: {exc}"
    return default_redactor.scrub_text(text)[:MAX_ERROR_TEXT]


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="microseconds")


class OutboxRelay:
    """Sends committed outbox rows to the Trusted Log, in stream order.

    One pass delivers at most `batch_size` rows. Passes are serialised by an
    asyncio lock, so the background loop and the post-commit flush in request
    handlers never send concurrently from this process. The database
    connection is shared with the store; no transaction is held across an
    await.
    """

    def __init__(
        self,
        db: sqlite3.Connection,
        log_client: Any,
        *,
        batch_size: int = 50,
        poll_interval: float = 1.0,
        base_backoff: float = 1.0,
        max_backoff: float = 300.0,
    ) -> None:
        self.db = db
        self.log_client = log_client
        self.batch_size = max(1, int(batch_size))
        self.poll_interval = max(0.05, float(poll_interval))
        self.base_backoff = max(0.0, float(base_backoff))
        self.max_backoff = max(self.base_backoff, float(max_backoff))
        self._lock = asyncio.Lock()

    # -- delivery ----------------------------------------------------------

    def _head(self) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM audit_outbox WHERE status = ? "
            "ORDER BY stream_seq ASC LIMIT 1",
            (STATUS_PENDING,),
        ).fetchone()

    def _backoff(self, attempts: int) -> float:
        return min(self.max_backoff, self.base_backoff * (2 ** min(attempts - 1, 16)))

    def _mark_delivered(self, row: sqlite3.Row, receipt: dict[str, Any]) -> None:
        with transaction(self.db) as conn:
            conn.execute(
                "UPDATE audit_outbox SET status = ?, delivered_at = ?, "
                "attempts = attempts + 1, last_attempt_at = ?, last_error = NULL, "
                "log_seq = ?, log_entry_hash = ?, log_ts = ? "
                "WHERE stream_seq = ? AND status = ?",
                (
                    STATUS_DELIVERED, utc_now(), utc_now(),
                    receipt["seq"], receipt["entry_hash"], receipt.get("ts"),
                    row["stream_seq"], STATUS_PENDING,
                ),
            )

    def _mark_rejected(self, row: sqlite3.Row, error: str) -> None:
        with transaction(self.db) as conn:
            conn.execute(
                "UPDATE audit_outbox SET status = ?, attempts = attempts + 1, "
                "last_attempt_at = ?, last_error = ? "
                "WHERE stream_seq = ? AND status = ?",
                (STATUS_REJECTED, utc_now(), error, row["stream_seq"], STATUS_PENDING),
            )
        log.critical(
            "AUDIT EVENT REJECTED by trusted log, retained in outbox: "
            "stream_seq=%s event_id=%s type=%s error=%s",
            row["stream_seq"], row["event_id"], row["event_type"], error,
        )

    def _mark_retry(self, row: sqlite3.Row, error: str) -> None:
        attempts = row["attempts"] + 1
        now = datetime.now(timezone.utc)
        retry_at = _iso(now + timedelta(seconds=self._backoff(attempts)))
        with transaction(self.db) as conn:
            conn.execute(
                "UPDATE audit_outbox SET attempts = ?, last_attempt_at = ?, "
                "last_error = ?, next_attempt_at = ? "
                "WHERE stream_seq = ? AND status = ?",
                (attempts, _iso(now), error, retry_at, row["stream_seq"], STATUS_PENDING),
            )
        log.error(
            "TRUSTED LOG DELIVERY FAILED, event kept pending: stream_seq=%s "
            "event_id=%s type=%s attempt=%d retry_at=%s error=%s",
            row["stream_seq"], row["event_id"], row["event_type"],
            attempts, retry_at, error,
        )

    @staticmethod
    def _valid_receipt(receipt: Any) -> bool:
        return (
            isinstance(receipt, dict)
            and type(receipt.get("seq")) is int
            and isinstance(receipt.get("entry_hash"), str)
            and bool(receipt["entry_hash"])
        )

    async def deliver_pending(self, *, limit: int | None = None) -> dict[str, int]:
        """One bounded pass. Returns counts for this pass."""
        budget = self.batch_size if limit is None else max(1, int(limit))
        counts = {"delivered": 0, "rejected": 0, "failed": 0}

        async with self._lock:
            while counts["delivered"] + counts["rejected"] < budget:
                row = self._head()
                if row is None:
                    break
                if row["next_attempt_at"] > utc_now():
                    # Head of line is backing off. Later rows wait behind it,
                    # which is what keeps the stream in order.
                    break

                try:
                    receipt = await self.log_client.deliver(
                        event_id=row["event_id"],
                        event_type=row["event_type"],
                        actor=row["actor"],
                        payload=json.loads(row["payload"]),
                        occurred_at=row["occurred_at"],
                        event_version=row["event_version"],
                    )
                except RpcError as exc:
                    if exc.code in PERMANENT_ERRORS:
                        self._mark_rejected(row, _short_error(exc))
                        counts["rejected"] += 1
                        continue
                    self._mark_retry(row, _short_error(exc))
                    counts["failed"] += 1
                    break
                except Exception as exc:  # broken pipe, reset, ...: transient
                    self._mark_retry(row, _short_error(exc))
                    counts["failed"] += 1
                    break

                if not self._valid_receipt(receipt):
                    self._mark_retry(row, "malformed_receipt")
                    counts["failed"] += 1
                    break

                self._mark_delivered(row, receipt)
                counts["delivered"] += 1

        return counts

    async def flush(self) -> None:
        """Post-commit nudge from a request handler. Never raises: the
        mutation is already committed and its event is durable either way."""
        try:
            await self.deliver_pending()
        except Exception:
            log.exception("audit outbox flush failed; events remain pending")

    async def run(self) -> None:
        """Background loop for the service lifecycle. Cancel to stop.

        Cancellation can land after the log committed an append but before the
        row was marked delivered. The row stays pending and is re-sent on the
        next pass or the next start; the log returns the original receipt.
        """
        while True:
            try:
                await self.deliver_pending()
            except asyncio.CancelledError:
                raise
            except Exception:
                log.exception("audit outbox relay pass failed; retrying later")
            await asyncio.sleep(self.poll_interval)

    # -- reporting ---------------------------------------------------------

    def status(self, *, rejected_limit: int = 100) -> dict[str, Any]:
        """Counts and the rows needing attention. No payloads are returned."""
        counts = {STATUS_PENDING: 0, STATUS_DELIVERED: 0, STATUS_REJECTED: 0}
        for row in self.db.execute(
            "SELECT status, COUNT(*) AS n FROM audit_outbox GROUP BY status"
        ):
            counts[row["status"]] = row["n"]

        head = self._head()
        rejected = self.db.execute(
            "SELECT stream_seq, event_id, event_type, occurred_at, attempts, "
            "last_attempt_at, last_error FROM audit_outbox WHERE status = ? "
            "ORDER BY stream_seq ASC LIMIT ?",
            (STATUS_REJECTED, max(1, min(int(rejected_limit), 1000))),
        ).fetchall()

        return {
            "pending": counts[STATUS_PENDING],
            "delivered": counts[STATUS_DELIVERED],
            "rejected": counts[STATUS_REJECTED],
            "oldest_pending": (
                {
                    "stream_seq": head["stream_seq"],
                    "event_id": head["event_id"],
                    "event_type": head["event_type"],
                    "occurred_at": head["occurred_at"],
                    "attempts": head["attempts"],
                    "next_attempt_at": head["next_attempt_at"],
                    "last_error": head["last_error"],
                }
                if head is not None
                else None
            ),
            "rejected_events": [dict(row) for row in rejected],
        }
