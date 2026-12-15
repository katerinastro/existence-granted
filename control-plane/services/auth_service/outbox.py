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

#: What a valid receipt's entry_hash looks like (hex SHA-256, as the log
#: computes it in common/hashchain.py).
ENTRY_HASH_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_RECEIPT_TS_LEN = 64

#: Relay error codes for receipts that do not confirm the pending event.
RECEIPT_MALFORMED = "malformed_receipt"
RECEIPT_MISMATCH = "receipt_mismatch"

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


def _short_error(exc: BaseException) -> str:
    if isinstance(exc, RpcError):
        text = f"{exc.code}: {exc.detail}" if exc.detail else exc.code
    else:
        text = f"{type(exc).__name__}: {exc}"
    return default_redactor.scrub_text(text)[:MAX_ERROR_TEXT]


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


def _iso(moment: datetime) -> str:
    return moment.isoformat(timespec="microseconds")


class OutboxRelay:
    """Sends committed outbox rows to the Trusted Log, in stream order.

    One pass delivers at most `batch_size` rows. Passes are serialised by an
    asyncio lock, so the background loop and the post-commit flush in request
    handlers never send concurrently from this process. The database
    connection is shared with the store; no transaction is held across an
    await.

    The post-commit `flush` never waits behind a pass that is already
    running, and gives up after `flush_timeout` seconds: a stalled log must
    not hold request handlers (the change and its event are already
    committed either way).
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
        flush_timeout: float = 2.0,
    ) -> None:
        self.db = db
        self.log_client = log_client
        self.batch_size = max(1, int(batch_size))
        self.poll_interval = max(0.05, float(poll_interval))
        self.base_backoff = max(0.0, float(base_backoff))
        self.max_backoff = max(self.base_backoff, float(max_backoff))
        self.flush_timeout = max(0.01, float(flush_timeout))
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
    def _receipt_problem(receipt: Any, row: sqlite3.Row) -> str | None:
        """None if `receipt` confirms THIS pending row; otherwise an error
        code. Only a confirming receipt may mark the row delivered.

        The log returns `event_id` for every event sent with one, new or
        duplicate. A receipt for any other id (or none) proves nothing about
        this event.
        """
        if not isinstance(receipt, dict):
            return RECEIPT_MALFORMED
        seq = receipt.get("seq")
        if type(seq) is not int or seq < 1:
            return RECEIPT_MALFORMED
        digest = receipt.get("entry_hash")
        if not isinstance(digest, str) or not ENTRY_HASH_RE.fullmatch(digest):
            return RECEIPT_MALFORMED
        ts = receipt.get("ts")
        if not isinstance(ts, str) or not 0 < len(ts) <= MAX_RECEIPT_TS_LEN:
            return RECEIPT_MALFORMED
        try:
            datetime.fromisoformat(ts)
        except ValueError:
            return RECEIPT_MALFORMED
        if "duplicate" in receipt and type(receipt["duplicate"]) is not bool:
            return RECEIPT_MALFORMED
        if receipt.get("event_id") != row["event_id"]:
            return RECEIPT_MISMATCH
        return None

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

                problem = self._receipt_problem(receipt, row)
                if problem is not None:
                    # Not proof of delivery. The row stays pending, holds the
                    # line and is retried; the log stores an id once, so a
                    # retry cannot create a second copy.
                    if problem == RECEIPT_MISMATCH:
                        got = receipt.get("event_id") if isinstance(receipt, dict) else None
                        log.error(
                            "TRUSTED LOG RECEIPT MISMATCH: sent event_id=%s, "
                            "receipt names %r; event kept pending",
                            row["event_id"],
                            default_redactor.scrub_text(str(got))[:100],
                        )
                    self._mark_retry(row, problem)
                    counts["failed"] += 1
                    break

                self._mark_delivered(row, receipt)
                counts["delivered"] += 1

        return counts

    async def flush(self) -> None:
        """Post-commit nudge from a request handler. Never raises: the
        mutation is already committed and its event is durable either way.

        Returns at once if a pass is already running: that pass picks up
        newly committed rows before it finishes (it re-reads the head after
        every await), or the background loop does. Otherwise it waits at most
        `flush_timeout`. Cancelling a pass mid-send is safe: the row is left
        pending and is re-sent; the log returns the original receipt.
        """
        if self._lock.locked():
            return
        try:
            await asyncio.wait_for(self.deliver_pending(), timeout=self.flush_timeout)
        except asyncio.TimeoutError:
            log.warning(
                "audit outbox flush timed out after %.2fs; events remain pending",
                self.flush_timeout,
            )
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
        """Counts and the rows needing attention. No payloads (or gap
        summaries) are returned.

        `audit_gaps` counts restrictive changes that committed without their
        audit event. Those changes are not, and will not be, in the Trusted
        Log through the outbox; `degraded` stays true while any exist.
        """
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
