"""Shared outbox relay: committed outbox rows -> Trusted Log, in stream order.

Extracted unchanged from the Account & Authority outbox
(control-plane/services/auth_service/outbox.py), which still owns enqueueing,
gap records and their reporting. Balance & Transactions uses the same relay
for its own `audit_outbox`; both tables have the same layout.

The delivery protocol is the one already established for Auth:

* Rows are sent strictly in `stream_seq` order. A transient failure holds the
  line (later rows wait), with exponential backoff.
* The log records a (producer, event_id) once and returns the original receipt
  for a repeat; the same id with other content is `event_id_conflict`. So
  delivery is at least once and recording is idempotent.
* A row is marked `delivered` only on a receipt that names its `event_id` and
  has a well-formed `seq`, `entry_hash` and `ts`. That checks the receipt's
  form and id. It does not prove the entry is in the chain or that the chain
  is intact; `verify` on the log does that.
* A permanent refusal marks the row `rejected`: kept, reported and skipped.
* No transaction is held across an await. Status updates are short
  transactions on the outbox table only.

Additions over the original, all off by default (so Auth behaves exactly as
before):

* `prepare`: a local check run before a row is sent. Returning an error code
  marks the row `rejected` without sending it (its content is immutable, so
  it can never pass on a retry).
* `send_timeout`: an upper bound on one send, on top of the RPC client's own
  timeouts. A timeout is a transient failure.
* `logger` and `label`: which logger and wording the relay reports with.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sqlite3
from collections.abc import Callable
from datetime import datetime, timedelta, timezone
from typing import Any

from .dbutil import transaction, utc_now
from .redact import default_redactor
from .sockrpc import RpcError

STATUS_PENDING = "pending"
STATUS_DELIVERED = "delivered"
STATUS_REJECTED = "rejected"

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

#: A local check run on a row before it is sent. Returns None to send it, or
#: a short error code to reject it without sending.
PrepareCheck = Callable[[sqlite3.Row], "str | None"]

_default_log = logging.getLogger(__name__)


def short_error(exc: BaseException) -> str:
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
    asyncio lock, so a background loop and post-commit flushes never send
    concurrently from this process. The database connection may be shared
    with the store; no transaction is held across an await.

    `flush` never waits behind a pass that is already running, and gives up
    after `flush_timeout` seconds: a stalled log must not hold callers (the
    change and its event are already committed either way).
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
        send_timeout: float | None = None,
        prepare: PrepareCheck | None = None,
        logger: logging.Logger | None = None,
        label: str = "audit",
    ) -> None:
        self.db = db
        self.log_client = log_client
        self.batch_size = max(1, int(batch_size))
        self.poll_interval = max(0.05, float(poll_interval))
        self.base_backoff = max(0.0, float(base_backoff))
        self.max_backoff = max(self.base_backoff, float(max_backoff))
        self.flush_timeout = max(0.01, float(flush_timeout))
        self.send_timeout = None if send_timeout is None else max(0.01, float(send_timeout))
        self.prepare = prepare
        self.log = logger or _default_log
        self.label = label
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

    def _mark_rejected(
        self, row: sqlite3.Row, error: str, *, by: str = "by trusted log"
    ) -> None:
        with transaction(self.db) as conn:
            conn.execute(
                "UPDATE audit_outbox SET status = ?, attempts = attempts + 1, "
                "last_attempt_at = ?, last_error = ? "
                "WHERE stream_seq = ? AND status = ?",
                (STATUS_REJECTED, utc_now(), error, row["stream_seq"], STATUS_PENDING),
            )
        self.log.critical(
            "%s EVENT REJECTED %s, retained in outbox: "
            "stream_seq=%s event_id=%s type=%s error=%s",
            self.label.upper(), by, row["stream_seq"], row["event_id"],
            row["event_type"], error,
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
        self.log.error(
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

    async def _send(self, row: sqlite3.Row) -> Any:
        call = self.log_client.deliver(
            event_id=row["event_id"],
            event_type=row["event_type"],
            actor=row["actor"],
            payload=json.loads(row["payload"]),
            occurred_at=row["occurred_at"],
            event_version=row["event_version"],
        )
        if self.send_timeout is None:
            return await call
        try:
            return await asyncio.wait_for(call, timeout=self.send_timeout)
        except asyncio.TimeoutError:
            raise RpcError("timeout", f"no receipt within {self.send_timeout:.2f}s") from None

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

                if self.prepare is not None:
                    local = self.prepare(row)
                    if local is not None:
                        self._mark_rejected(
                            row, str(local)[:MAX_ERROR_TEXT], by="before delivery (local check)"
                        )
                        counts["rejected"] += 1
                        continue

                try:
                    receipt = await self._send(row)
                except RpcError as exc:
                    if exc.code in PERMANENT_ERRORS:
                        self._mark_rejected(row, short_error(exc))
                        counts["rejected"] += 1
                        continue
                    self._mark_retry(row, short_error(exc))
                    counts["failed"] += 1
                    break
                except Exception as exc:  # broken pipe, reset, ...: transient
                    self._mark_retry(row, short_error(exc))
                    counts["failed"] += 1
                    break

                problem = self._receipt_problem(receipt, row)
                if problem is not None:
                    # Not proof of delivery. The row stays pending, holds the
                    # line and is retried; the log stores an id once, so a
                    # retry cannot create a second copy.
                    if problem == RECEIPT_MISMATCH:
                        got = receipt.get("event_id") if isinstance(receipt, dict) else None
                        self.log.error(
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
        """Post-commit nudge. Never raises: the change is already committed
        and its event is durable either way.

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
            self.log.warning(
                "%s outbox flush timed out after %.2fs; events remain pending",
                self.label, self.flush_timeout,
            )
        except Exception:
            self.log.exception("%s outbox flush failed; events remain pending", self.label)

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
                self.log.exception("%s outbox relay pass failed; retrying later", self.label)
            await asyncio.sleep(self.poll_interval)

    # -- reporting ---------------------------------------------------------

    def outbox_status(self, *, rejected_limit: int = 100) -> dict[str, Any]:
        """Counts, the head of line and rejected rows. No payloads."""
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

    def status(self, *, rejected_limit: int = 100) -> dict[str, Any]:
        return self.outbox_status(rejected_limit=rejected_limit)
