"""Synthetic trusted service with durable, idempotent fulfillment.

It implements the service side of the fulfillment contract that the purchase
coordinator (balance_service/purchases.py) relies on. Everything here is
synthetic: a fixed in-memory catalog of opaque answers, no external calls.

Fulfillment contract (service side)
-----------------------------------
* `fulfill(order)` is idempotent per `fulfillment_id`, the reference the
  coordinator derives from the purchase intent. The whole order is bound to
  it by a digest: the same id with a different order is a `conflict`.
* Before doing any work the service durably records `started`. Only after
  the result is durably stored does it record `succeeded` with a
  `result_ref`; a definitive refusal is recorded as `failed` with a reason
  (`unsupported_offer`, `unsupported_request`, `no_result`, `interrupted`).
* A repeated `fulfill` never redoes work: it returns what is recorded. A
  `started` record without an outcome answers `in_progress`: the outcome is
  unknown and the caller must neither charge nor release on it.
* `recover()` is the service's own recovery after a crash. It resolves each
  `started` record from the service's durable evidence only: a stored result
  makes it `succeeded`; no stored result makes it `failed` (`interrupted`),
  and the work is not attempted again.
* `result(order)` returns the stored result of a `succeeded` fulfillment.
  Only the coordinator calls it, and only after the price was captured.

The service checks the offer against its own configuration (`offers`:
offer id -> (asset, price)), so a purchase priced differently from what the
service actually sells is refused, never fulfilled.

Fault injection (tests only): `faults[verb]` is a list of modes consumed one
per call: "down" (nothing happens), "lost" (it happens; the reply is lost),
"crash_before_work" (only `started` is recorded), "crash_after_work" (the
result is stored but not yet marked `succeeded`).
"""

from __future__ import annotations

import hashlib
import json
import secrets
import sqlite3
from pathlib import Path
from typing import Any

from common.dbutil import connect, transaction, utc_now
from common.sockrpc import RpcError

SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS fulfillments (
        fulfillment_id TEXT PRIMARY KEY,
        order_digest   TEXT NOT NULL,
        offer_id       TEXT NOT NULL,
        request_ref    TEXT NOT NULL,
        state          TEXT NOT NULL CHECK (state IN ('started', 'succeeded', 'failed')),
        result_ref     TEXT,
        reason         TEXT,
        created_at     TEXT NOT NULL,
        updated_at     TEXT NOT NULL,
        CHECK (state != 'succeeded' OR result_ref IS NOT NULL),
        CHECK (state != 'failed' OR reason IS NOT NULL)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS results (
        result_ref     TEXT PRIMARY KEY,
        fulfillment_id TEXT NOT NULL UNIQUE REFERENCES fulfillments(fulfillment_id),
        content        TEXT NOT NULL,
        created_at     TEXT NOT NULL
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS fulfillments_final BEFORE UPDATE ON fulfillments
    WHEN OLD.state != 'started'
      OR NEW.order_digest IS NOT OLD.order_digest
      OR NEW.fulfillment_id IS NOT OLD.fulfillment_id
    BEGIN SELECT RAISE(ABORT, 'fulfillment outcome is final'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS fulfillments_no_delete BEFORE DELETE ON fulfillments
    BEGIN SELECT RAISE(ABORT, 'fulfillments cannot be deleted'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS results_immutable BEFORE UPDATE ON results
    BEGIN SELECT RAISE(ABORT, 'results are immutable'); END
    """,
)

ORDER_FIELDS = (
    "fulfillment_id", "service_id", "offer_id", "request_ref",
    "asset_code", "amount", "beneficiary_account_id",
)


def order_digest(order: dict[str, Any]) -> str:
    body = {k: order[k] for k in ORDER_FIELDS}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


class SyntheticFulfillmentService:
    def __init__(
        self,
        db_path: str | Path,
        *,
        service_id: str,
        offers: dict[str, tuple[str, int]],
        catalog: dict[str, str | None],
    ) -> None:
        self.service_id = service_id
        self.offers = dict(offers)
        #: request_ref -> opaque answer, or None: "known request, no answer".
        self.catalog = dict(catalog)
        self.faults: dict[str, list[str]] = {}
        #: How many times the synthetic work actually ran (tests).
        self.work_runs: list[str] = []
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = connect(path)
        with transaction(self.db) as conn:
            for statement in SCHEMA:
                conn.execute(statement)

    def close(self) -> None:
        self.db.close()

    def _fault(self, verb: str) -> str | None:
        pending = self.faults.get(verb) or []
        return pending.pop(0) if pending else None

    def _row(self, fulfillment_id: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM fulfillments WHERE fulfillment_id = ?", (fulfillment_id,)
        ).fetchone()

    @staticmethod
    def _answer(row: sqlite3.Row) -> dict[str, Any]:
        if row["state"] == "started":
            return {"outcome": "in_progress"}
        if row["state"] == "succeeded":
            return {"outcome": "succeeded", "result_ref": row["result_ref"]}
        return {"outcome": "failed", "reason": row["reason"]}

    def _finish(self, fulfillment_id: str, state: str, *, result_ref: str | None = None,
                reason: str | None = None) -> None:
        with transaction(self.db) as conn:
            conn.execute(
                "UPDATE fulfillments SET state = ?, result_ref = ?, reason = ?, updated_at = ? "
                "WHERE fulfillment_id = ? AND state = 'started'",
                (state, result_ref, reason, utc_now(), fulfillment_id),
            )

    async def fulfill(self, order: dict[str, Any]) -> dict[str, Any]:
        mode = self._fault("fulfill")
        if mode == "down":
            raise RpcError("unavailable", "synthetic service outage")
        if not isinstance(order, dict) or set(order) != set(ORDER_FIELDS):
            raise RpcError("bad_request", "malformed order")
        fid = order["fulfillment_id"]
        digest = order_digest(order)
        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT * FROM fulfillments WHERE fulfillment_id = ?", (fid,)
            ).fetchone()
            if row is None:
                now = utc_now()
                conn.execute(
                    "INSERT INTO fulfillments (fulfillment_id, order_digest, offer_id, "
                    "request_ref, state, created_at, updated_at) "
                    "VALUES (?,?,?,?,'started',?,?)",
                    (fid, digest, order["offer_id"], order["request_ref"], now, now),
                )
                fresh = True
            elif row["order_digest"] != digest:
                return {"outcome": "conflict"}
            else:
                fresh = False
        if not fresh:
            # Never redo work: answer from the durable record only.
            answer = self._answer(self._row(fid))
            if mode == "lost":
                raise RpcError("timeout", "synthetic lost reply")
            return answer

        if mode == "crash_before_work":
            raise RpcError("unavailable", "synthetic crash before work")

        # Offer and request checks against the service's own configuration.
        offer = self.offers.get(order["offer_id"])
        if (
            order["service_id"] != self.service_id
            or offer is None
            or offer != (order["asset_code"], order["amount"])
        ):
            self._finish(fid, "failed", reason="unsupported_offer")
        elif order["request_ref"] not in self.catalog:
            self._finish(fid, "failed", reason="unsupported_request")
        elif self.catalog[order["request_ref"]] is None:
            self._finish(fid, "failed", reason="no_result")
        else:
            self.work_runs.append(fid)
            result_ref = f"res_{secrets.token_hex(16)}"
            with transaction(self.db) as conn:
                conn.execute(
                    "INSERT INTO results (result_ref, fulfillment_id, content, created_at) "
                    "VALUES (?,?,?,?)",
                    (result_ref, fid, self.catalog[order["request_ref"]], utc_now()),
                )
            if mode == "crash_after_work":
                raise RpcError("unavailable", "synthetic crash after work")
            self._finish(fid, "succeeded", result_ref=result_ref)

        answer = self._answer(self._row(fid))
        if mode == "lost":
            raise RpcError("timeout", "synthetic lost reply")
        return answer

    def recover(self) -> int:
        """Resolve interrupted fulfillments from durable evidence only. Never
        reruns the work. Returns how many were resolved."""
        resolved = 0
        for row in self.db.execute(
            "SELECT fulfillment_id FROM fulfillments WHERE state = 'started'"
        ).fetchall():
            fid = row["fulfillment_id"]
            stored = self.db.execute(
                "SELECT result_ref FROM results WHERE fulfillment_id = ?", (fid,)
            ).fetchone()
            if stored is not None:
                self._finish(fid, "succeeded", result_ref=stored["result_ref"])
            else:
                self._finish(fid, "failed", reason="interrupted")
            resolved += 1
        return resolved

    async def result(self, order: dict[str, Any]) -> dict[str, Any]:
        mode = self._fault("result")
        if mode == "down":
            raise RpcError("unavailable", "synthetic service outage")
        if not isinstance(order, dict) or set(order) != set(ORDER_FIELDS):
            raise RpcError("bad_request", "malformed order")
        row = self._row(order["fulfillment_id"])
        if row is None:
            return {"outcome": "unknown"}
        if row["order_digest"] != order_digest(order):
            return {"outcome": "conflict"}
        if row["state"] != "succeeded":
            return self._answer(row)
        stored = self.db.execute(
            "SELECT content FROM results WHERE result_ref = ?", (row["result_ref"],)
        ).fetchone()
        return {"outcome": "succeeded", "result_ref": row["result_ref"],
                "content": stored["content"]}
