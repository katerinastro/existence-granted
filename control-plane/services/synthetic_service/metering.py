"""Synthetic trusted metering service: durable dispatch and cost evidence.

It implements the service side of the metering contract that the metered
activity coordinator (balance_service/metered.py) relies on. Everything here
is synthetic: a fixed in-memory catalog of request references with a
deterministic action outcome and cost, no provider, no network, no prices.

Metering contract (service side)
--------------------------------
* `dispatch(d)` is idempotent per `dispatch_id`, the reference the
  coordinator derives from the metered intent. The whole dispatch request is
  bound to it by `dispatch_digest` (common/metered_intent.py): the same id
  with a different request is a `conflict`.
* A dispatch the service refuses before doing any work (unknown or
  mismatching quote, unknown request) is recorded as `not_dispatched` with a
  reason. That is DEFINITIVE: nothing was consumed, and the id can never be
  dispatched later.
* Otherwise the service durably records `running` BEFORE doing any work.
  The cost of the work is known only from usage evidence: a `final` cost
  statement (exact integer subunits, zero allowed, plus whether the action
  succeeded) recorded when telemetry arrives. Then the dispatch is
  `metered`. Later telemetry is appended as `amendment` statements; the
  final statement is never changed.
* A repeated `dispatch` never redoes work: it answers from the record.
* `status(d)` answers from the record too. For a dispatch id the service has
  never seen, it durably records a `not_dispatched` tombstone
  (`never_received`) first, so a dispatch request still in flight that
  arrives later is refused, never run. That is what makes "not dispatched"
  safe to act on.
* Correlation: every answer about a recorded dispatch carries its
  `dispatch_id` and the stored `dispatch_digest`; the coordinator applies an
  answer only if both equal what it computes from its own record.
* The action outcome is NOT cost evidence: a failed action may have
  consumed resources, and a successful one may report zero cost.
* Store identity: the durable store has a stable identity
  (`metering_store_identity`, created with it, never changed;
  `recovery_owner`). Balance binds the service id to that store and records
  it with every dispatch; only this store is then asked about its
  dispatches. Reopening the same file is the same store; a copy carries
  the identity, and running copies side by side is not supported.

Durable records (enforced by triggers, not only by this code): a dispatch is
created only as `running` or `not_dispatched`; only `running` may change,
and only to `metered`, with a final statement of that dispatch already
stored; identity is immutable; nothing is deleted. Exactly one final
statement per dispatch, only for a `running` dispatch; amendments only for a
`metered` one; statements are immutable.

Fault injection (tests only): `faults[verb]` is a list of modes consumed one
per call: "down" (nothing happens), "lost" (it happens; the reply is lost),
"crash_before_work" (only `running` is recorded), "telemetry_delayed" (the
work runs; no cost statement yet). `report_usage` and `amend_usage` deliver
(late) telemetry. Conflicting or malformed answers are built in tests by
wrapping this service, never by changing its records.
"""

from __future__ import annotations

import secrets
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from typing import Any

from common.dbutil import connect, transaction, utc_now
from common.metered_intent import (
    ACTION_OUTCOMES,
    DISPATCH_FIELDS,
    dispatch_digest,
)
from common.sockrpc import RpcError
from services.evidence_changes import install_changes, pending_notices
from services.balance_service.external_schema import _no_replace

__all__ = ["DISPATCH_FIELDS", "SCHEMA", "SyntheticMeteringService"]

SCHEMA = (
    """
    CREATE TABLE IF NOT EXISTS dispatches (
        dispatch_id     TEXT PRIMARY KEY,
        dispatch_digest TEXT NOT NULL,
        quote_id        TEXT NOT NULL,
        request_ref     TEXT NOT NULL,
        state           TEXT NOT NULL
                        CHECK (state IN ('not_dispatched', 'running', 'metered')),
        reason          TEXT,
        created_at      TEXT NOT NULL,
        updated_at      TEXT NOT NULL,
        CHECK ((state = 'not_dispatched') = (reason IS NOT NULL))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS statements (
        statement_id   TEXT PRIMARY KEY,
        dispatch_id    TEXT NOT NULL REFERENCES dispatches(dispatch_id),
        seq            INTEGER NOT NULL,
        kind           TEXT NOT NULL CHECK (kind IN ('final', 'amendment')),
        actual_cost    INTEGER NOT NULL
                       CHECK (typeof(actual_cost) = 'integer' AND actual_cost >= 0),
        action_outcome TEXT NOT NULL CHECK (action_outcome IN ('succeeded', 'failed')),
        created_at     TEXT NOT NULL,
        UNIQUE (dispatch_id, seq)
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS ux_statements_one_final
    ON statements(dispatch_id) WHERE kind = 'final'
    """,
    """
    CREATE TRIGGER IF NOT EXISTS dispatches_created_open_or_refused
    BEFORE INSERT ON dispatches
    WHEN NEW.state NOT IN ('running', 'not_dispatched')
    BEGIN SELECT RAISE(ABORT, 'a dispatch is recorded as running or refused first'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS dispatches_transitions BEFORE UPDATE ON dispatches
    WHEN OLD.state != 'running' OR NEW.state != 'metered'
      OR NEW.dispatch_id IS NOT OLD.dispatch_id
      OR NEW.dispatch_digest IS NOT OLD.dispatch_digest
      OR NEW.quote_id IS NOT OLD.quote_id OR NEW.request_ref IS NOT OLD.request_ref
      OR NEW.reason IS NOT OLD.reason OR NEW.created_at IS NOT OLD.created_at
    BEGIN SELECT RAISE(ABORT, 'dispatch records only go from running to metered'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS dispatches_metered_has_final
    BEFORE UPDATE ON dispatches
    WHEN NEW.state = 'metered' AND NOT EXISTS (
        SELECT 1 FROM statements WHERE dispatch_id = NEW.dispatch_id AND kind = 'final'
    )
    BEGIN SELECT RAISE(ABORT, 'metered needs a final statement of this dispatch'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS dispatches_no_delete BEFORE DELETE ON dispatches
    BEGIN SELECT RAISE(ABORT, 'dispatches cannot be deleted'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS statements_final_for_running
    BEFORE INSERT ON statements
    WHEN NEW.kind = 'final' AND NOT EXISTS (
        SELECT 1 FROM dispatches WHERE dispatch_id = NEW.dispatch_id AND state = 'running'
    )
    BEGIN SELECT RAISE(ABORT, 'a final statement needs a running dispatch'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS statements_amendment_after_final
    BEFORE INSERT ON statements
    WHEN NEW.kind = 'amendment' AND NOT EXISTS (
        SELECT 1 FROM dispatches WHERE dispatch_id = NEW.dispatch_id AND state = 'metered'
    )
    BEGIN SELECT RAISE(ABORT, 'an amendment needs a metered dispatch'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS statements_immutable BEFORE UPDATE ON statements
    BEGIN SELECT RAISE(ABORT, 'statements are immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS statements_no_delete BEFORE DELETE ON statements
    BEGIN SELECT RAISE(ABORT, 'statements cannot be deleted'); END
    """,
    # This store's stable identity (`recovery_owner`): created once with the
    # store, never changed or removed. Reopening the store is the same owner.
    """
    CREATE TABLE IF NOT EXISTS metering_store_identity (
        singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
        store_id   TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metering_store_identity_no_update
    BEFORE UPDATE ON metering_store_identity
    BEGIN SELECT RAISE(ABORT, 'a metering store identity is never changed'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metering_store_identity_no_delete
    BEFORE DELETE ON metering_store_identity
    BEGIN SELECT RAISE(ABORT, 'a metering store identity is never removed'); END
    """,
    # Nor replaced: SQLite's REPLACE would delete it without its delete
    # guard (Balance's rule, external_schema `_no_replace`).
    *_no_replace("dispatches", "dispatch_id = NEW.dispatch_id"),
    *_no_replace("statements", "statement_id = NEW.statement_id "
                 "OR (dispatch_id = NEW.dispatch_id AND seq = NEW.seq) "
                 "OR (NEW.kind = 'final' AND kind = 'final' AND dispatch_id = NEW.dispatch_id)"),
    *_no_replace("metering_store_identity", "singleton = NEW.singleton"),
)


class SyntheticMeteringService:
    def __init__(
        self,
        db_path: str | Path,
        *,
        service_id: str,
        quotes: dict[str, tuple[str, int, str]],
        catalog: dict[str, tuple[str, int] | None],
    ) -> None:
        self.service_id = service_id
        #: quote_id -> (asset_code, max_cost, beneficiary_account_id): the
        #: service's own quote configuration.
        self.quotes = dict(quotes)
        #: request_ref -> (action_outcome, actual_cost), or None: "runs, but
        #: its usage telemetry arrives later" (see report_usage).
        self.catalog = dict(catalog)
        self.faults: dict[str, list[str]] = {}
        #: Dispatch ids whose synthetic work actually ran (tests).
        self.work_runs: list[str] = []
        path = Path(db_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        self.db = connect(path)
        with transaction(self.db) as conn:
            for statement in SCHEMA:
                conn.execute(statement)
            install_changes(conn, "statements", "kind")
            conn.execute(
                "INSERT INTO metering_store_identity (singleton, store_id, created_at) "
                "SELECT 1, ?, ? WHERE NOT EXISTS "
                "(SELECT 1 FROM metering_store_identity WHERE singleton = 1)",
                (f"mts_{secrets.token_hex(16)}", utc_now()),
            )
            #: This store's identity (see `recovery_owner`).
            self.store_id: str = conn.execute(
                "SELECT store_id FROM metering_store_identity WHERE singleton = 1"
            ).fetchone()["store_id"]

    def close(self) -> None:
        self.db.close()

    def evidence_notices(self) -> list[tuple]:
        """Diagnostics only: the durable notices of later statements
        (services/evidence_changes.py). Nothing consumes them."""
        return pending_notices(self.db)

    def recovery_owner(self) -> str:
        """Balance's store identity (MeteringService.recovery_owner): this
        durable store's stable identity. Per Balance store, one store serves
        a service id; every dispatch records the store it was sent to, and
        only that store is asked about it."""
        return self.store_id

    def _fault(self, verb: str) -> str | None:
        pending = self.faults.get(verb) or []
        return pending.pop(0) if pending else None

    def _row(self, dispatch_ref: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM dispatches WHERE dispatch_id = ?", (dispatch_ref,)
        ).fetchone()

    def _answer(self, row: sqlite3.Row) -> dict[str, Any]:
        """The recorded outcome, correlated with its dispatch request."""
        bound = {"dispatch_id": row["dispatch_id"], "dispatch_digest": row["dispatch_digest"]}
        if row["state"] == "not_dispatched":
            return {"outcome": "not_dispatched", "reason": row["reason"], **bound}
        if row["state"] == "running":
            return {"outcome": "running", **bound}
        statements = [
            {"statement_id": s["statement_id"], "kind": s["kind"],
             "actual_cost": s["actual_cost"], "action_outcome": s["action_outcome"]}
            for s in self.db.execute(
                "SELECT * FROM statements WHERE dispatch_id = ? ORDER BY seq",
                (row["dispatch_id"],),
            )
        ]
        return {"outcome": "final", "statements": statements, **bound}

    @contextmanager
    def guard_usage_evidence(self, dispatch_ref: str, final: dict[str, Any]
                             ) -> Iterator[list[dict[str, Any]] | None]:
        """Keep the local statement snapshot stable until Balance commits."""
        with transaction(self.db):
            row = self._row(dispatch_ref)
            statements = self._answer(row).get("statements") if row is not None else None
            yield statements if statements and statements[0] == final else None

    @contextmanager
    def guard_stored_dispatch(self, dispatch_ref: str, digest: str) -> Iterator[dict[str, Any] | None]:
        """Keep the stored outcome and all its statements stable until Balance commits."""
        with transaction(self.db):
            row = self._row(dispatch_ref)
            yield self._answer(row) if row is not None and row["dispatch_digest"] == digest else None

    @contextmanager
    def guard_not_dispatched(self, dispatch_ref: str, digest: str, reason: str) -> Iterator[bool]:
        """Keep the durable refusal and absence of usage stable through the void."""
        with transaction(self.db) as conn:
            row = self._row(dispatch_ref)
            yield (row is not None
                   and (row["state"], row["dispatch_digest"], row["reason"]) == ("not_dispatched", digest, reason)
                   and conn.execute("SELECT 1 FROM statements WHERE dispatch_id = ? LIMIT 1",
                                    (dispatch_ref,)).fetchone() is None)

    @staticmethod
    def _check_shape(d: Any) -> None:
        if not isinstance(d, dict) or set(d) != set(DISPATCH_FIELDS):
            raise RpcError("bad_request", "malformed dispatch request")

    def _refusal(self, d: dict[str, Any]) -> str | None:
        """Why the service will not run this dispatch at all, or None."""
        quote = self.quotes.get(d["quote_id"])
        if (
            d["service_id"] != self.service_id
            or quote is None
            or quote != (d["asset_code"], d["max_amount"], d["beneficiary_account_id"])
        ):
            return "unsupported_quote"
        if d["request_ref"] not in self.catalog:
            return "unsupported_request"
        return None

    def _add_statement(self, conn: sqlite3.Connection, dispatch_ref: str, kind: str,
                       actual_cost: int, action_outcome: str) -> str:
        if type(actual_cost) is not int or actual_cost < 0:
            raise ValueError("actual_cost must be a non-negative integer")
        if action_outcome not in ACTION_OUTCOMES:
            raise ValueError("unknown action outcome")
        seq = conn.execute(
            "SELECT COALESCE(MAX(seq), 0) + 1 FROM statements WHERE dispatch_id = ?",
            (dispatch_ref,),
        ).fetchone()[0]
        statement_id = f"use_{secrets.token_hex(16)}"
        conn.execute(
            "INSERT INTO statements (statement_id, dispatch_id, seq, kind, actual_cost, "
            "action_outcome, created_at) VALUES (?,?,?,?,?,?,?)",
            (statement_id, dispatch_ref, seq, kind, actual_cost, action_outcome, utc_now()),
        )
        if kind == "final":
            conn.execute(
                "UPDATE dispatches SET state = 'metered', updated_at = ? "
                "WHERE dispatch_id = ? AND state = 'running'",
                (utc_now(), dispatch_ref),
            )
        return statement_id

    async def dispatch(self, d: dict[str, Any]) -> dict[str, Any]:
        mode = self._fault("dispatch")
        if mode == "down":
            raise RpcError("unavailable", "synthetic service outage")
        self._check_shape(d)
        ref = d["dispatch_id"]
        digest = dispatch_digest(d)
        now = utc_now()
        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT * FROM dispatches WHERE dispatch_id = ?", (ref,)
            ).fetchone()
            if row is not None and row["dispatch_digest"] != digest:
                return {"outcome": "conflict"}
            fresh = row is None
            refusal = self._refusal(d) if fresh else None
            if fresh:
                conn.execute(
                    "INSERT INTO dispatches (dispatch_id, dispatch_digest, quote_id, "
                    "request_ref, state, reason, created_at, updated_at) "
                    "VALUES (?,?,?,?,?,?,?,?)",
                    (ref, digest, d["quote_id"], d["request_ref"],
                     "not_dispatched" if refusal else "running", refusal, now, now),
                )
        if fresh and refusal is None:
            if mode == "crash_before_work":
                raise RpcError("unavailable", "synthetic crash before work")
            # The work runs exactly once: only a fresh `running` record gets here.
            self.work_runs.append(ref)
            spec = self.catalog[d["request_ref"]]
            if spec is not None and mode != "telemetry_delayed":
                outcome, cost = spec
                with transaction(self.db) as conn:
                    self._add_statement(conn, ref, "final", cost, outcome)
        answer = self._answer(self._row(ref))
        if mode == "lost":
            raise RpcError("timeout", "synthetic lost reply")
        return answer

    async def status(self, d: dict[str, Any]) -> dict[str, Any]:
        mode = self._fault("status")
        if mode == "down":
            raise RpcError("unavailable", "synthetic service outage")
        self._check_shape(d)
        ref = d["dispatch_id"]
        digest = dispatch_digest(d)
        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT * FROM dispatches WHERE dispatch_id = ?", (ref,)
            ).fetchone()
            if row is None:
                # Tombstone: a dispatch of this id arriving later is refused.
                now = utc_now()
                conn.execute(
                    "INSERT INTO dispatches (dispatch_id, dispatch_digest, quote_id, "
                    "request_ref, state, reason, created_at, updated_at) "
                    "VALUES (?,?,?,?,'not_dispatched','never_received',?,?)",
                    (ref, digest, d["quote_id"], d["request_ref"], now, now),
                )
            elif row["dispatch_digest"] != digest:
                return {"outcome": "conflict"}
        answer = self._answer(self._row(ref))
        if mode == "lost":
            raise RpcError("timeout", "synthetic lost reply")
        return answer

    # -- telemetry (the service's own usage evidence) ------------------------

    def report_usage(self, dispatch_ref: str, actual_cost: int, action_outcome: str) -> str:
        """Late usage telemetry for a `running` dispatch: its final cost
        statement. Returns the statement id."""
        with transaction(self.db) as conn:
            return self._add_statement(conn, dispatch_ref, "final", actual_cost, action_outcome)

    def amend_usage(self, dispatch_ref: str, actual_cost: int, action_outcome: str) -> str:
        """Additional telemetry after the final statement: appended, never
        replacing it. Returns the statement id."""
        with transaction(self.db) as conn:
            return self._add_statement(conn, dispatch_ref, "amendment", actual_cost,
                                       action_outcome)
