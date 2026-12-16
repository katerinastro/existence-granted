"""Balance & Transactions: internal account-to-account transfers (opt-in).

What this is
------------
The smallest internal transfer: an account moves an exact number of subunits
from one of its own agent wallets to another agent wallet of the same asset.
Opt-in, internal (unix socket, explicitly named caller roles), off by default
and started by nothing in this repository.

Who decides what
----------------
* Account & Authority decides identity, permission and limits. The caller
  presents a `balance_transfer` token (never a `balance_read` token); Auth's
  `introspect` names the account and execution. Auth's transfer grant, with
  an exact subunit limit, must have room for the amount.
* This store decides funds. The payer wallet must be owned by that account
  (`owner_ref`); available funds must cover the amount; there is no
  overdraft, credit or minting. Money moves only through the existing hold
  and capture (or void) operations, with their immutable receipts and events.

Protocol (durable on both sides; no network wait inside a SQLite transaction)
-----------------------------------------------------------------------------
1. Record the intent here (`reserving`). The request id is scoped to the
   verified account and bound to the whole intent (payer, recipient, asset,
   amount, account, execution): the same id with anything changed is a
   `conflict`.
2. Auth `transfer_reserve`: a durable authorization reservation against the
   grant, BEFORE any funds are held. -> `reserved` (or `denied`). Auth
   records a refusal durably as well: it is its one answer for this intent,
   so concurrent drivers and delayed replies all see the same outcome, and
   no reservation can appear after this record was released on a denial.
   (Should Auth nevertheless answer `reserved` for a record already
   released without a hold, the reservation is cancelled at once.)
3. Place the hold, in one transaction with the state change. -> `held`.
4. Auth `transfer_claim`: the single-use authorization ordering point, AFTER
   funds are held and BEFORE capture. It re-checks freeze, credential and
   grant. -> `claimed`, or `denied` (then the hold is voided).
5. Capture the whole hold, in one transaction with the state change.
   -> `completed`. Exactly one debit of the payer and one credit of the
   recipient, for exactly the amount.
6. Auth `transfer_complete` records the capture operation (bookkeeping).

Unknown outcomes
----------------
A failed, timed-out or unanswered Auth call changes nothing here: the state
stays where it was, and any hold stays held. The step is simply asked again
(by a resubmission of the same request, a cancellation, or `reconcile`),
and every Auth step is idempotent. A hold or a reservation is released only
after Auth has durably answered `denied` or `cancelled` for that intent.
Once Auth has answered `claimed`, the transfer is completed, never released,
even if a freeze or revocation follows.

`reconcile` works in bounded batches that rotate through every unresolved
request (a durable cursor), so requests that stay unresolved cannot keep
newer ones from ever being examined.

Cancellation
------------
Only before the claim. `cancelling` first asks Auth to cancel the
reservation (writing a tombstone if Auth never saw it); only then is the
hold voided. If Auth answers that the claim already happened, the transfer
is completed instead.
"""

from __future__ import annotations

import logging
import os
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common.clients import AuthClient
from common.config import (
    BALANCE_SECTION,
    BALANCE_TRANSFER_CAPABILITY,
    BALANCE_TRANSFERS_FLAG,
    Config,
    ConfigError,
    Role,
    balance_account_transfers_enabled,
)
from common.dbutil import transaction, utc_now
from common.sockrpc import CallContext, RpcError, RpcServer, UidPolicy
from common.transfer_intent import InvalidIntent, intent_digest, normalize_intent

from .account_reads import check_caller_roles
from .errors import (
    BalanceError,
    IdempotencyConflict,
    InsufficientFunds,
    InvalidRequest,
    LedgerInvariantError,
    NotAuthorized,
    NotFound,
)
from .store import KIND_AGENT, BalanceStore, TrustedCaller
from .transfer_schema import TERMINAL_STATES

log = logging.getLogger(__name__)

#: Verbs of the transfer interface. Nothing else (no setup, issuance,
#: compensation, raw hold/capture/void) is reachable through it.
TRANSFER_VERBS = ("transfer_submit", "transfer_status", "transfer_cancel")

#: System states in which a valid token may start or query a transfer.
USABLE_STATES = frozenset({"ACTIVE", "THROTTLED"})

#: Category of the hold, capture and void operations of a transfer.
TRANSFER_CATEGORY = "transfer"

#: Outcomes Auth's transfer verbs may answer.
AUTH_OUTCOMES = frozenset({
    "reserved", "claimed", "completed", "cancelled", "denied", "conflict", "unknown",
})

#: Refusals of a hold that are final for this intent: nothing was held, and
#: the authority reservation is released through `cancelling`.
FINAL_HOLD_REFUSALS = (
    InsufficientFunds, NotAuthorized, NotFound, InvalidRequest, IdempotencyConflict,
)

_COMMON_ARGS = frozenset({"token", "source_ip"})
_SUBMIT_ARGS = ("request_id", "from_account_id", "to_account_id", "asset_code", "amount")


def check_account_transfers_config(config: Config, *, process_uid: int | None = None) -> int:
    """Return the Balance uid, or raise ConfigError (fail closed)."""
    section = config.section(BALANCE_SECTION)
    flag = section.get(BALANCE_TRANSFERS_FLAG, False)
    if type(flag) is not bool:
        raise ConfigError(f"{BALANCE_SECTION}.{BALANCE_TRANSFERS_FLAG} must be true or false")
    if not flag:
        raise ConfigError(
            "Balance account transfers are not enabled "
            f"({BALANCE_SECTION}.{BALANCE_TRANSFERS_FLAG} is not true)"
        )
    if not config.has_role(Role.BALANCE):
        raise ConfigError(
            "Balance account transfers need service_users.balance; "
            "no Balance service identity is configured"
        )
    if not balance_account_transfers_enabled(config):
        raise ConfigError("Balance account transfers are not enabled")
    uid = config.uid(Role.BALANCE)
    others = sorted(r.value for r in config.roles_of_uid(uid) if r is not Role.BALANCE)
    if config.is_production:
        if others:
            raise ConfigError(
                f"Refusing Balance account transfers in production: the Balance uid {uid} "
                f"is shared with {', '.join(others)}"
            )
        running_as = os.geteuid() if process_uid is None else process_uid
        if running_as != uid:
            raise ConfigError(
                "Refusing Balance account transfers in production: this process does "
                "not run as the configured Balance user"
            )
    elif others:
        log.warning(
            "DEVELOPMENT MODE: the Balance process shares uid %s with %s; "
            "service isolation is NOT enforced.", uid, ", ".join(others),
        )
    return uid


@dataclass(frozen=True)
class VerifiedPayer:
    """Identity established by Auth introspection of a `balance_transfer`
    token. `account_id` is the identity; `execution_id` is part of the
    authority context of an intent; `token_id` is what Auth re-checks at
    reservation and claim (the token itself is never stored)."""

    account_id: str
    execution_id: str
    token_id: str


def _op_request_id(request_id: str, step: str) -> str:
    """Request id of a transfer's own hold, capture or void, scoped (like
    every Balance request id) to the paying account. `:` cannot occur in a
    transfer request id, so these never collide with one."""
    return f"transfer:{request_id}:{step}"


class BalanceTransfers:
    """The transfer coordinator. Build only through explicit configuration,
    on a WRITABLE store (the read interface keeps its read-only one)."""

    #: Upper bound of protocol steps per drive, so a misbehaving peer cannot
    #: keep a request handler busy.
    MAX_STEPS = 12

    def __init__(
        self,
        store: BalanceStore,
        config: Config,
        *,
        authority: Any | None = None,
        process_uid: int | None = None,
    ) -> None:
        self.balance_uid = check_account_transfers_config(config, process_uid=process_uid)
        if getattr(store, "read_only", True):
            raise ConfigError("Balance account transfers need a writable store connection")
        self.config = config
        self.store = store
        #: Anything with AuthClient.introspect and AuthClient.transfer_call.
        self.authority = authority or AuthClient(config.paths.auth_socket)

    # -- identity ------------------------------------------------------------

    def _require_enabled(self) -> None:
        if not balance_account_transfers_enabled(self.config):
            raise RpcError("denied")

    async def verify(self, token: object, source_ip: object) -> VerifiedPayer:
        self._require_enabled()
        if not isinstance(token, str) or not token:
            raise RpcError("unauthorized")
        if source_ip is not None and not isinstance(source_ip, str):
            raise RpcError("bad_request", "source_ip must be a string")
        result = await self.authority.introspect(
            token, capability=BALANCE_TRANSFER_CAPABILITY, source_ip=source_ip,
        )
        if not result.valid:
            if result.reason == "auth_unavailable":
                raise RpcError("auth_unavailable")
            raise RpcError("unauthorized")
        if (
            result.capability != BALANCE_TRANSFER_CAPABILITY
            or result.system_state not in USABLE_STATES
        ):
            raise RpcError("unauthorized")
        account_id, execution_id, token_id = (
            result.account_id, result.execution_id, result.token_id,
        )
        if not all(isinstance(v, str) and v for v in (account_id, execution_id, token_id)):
            raise RpcError("unauthorized")
        try:
            TrustedCaller(account_id)
        except InvalidRequest:
            raise RpcError("unauthorized") from None
        return VerifiedPayer(account_id, execution_id, token_id)

    # -- durable records -------------------------------------------------------

    def _row(self, account_id: str, request_id: str) -> sqlite3.Row | None:
        return self.store.db.execute(
            "SELECT * FROM transfer_requests WHERE account_id = ? AND request_id = ?",
            (account_id, request_id),
        ).fetchone()

    @staticmethod
    def _intent(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": row["account_id"],
            "execution_id": row["execution_id"],
            "request_id": row["request_id"],
            "payer_account_id": row["payer_account_id"],
            "payee_account_id": row["payee_account_id"],
            "asset_code": row["asset_code"],
            "amount": row["amount"],
        }

    @staticmethod
    def _transition_in(
        conn: sqlite3.Connection, row: sqlite3.Row, expected: str, new: str, **cols: Any,
    ) -> bool:
        """Conditional state change: applies only if the row is still in
        `expected` (another driver may have moved it). Column names come
        from this module only."""
        sets = {"state": new, "updated_at": utc_now(), **cols}
        cursor = conn.execute(
            f"UPDATE transfer_requests SET {', '.join(f'{k} = ?' for k in sets)} "
            "WHERE account_id = ? AND request_id = ? AND state = ?",
            (*sets.values(), row["account_id"], row["request_id"], expected),
        )
        return cursor.rowcount == 1

    def _transition(self, row: sqlite3.Row, expected: str, new: str, **cols: Any) -> bool:
        with transaction(self.store.db) as conn:
            self._transition_in(conn, row, expected, new, **cols)
        # Progress was made, by this call or by a concurrent driver.
        return True

    def _record_intent(
        self, payer: VerifiedPayer, intent: dict[str, Any], digest: str,
    ) -> sqlite3.Row:
        """Insert the intent (`reserving`) or return the existing record of
        the same intent. Refusals here record nothing and may be retried."""
        with transaction(self.store.db) as conn:
            existing = conn.execute(
                "SELECT * FROM transfer_requests WHERE account_id = ? AND request_id = ?",
                (intent["account_id"], intent["request_id"]),
            ).fetchone()
            if existing is not None:
                if existing["intent_digest"] != digest:
                    raise RpcError("conflict", "request_id was already used for another transfer")
                return existing

            def wallet(account_id: str) -> sqlite3.Row | None:
                return conn.execute(
                    "SELECT a.account_id, a.asset_code, a.kind, a.owner_ref, b.posted, b.held "
                    "FROM accounts a JOIN balances b ON b.account_id = a.account_id "
                    "WHERE a.account_id = ?",
                    (account_id,),
                ).fetchone()

            source = wallet(intent["payer_account_id"])
            if (
                source is None
                or source["kind"] != KIND_AGENT
                or source["owner_ref"] != intent["account_id"]
            ):
                # Someone else's wallet and a missing one look the same.
                raise RpcError("not_found")
            if source["asset_code"] != intent["asset_code"]:
                raise RpcError("bad_request", "the paying wallet holds another asset")
            dest = wallet(intent["payee_account_id"])
            if (
                dest is None
                or dest["kind"] != KIND_AGENT
                or dest["asset_code"] != intent["asset_code"]
            ):
                raise RpcError("invalid_recipient")
            if intent["amount"] > source["posted"] - source["held"]:
                # Not authoritative (the hold re-checks), but avoids
                # reserving authority for a transfer that cannot be funded.
                raise RpcError("insufficient_funds")
            now = utc_now()
            conn.execute(
                "INSERT INTO transfer_requests (account_id, request_id, intent_digest, "
                "execution_id, token_id, payer_account_id, payee_account_id, asset_code, "
                "amount, state, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,'reserving',?,?)",
                (
                    intent["account_id"], intent["request_id"], digest,
                    intent["execution_id"], payer.token_id, intent["payer_account_id"],
                    intent["payee_account_id"], intent["asset_code"], intent["amount"],
                    now, now,
                ),
            )
            return conn.execute(
                "SELECT * FROM transfer_requests WHERE account_id = ? AND request_id = ?",
                (intent["account_id"], intent["request_id"]),
            ).fetchone()

    # -- protocol steps ----------------------------------------------------------

    async def _ask(self, verb: str, row: sqlite3.Row, **extra: Any) -> dict[str, Any] | None:
        """One Auth step. None means the outcome is unknown: nothing may be
        released on it."""
        try:
            result = await self.authority.transfer_call(verb, intent=self._intent(row), **extra)
        except RpcError as exc:
            log.warning(
                "transfer %s: %s unresolved (%s); durable state kept",
                row["request_id"], verb, exc.code,
            )
            return None
        if not isinstance(result, dict) or result.get("outcome") not in AUTH_OUTCOMES:
            log.error("transfer %s: malformed %s answer; state kept", row["request_id"], verb)
            return None
        reservation_id = result.get("reservation_id")
        if (
            row["reservation_id"] is not None
            and reservation_id is not None
            and reservation_id != row["reservation_id"]
        ):
            log.critical(
                "transfer %s: Auth answered %s for another reservation; state kept",
                row["request_id"], verb,
            )
            return None
        if result["outcome"] in ("conflict", "unknown"):
            log.critical(
                "transfer %s: Auth answered %s to %s; state kept for review",
                row["request_id"], result["outcome"], verb,
            )
            return None
        return result

    async def _reserve(self, row: sqlite3.Row) -> bool:
        result = await self._ask("transfer_reserve", row, token_id=row["token_id"])
        if result is None:
            return False
        outcome = result["outcome"]
        if outcome == "reserved":
            reservation_id = result.get("reservation_id")
            if not isinstance(reservation_id, str) or not reservation_id:
                log.error("transfer %s: reservation without id; state kept", row["request_id"])
                return False
            with transaction(self.store.db) as conn:
                if self._transition_in(conn, row, "reserving", "reserved",
                                       reservation_id=reservation_id):
                    return True
            # Another driver moved the record on. If it was released before
            # Balance ever learned of a reservation, this answer may be the
            # only trace of one: make sure Auth does not keep it.
            current = self._row(row["account_id"], row["request_id"])
            if (
                current["state"] in ("cancelled", "denied")
                and current["hold_id"] is None
                and current["reservation_id"] is None
            ):
                await self._release_orphan(current)
            return True
        if outcome == "denied":
            return self._transition(
                row, "reserving", "denied", reason=result.get("reason") or "denied",
            )
        if outcome == "cancelled":
            # Auth already holds a cancellation for this intent (for example
            # one whose reply was lost). Resolve it through `cancelling`.
            return self._transition(
                row, "reserving", "cancelling", reason=result.get("reason") or "cancelled",
            )
        # `claimed`/`completed` before any hold cannot belong to this record.
        log.critical(
            "transfer %s: Auth reports %s before any hold; state kept for review",
            row["request_id"], outcome,
        )
        return False

    async def _release_orphan(self, row: sqlite3.Row) -> None:
        """Auth answered `reserved` for a request this store has already
        released without a hold (a delayed reply racing a final answer).

        Auth records initial denials durably, so it answers every request of
        one intent the same way and this should not happen; but an Auth that
        did not (earlier code) could leave a reservation nobody would ever
        resolve, counting against the grant forever. Ask Auth to cancel it:
        cancelling an unclaimed reservation only removes authority, is
        idempotent, and needs no funds here (there is no hold). A claim is
        impossible without a hold, and the record stays as it is. (After a
        benign race, where Auth already cancelled it, this is a no-op.)"""
        log.warning(
            "transfer %s: Auth reserved a request already %s here; cancelling the reservation",
            row["request_id"], row["state"],
        )
        result = await self._ask("transfer_cancel", row, reason="released_without_hold")
        if result is None or result["outcome"] not in ("cancelled", "denied"):
            log.critical(
                "transfer %s: orphaned reservation not confirmed released; review",
                row["request_id"],
            )

    def _place_hold(self, row: sqlite3.Row) -> bool:
        caller = TrustedCaller(row["account_id"])
        refs = {"transfer_request": row["request_id"]}
        try:
            with transaction(self.store.db) as conn:
                current = conn.execute(
                    "SELECT * FROM transfer_requests WHERE account_id = ? AND request_id = ?",
                    (row["account_id"], row["request_id"]),
                ).fetchone()
                if current["state"] != "reserved":
                    return True
                receipt = self.store._run_in(conn, caller, *self.store._hold_plan(
                    caller, _op_request_id(row["request_id"], "hold"),
                    from_account_id=row["payer_account_id"],
                    payee_account_id=row["payee_account_id"],
                    amount=row["amount"], category=TRANSFER_CATEGORY, refs=refs,
                ))
                if not self._transition_in(conn, current, "reserved", "held",
                                           hold_id=receipt["hold_id"]):
                    raise LedgerInvariantError("transfer changed while placing its hold")
            return True
        except FINAL_HOLD_REFUSALS as exc:
            # Nothing was held. The authority reservation is released first
            # (`cancelling`), before the record is final.
            return self._transition(row, "reserved", "cancelling", reason=exc.code)

    async def _claim(self, row: sqlite3.Row) -> bool:
        result = await self._ask("transfer_claim", row)
        if result is None:
            return False
        outcome = result["outcome"]
        if outcome in ("claimed", "completed"):
            return self._transition(row, "held", "claimed")
        if outcome == "denied":
            return self._release(row, "held", "denied", reason=result.get("reason") or "denied")
        if outcome == "cancelled":
            return self._transition(
                row, "held", "cancelling", reason=result.get("reason") or "cancelled",
            )
        log.critical(
            "transfer %s: Auth answered %s to a claim; state kept for review",
            row["request_id"], outcome,
        )
        return False

    def _capture(self, row: sqlite3.Row) -> bool:
        caller = TrustedCaller(row["account_id"])
        refs = {"transfer_request": row["request_id"]}
        try:
            with transaction(self.store.db) as conn:
                current = conn.execute(
                    "SELECT * FROM transfer_requests WHERE account_id = ? AND request_id = ?",
                    (row["account_id"], row["request_id"]),
                ).fetchone()
                if current["state"] != "claimed":
                    return True
                receipt = self.store._run_in(conn, caller, *self.store._capture_plan(
                    caller, _op_request_id(row["request_id"], "capture"),
                    hold_id=current["hold_id"], amount=current["amount"], refs=refs,
                ))
                if not self._transition_in(conn, current, "claimed", "completed",
                                           capture_operation_id=receipt["operation_id"]):
                    raise LedgerInvariantError("transfer changed while capturing")
            return True
        except BalanceError:
            # A claimed transfer whose hold cannot be captured is a ledger
            # problem, not a reason to release anything.
            log.critical(
                "transfer %s: claimed but not capturable; state kept for review",
                row["request_id"], exc_info=True,
            )
            return False

    def _release(self, row: sqlite3.Row, expected: str, final: str, *, reason: str) -> bool:
        """Void the hold (if one is open) and make the record final, in one
        transaction. Only called after Auth durably answered denied or
        cancelled for this intent."""
        caller = TrustedCaller(row["account_id"])
        with transaction(self.store.db) as conn:
            current = conn.execute(
                "SELECT * FROM transfer_requests WHERE account_id = ? AND request_id = ?",
                (row["account_id"], row["request_id"]),
            ).fetchone()
            if current["state"] != expected:
                return True
            cols: dict[str, Any] = {"reason": reason}
            if current["hold_id"] is not None:
                hold = conn.execute(
                    "SELECT status, closed_by_operation_id FROM holds WHERE hold_id = ?",
                    (current["hold_id"],),
                ).fetchone()
                if hold is None or hold["status"] == "captured":
                    raise LedgerInvariantError("transfer hold missing or already captured")
                if hold["status"] == "open":
                    receipt = self.store._run_in(conn, caller, *self.store._void_plan(
                        caller, _op_request_id(row["request_id"], "void"),
                        hold_id=current["hold_id"],
                        refs={"transfer_request": row["request_id"]},
                    ))
                    cols["void_operation_id"] = receipt["operation_id"]
                else:
                    cols["void_operation_id"] = hold["closed_by_operation_id"]
            if not self._transition_in(conn, current, expected, final, **cols):
                raise LedgerInvariantError("transfer changed while releasing its hold")
        return True

    async def _cancel(self, row: sqlite3.Row) -> bool:
        result = await self._ask("transfer_cancel", row, reason=row["reason"] or "cancelled")
        if result is None:
            return False
        outcome = result["outcome"]
        if outcome == "cancelled":
            return self._release(row, "cancelling", "cancelled",
                                 reason=row["reason"] or "cancelled")
        if outcome == "denied":
            return self._release(row, "cancelling", "denied",
                                 reason=result.get("reason") or "denied")
        if outcome in ("claimed", "completed"):
            if row["hold_id"] is None:
                log.critical(
                    "transfer %s: Auth reports a claim but no hold exists; state kept",
                    row["request_id"],
                )
                return False
            # Already authorized: it completes, it is not cancelled.
            return self._transition(row, "cancelling", "claimed")
        log.critical(
            "transfer %s: Auth answered %s to a cancellation; state kept for review",
            row["request_id"], outcome,
        )
        return False

    async def _finalize(self, row: sqlite3.Row) -> bool:
        result = await self._ask(
            "transfer_complete", row, operation_id=row["capture_operation_id"],
        )
        if result is None:
            return False
        if result["outcome"] != "completed":
            log.critical(
                "transfer %s: Auth answered %s to completion; state kept for review",
                row["request_id"], result["outcome"],
            )
            return False
        with transaction(self.store.db) as conn:
            conn.execute(
                "UPDATE transfer_requests SET auth_finalized = 1, updated_at = ? "
                "WHERE account_id = ? AND request_id = ? AND state = 'completed' "
                "AND auth_finalized = 0",
                (utc_now(), row["account_id"], row["request_id"]),
            )
        return True

    async def _drive(self, account_id: str, request_id: str) -> sqlite3.Row:
        """Advance one request as far as durable answers allow."""
        for _ in range(self.MAX_STEPS):
            row = self._row(account_id, request_id)
            state = row["state"]
            if state == "reserving":
                progressed = await self._reserve(row)
            elif state == "reserved":
                progressed = self._place_hold(row)
            elif state == "held":
                progressed = await self._claim(row)
            elif state == "claimed":
                progressed = self._capture(row)
            elif state == "cancelling":
                progressed = await self._cancel(row)
            elif state == "completed" and not row["auth_finalized"]:
                progressed = await self._finalize(row)
            else:
                break
            if not progressed:
                break
        return self._row(account_id, request_id)

    # -- views ---------------------------------------------------------------------

    def _view(self, row: sqlite3.Row) -> dict[str, Any]:
        """What the paying account sees. Exact integers; no token, execution,
        reservation or digest."""
        return {
            "request_id": row["request_id"],
            "state": row["state"],
            "final": row["state"] in TERMINAL_STATES,
            "payer_account_id": row["payer_account_id"],
            "payee_account_id": row["payee_account_id"],
            "asset_code": row["asset_code"],
            "precision": self.store._asset(self.store.db, row["asset_code"])["precision"],
            "amount": row["amount"],
            "reason": row["reason"],
            "hold_id": row["hold_id"],
            "operation_id": row["capture_operation_id"],
            "void_operation_id": row["void_operation_id"],
        }

    # -- operations (plain methods) ----------------------------------------------------

    async def submit(
        self,
        payer: VerifiedPayer,
        *,
        request_id: object,
        from_account_id: object,
        to_account_id: object,
        asset_code: object,
        amount: object,
    ) -> dict[str, Any]:
        """Start, or continue, one transfer. Returns its current state; a
        non-final state means an answer is still outstanding (submit the
        same request again, or let `reconcile` finish it)."""
        try:
            intent = normalize_intent({
                "account_id": payer.account_id,
                "execution_id": payer.execution_id,
                "request_id": request_id,
                "payer_account_id": from_account_id,
                "payee_account_id": to_account_id,
                "asset_code": asset_code,
                "amount": amount,
            })
        except InvalidIntent as exc:
            raise RpcError("bad_request", str(exc)) from None
        row = self._record_intent(payer, intent, intent_digest(intent))
        return self._view(await self._drive(row["account_id"], row["request_id"]))

    def status(self, payer: VerifiedPayer, request_id: object) -> dict[str, Any]:
        """Read-only: the current state of one of the account's transfers."""
        if not isinstance(request_id, str) or not request_id:
            raise RpcError("bad_request", "request_id is required")
        row = self._row(payer.account_id, request_id)
        if row is None:
            raise RpcError("not_found")
        return self._view(row)

    async def cancel(self, payer: VerifiedPayer, request_id: object) -> dict[str, Any]:
        """Cancel a transfer that is not yet claimed. A claimed one completes
        instead; a final one is returned as it is."""
        if not isinstance(request_id, str) or not request_id:
            raise RpcError("bad_request", "request_id is required")
        for _ in range(3):
            row = self._row(payer.account_id, request_id)
            if row is None:
                raise RpcError("not_found")
            if row["state"] not in ("reserving", "reserved", "held"):
                break
            with transaction(self.store.db) as conn:
                if self._transition_in(conn, row, row["state"], "cancelling",
                                       reason="cancelled_by_payer"):
                    break
        return self._view(await self._drive(payer.account_id, request_id))

    async def reconcile(self, *, limit: int = 100) -> dict[str, int]:
        """Recovery (after a restart, an outage or lost replies): drive every
        unresolved request using only durable state. Needs no token: Auth
        re-checks the stored reservation's own credential at the claim, so
        recovery can complete an already authorized transfer, or release one
        that Auth durably denied or cancelled, but never authorize anew.

        Bounded and fair: one pass examines at most `limit` requests, and
        successive passes rotate through ALL unresolved requests in a fixed
        order (created_at, account_id, request_id), resuming after where the
        previous pass stopped and wrapping around. The position is durable
        (`transfer_reconcile_cursor`), so a restart does not send the next
        pass back to the oldest requests. With N unresolved requests, each
        is examined at least once in every ceil(N / limit) consecutive
        passes (N counted while it waits), however many older ones stay
        unresolved: those never hold a newer request back."""
        self._require_enabled()
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("limit must be an integer from 1 to 10000")
        keys = self._next_batch(limit)
        summary = {"examined": 0, "resolved": 0, "unresolved": 0}
        for key in keys:
            summary["examined"] += 1
            try:
                row = await self._drive(key["account_id"], key["request_id"])
            except (BalanceError, sqlite3.Error):
                log.exception("transfer %s: reconciliation failed; state kept", key["request_id"])
                summary["unresolved"] += 1
                continue
            done = row["state"] in TERMINAL_STATES and (
                row["state"] != "completed" or row["auth_finalized"]
            )
            summary["resolved" if done else "unresolved"] += 1
        return summary

    def _next_batch(self, limit: int) -> list[sqlite3.Row]:
        """Select the next `limit` unresolved requests after the stored
        cursor (wrapping to the start), and store the new cursor, in one
        transaction. The cursor is advanced before anything is driven, so a
        request that makes every pass fail cannot pin later passes on itself."""
        unresolved = (
            "(state NOT IN ('completed', 'cancelled', 'denied') "
            "OR (state = 'completed' AND auth_finalized = 0))"
        )
        columns = "SELECT created_at, account_id, request_id FROM transfer_requests"
        order = "ORDER BY created_at, account_id, request_id"
        with transaction(self.store.db) as conn:
            cursor = conn.execute(
                "SELECT created_at, account_id, request_id FROM transfer_reconcile_cursor "
                "WHERE singleton = 1"
            ).fetchone()
            if cursor is None:
                keys = conn.execute(
                    f"{columns} WHERE {unresolved} {order} LIMIT ?", (limit,),
                ).fetchall()
            else:
                position = (cursor["created_at"], cursor["account_id"], cursor["request_id"])
                keys = conn.execute(
                    f"{columns} WHERE {unresolved} "
                    f"AND (created_at, account_id, request_id) > (?, ?, ?) {order} LIMIT ?",
                    (*position, limit),
                ).fetchall()
                if len(keys) < limit:
                    # Wrap around: the start, up to and including the cursor.
                    keys += conn.execute(
                        f"{columns} WHERE {unresolved} "
                        f"AND (created_at, account_id, request_id) <= (?, ?, ?) {order} LIMIT ?",
                        (*position, limit - len(keys)),
                    ).fetchall()
            if keys:
                last = keys[-1]
                conn.execute(
                    "INSERT INTO transfer_reconcile_cursor "
                    "(singleton, created_at, account_id, request_id, updated_at) "
                    "VALUES (1, ?, ?, ?, ?) ON CONFLICT(singleton) DO UPDATE SET "
                    "created_at = excluded.created_at, account_id = excluded.account_id, "
                    "request_id = excluded.request_id, updated_at = excluded.updated_at",
                    (last["created_at"], last["account_id"], last["request_id"], utc_now()),
                )
        return keys

    def verify_transfers(self) -> dict[str, Any]:
        """Each transfer record matches the ledger: a completed transfer has
        exactly one capture of exactly its amount, from the payer to the
        recipient, closing its hold; a released one has a voided hold (or
        none); an in-flight one an open hold of exactly its amount (or none
        yet). Read-only; complements BalanceStore.verify()."""
        problems: list[str] = []
        with transaction(self.store.db, immediate=False) as conn:
            rows = conn.execute("SELECT * FROM transfer_requests").fetchall()
            for row in rows:
                label = f"transfer {row['account_id']}/{row['request_id']}"
                hold = None
                if row["hold_id"] is not None:
                    hold = conn.execute(
                        "SELECT * FROM holds WHERE hold_id = ?", (row["hold_id"],)
                    ).fetchone()
                    if hold is None or (
                        hold["account_id"], hold["payee_account_id"], hold["amount"],
                        hold["asset_code"], hold["initiator"],
                    ) != (
                        row["payer_account_id"], row["payee_account_id"], row["amount"],
                        row["asset_code"], row["account_id"],
                    ):
                        problems.append(f"{label}: hold does not match the intent")
                        continue
                state = row["state"]
                if state == "completed":
                    op = conn.execute(
                        "SELECT * FROM operations WHERE operation_id = ?",
                        (row["capture_operation_id"],),
                    ).fetchone()
                    if (
                        op is None or op["op_type"] != "capture"
                        or op["amount"] != row["amount"] or op["hold_id"] != row["hold_id"]
                        or hold["status"] != "captured"
                        or hold["closed_by_operation_id"] != op["operation_id"]
                    ):
                        problems.append(f"{label}: capture does not match")
                elif state in ("cancelled", "denied"):
                    if hold is not None and (
                        hold["status"] != "voided"
                        or hold["closed_by_operation_id"] != row["void_operation_id"]
                    ):
                        problems.append(f"{label}: released transfer still holds funds")
                elif hold is not None and hold["status"] != "open":
                    problems.append(f"{label}: in-flight transfer hold is {hold['status']}")
        return {"ok": not problems, "problems": problems, "transfers": len(rows)}

    # -- RPC handlers ------------------------------------------------------------

    @staticmethod
    def _check_args(args: dict[str, Any], *names: str) -> None:
        unexpected = set(args) - _COMMON_ARGS - set(names)
        if unexpected:
            # Identity comes from the token only; nothing else is accepted.
            raise RpcError(
                "bad_request",
                f"unexpected argument(s): {', '.join(sorted(map(str, unexpected)))}",
            )

    @staticmethod
    async def _guard(coro) -> dict[str, Any]:
        try:
            return await coro
        except RpcError:
            raise
        except (BalanceError, sqlite3.Error):
            log.exception("balance transfer failed")
            raise RpcError("balance_unavailable") from None

    async def transfer_submit(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, *_SUBMIT_ARGS)
        payer = await self.verify(args.get("token"), args.get("source_ip"))
        return await self._guard(self.submit(payer, **{k: args.get(k) for k in _SUBMIT_ARGS}))

    async def transfer_status(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        payer = await self.verify(args.get("token"), args.get("source_ip"))

        async def read() -> dict[str, Any]:
            return self.status(payer, args.get("request_id"))
        return await self._guard(read())

    async def transfer_cancel(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        payer = await self.verify(args.get("token"), args.get("source_ip"))
        return await self._guard(self.cancel(payer, args.get("request_id")))


def build_transfer_server(
    transfers: BalanceTransfers,
    socket_path: str | Path,
    *,
    caller_roles: Iterable[Role],
) -> RpcServer:
    """A unix-socket server for the three transfer verbs, reachable only from
    the explicitly named internal caller role(s), with the same rules as the
    read server. There is no default caller and nothing starts this server."""
    uids = check_caller_roles(transfers.config, caller_roles, interface="transfer")
    handlers = {
        "transfer_submit": transfers.transfer_submit,
        "transfer_status": transfers.transfer_status,
        "transfer_cancel": transfers.transfer_cancel,
    }
    policy = UidPolicy(verb_uids={verb: set(uids) for verb in TRANSFER_VERBS})
    return RpcServer(socket_path, handlers=handlers, policy=policy)
