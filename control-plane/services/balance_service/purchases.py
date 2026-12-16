"""Balance & Transactions: fixed-price purchases from a trusted internal service (opt-in).

What this is
------------
The smallest reusable purchase protocol: an account pays the exact,
service-configured price of one offer, from one of its own agent wallets to
the service's beneficiary wallet, for one fulfillment by that service.
Opt-in, internal (unix socket, explicitly named caller roles), off by
default, started by nothing in this repository. Not a second ledger: money
moves only through the existing hold, capture and void operations.

Who decides what
----------------
* Account & Authority decides identity, permission and limits: a
  `balance_purchase` token (never a read or transfer token) names the
  account and execution; a purchase grant for this asset and service, with
  an exact subunit limit, must have room for the price.
* This store decides funds: the paying wallet must be the account's own
  agent wallet with the price available. No overdraft, credit or minting.
* The service decides fulfillment and owns the result. The coordinator never
  certifies content: it only records the service's durable answer.
* Price, asset, service and beneficiary come from the offer (`purchase_offers`,
  written by an explicit setup caller), never from the payer. The payer names
  only the offer, its own wallet, a request reference and a purchase id.

Protocol (durable on each side; no network wait inside a SQLite transaction)
----------------------------------------------------------------------------
1. Record the intent here (`reserving`). The purchase id is scoped to the
   verified account and bound to the whole intent (common/purchase_intent.py).
2. Auth `purchase_reserve`: authority reserved against the grant BEFORE any
   funds are held. -> `reserved`, or `denied` (durable, final for the intent).
3. Hold the price for the beneficiary, with the state change. -> `held`.
4. Auth `purchase_claim`: the single-use authorization ordering point, AFTER
   funds and authority are reserved and BEFORE fulfillment may begin.
   -> `claimed`, or `denied` (then the hold is voided).
5. Service `fulfill(order)`, idempotent per fulfillment reference. Only
   an answer of the exact expected shape that names this purchase's
   `fulfillment_id` (re-derived from the stored intent) and `order_digest`
   is applied; a malformed or mismatched one is treated like no answer:
   * `succeeded` + result reference (durably stored by the service first):
     capture the whole hold, with the state change -> `completed` (charged);
   * `failed` (confirmed: no result, unsupported, interrupted): void the
     hold, with the state change -> `failed` (not charged);
   * `in_progress`, no answer, timeout, error, a malformed answer or one
     for another fulfillment or order: nothing changes. The hold
     stays, nothing is charged or released, and the work is not re-run:
     asking again only returns what the service recorded.
6. Auth `purchase_complete` (charged) or `purchase_release` (not charged:
   the price stops counting against the grant). Bookkeeping; the funds
   were already decided in step 5.

Before the claim the payer may cancel (`cancelling`: Auth first, then the
hold is voided). After the claim only the service's outcome decides.
`reconcile()` drives every unresolved purchase from durable state in bounded,
rotating batches (a durable cursor), as for transfers.
"""

from __future__ import annotations

import logging
import os
import re
import sqlite3
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from common.clients import AuthClient
from common.config import (
    BALANCE_PURCHASE_CAPABILITY,
    BALANCE_PURCHASES_FLAG,
    BALANCE_SECTION,
    Config,
    ConfigError,
    Role,
    balance_account_purchases_enabled,
)
from common.dbutil import transaction, utc_now
from common.purchase_intent import (
    SERVICE_ID_RE,
    InvalidPurchaseIntent,
    fulfillment_id,
    normalize_purchase_intent,
    order_digest,
    purchase_digest,
)
from common.sockrpc import CallContext, RpcError, RpcServer, UidPolicy

from .account_reads import check_caller_roles
from .errors import (
    BalanceError,
    IdempotencyConflict,
    InsufficientFunds,
    InvalidRequest,
    LedgerInvariantError,
    NotAuthorized,
    NotFound,
    SetupConflict,
)
from .purchase_schema import PURCHASE_TERMINAL_STATES
from .store import (
    CAP_SETUP,
    ID_RE,
    KIND_AGENT,
    KIND_SYSTEM,
    BalanceStore,
    TrustedCaller,
    _check_asset_code,
    _check_id,
    _require,
)
from .amounts import check_amount

log = logging.getLogger(__name__)

#: Verbs of the purchase interface. Nothing else is reachable through it.
PURCHASE_VERBS = ("purchase_submit", "purchase_status", "purchase_cancel", "purchase_result")

USABLE_STATES = frozenset({"ACTIVE", "THROTTLED"})

#: Category of the hold, capture and void operations of a purchase.
#: Distinct from "transfer".
PURCHASE_CATEGORY = "purchase"

AUTH_OUTCOMES = frozenset({
    "reserved", "claimed", "completed", "released", "cancelled", "denied",
    "conflict", "unknown",
})

FINAL_HOLD_REFUSALS = (
    InsufficientFunds, NotAuthorized, NotFound, InvalidRequest, IdempotencyConflict,
)

_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_COMMON_ARGS = frozenset({"token", "source_ip"})
_SUBMIT_ARGS = ("request_id", "from_account_id", "offer_id", "request_ref")

#: Every service answer names the fulfillment and order it is about.
_CORRELATION_KEYS = frozenset({"outcome", "fulfillment_id", "order_digest"})
#: The exact shape of each fulfillment answer the coordinator acts on (or,
#: for `in_progress`, deliberately does not). Anything else is malformed.
_FULFILL_ANSWER_KEYS = {
    "succeeded": _CORRELATION_KEYS | {"result_ref"},
    "failed": _CORRELATION_KEYS | {"reason"},
    "in_progress": _CORRELATION_KEYS,
}
_RESULT_ANSWER_KEYS = _CORRELATION_KEYS | {"result_ref", "content"}


class FulfillmentService(Protocol):
    """What the coordinator needs from a trusted service (see
    services/synthetic_service/fulfillment.py for the contract). Both calls
    raise RpcError when the outcome is unknown. Every answer about a
    recorded fulfillment carries its `fulfillment_id` and `order_digest`
    (common/purchase_intent.py); an answer whose correlation or shape does
    not match exactly is never applied."""

    service_id: str

    async def fulfill(self, order: dict[str, Any]) -> dict[str, Any]: ...

    async def result(self, order: dict[str, Any]) -> dict[str, Any]: ...


def check_account_purchases_config(config: Config, *, process_uid: int | None = None) -> int:
    """Return the Balance uid, or raise ConfigError (fail closed)."""
    section = config.section(BALANCE_SECTION)
    flag = section.get(BALANCE_PURCHASES_FLAG, False)
    if type(flag) is not bool:
        raise ConfigError(f"{BALANCE_SECTION}.{BALANCE_PURCHASES_FLAG} must be true or false")
    if not flag:
        raise ConfigError(
            "Balance purchases are not enabled "
            f"({BALANCE_SECTION}.{BALANCE_PURCHASES_FLAG} is not true)"
        )
    if not config.has_role(Role.BALANCE):
        raise ConfigError(
            "Balance purchases need service_users.balance; "
            "no Balance service identity is configured"
        )
    if not balance_account_purchases_enabled(config):
        raise ConfigError("Balance purchases are not enabled")
    uid = config.uid(Role.BALANCE)
    others = sorted(r.value for r in config.roles_of_uid(uid) if r is not Role.BALANCE)
    if config.is_production:
        if others:
            raise ConfigError(
                f"Refusing Balance purchases in production: the Balance uid {uid} "
                f"is shared with {', '.join(others)}"
            )
        running_as = os.geteuid() if process_uid is None else process_uid
        if running_as != uid:
            raise ConfigError(
                "Refusing Balance purchases in production: this process does "
                "not run as the configured Balance user"
            )
    elif others:
        log.warning(
            "DEVELOPMENT MODE: the Balance process shares uid %s with %s; "
            "service isolation is NOT enforced.", uid, ", ".join(others),
        )
    return uid


# --------------------------------------------------------------------------
# Offers: service-side configuration, written by an explicit setup caller
# --------------------------------------------------------------------------


def define_offer(
    store: BalanceStore,
    caller: TrustedCaller,
    offer_id: str,
    *,
    service_id: str,
    asset_code: str,
    price: int,
    beneficiary_account_id: str,
) -> dict[str, Any]:
    """Define one immutable fixed-price offer (`setup` capability).

    The beneficiary must be a `system` wallet of the same asset whose owner
    is the service, so a purchase can only ever pay the service it buys
    from. Idempotent for identical values; different values are refused (a
    new price is a new offer id). Writes no ledger operation and no event:
    an offer moves no money."""
    store._require_writable()
    _require(caller, CAP_SETUP)
    offer_id = _check_id(offer_id, "offer_id")
    if not isinstance(service_id, str) or not SERVICE_ID_RE.fullmatch(service_id):
        raise InvalidRequest("service_id is malformed")
    asset_code = _check_asset_code(asset_code)
    price = check_amount(price, name="price")
    beneficiary_account_id = _check_id(beneficiary_account_id, "beneficiary_account_id")
    with transaction(store.db) as conn:
        existing = conn.execute(
            "SELECT * FROM purchase_offers WHERE offer_id = ?", (offer_id,)
        ).fetchone()
        values = (service_id, asset_code, price, beneficiary_account_id)
        if existing is not None:
            if (existing["service_id"], existing["asset_code"], existing["price"],
                    existing["beneficiary_account_id"]) != values:
                raise SetupConflict(f"offer {offer_id} exists with other values")
            return {**dict(existing), "created": False}
        store._asset(conn, asset_code)
        beneficiary = store._account(conn, beneficiary_account_id)
        if (
            beneficiary["kind"] != KIND_SYSTEM
            or beneficiary["owner_ref"] != service_id
            or beneficiary["asset_code"] != asset_code
        ):
            raise InvalidRequest(
                "the beneficiary must be a system wallet of this asset owned by the service"
            )
        conn.execute(
            "INSERT INTO purchase_offers (offer_id, service_id, asset_code, price, "
            "beneficiary_account_id, created_at, created_by) VALUES (?,?,?,?,?,?,?)",
            (offer_id, *values, utc_now(), caller.acting),
        )
        row = conn.execute(
            "SELECT * FROM purchase_offers WHERE offer_id = ?", (offer_id,)
        ).fetchone()
        return {**dict(row), "created": True}


def retire_offer(store: BalanceStore, caller: TrustedCaller, offer_id: str) -> bool:
    """Stop new purchases under an offer (`setup` capability). Purchases
    already recorded under it continue. Final; returns False if it was
    already retired."""
    store._require_writable()
    _require(caller, CAP_SETUP)
    offer_id = _check_id(offer_id, "offer_id")
    with transaction(store.db) as conn:
        row = conn.execute(
            "SELECT retired_at FROM purchase_offers WHERE offer_id = ?", (offer_id,)
        ).fetchone()
        if row is None:
            raise NotFound(f"unknown offer {offer_id}")
        if row["retired_at"] is not None:
            return False
        conn.execute(
            "UPDATE purchase_offers SET retired_at = ? WHERE offer_id = ?",
            (utc_now(), offer_id),
        )
        return True


# --------------------------------------------------------------------------
# Coordinator
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedBuyer:
    """Identity established by Auth introspection of a `balance_purchase`
    token. The token itself is never stored."""

    account_id: str
    execution_id: str
    token_id: str


def _op_request_id(request_id: str, step: str) -> str:
    """Request id of a purchase's own hold, capture or void. Its own
    namespace (`purchase:`), distinct from transfers (`transfer:`); `:`
    cannot occur in a purchase id, so neither can collide with a request."""
    return f"purchase:{request_id}:{step}"


class BalancePurchases:
    """The purchase coordinator. Build only through explicit configuration,
    on a WRITABLE store, with the trusted services registered explicitly."""

    MAX_STEPS = 14

    def __init__(
        self,
        store: BalanceStore,
        config: Config,
        *,
        services: Mapping[str, FulfillmentService],
        authority: Any | None = None,
        process_uid: int | None = None,
    ) -> None:
        self.balance_uid = check_account_purchases_config(config, process_uid=process_uid)
        if getattr(store, "read_only", True):
            raise ConfigError("Balance purchases need a writable store connection")
        checked: dict[str, FulfillmentService] = {}
        for service_id, service in dict(services).items():
            if (
                not isinstance(service_id, str)
                or not SERVICE_ID_RE.fullmatch(service_id)
                or getattr(service, "service_id", None) != service_id
            ):
                raise ConfigError(f"purchase service {service_id!r} is misregistered")
            checked[service_id] = service
        self.config = config
        self.store = store
        self.services = checked
        #: Anything with AuthClient.introspect and AuthClient.purchase_call.
        self.authority = authority or AuthClient(config.paths.auth_socket)

    # -- identity --------------------------------------------------------------

    def _require_enabled(self) -> None:
        if not balance_account_purchases_enabled(self.config):
            raise RpcError("denied")

    async def verify(self, token: object, source_ip: object) -> VerifiedBuyer:
        self._require_enabled()
        if not isinstance(token, str) or not token:
            raise RpcError("unauthorized")
        if source_ip is not None and not isinstance(source_ip, str):
            raise RpcError("bad_request", "source_ip must be a string")
        result = await self.authority.introspect(
            token, capability=BALANCE_PURCHASE_CAPABILITY, source_ip=source_ip,
        )
        if not result.valid:
            if result.reason == "auth_unavailable":
                raise RpcError("auth_unavailable")
            raise RpcError("unauthorized")
        if (
            result.capability != BALANCE_PURCHASE_CAPABILITY
            or result.system_state not in USABLE_STATES
        ):
            raise RpcError("unauthorized")
        ids = (result.account_id, result.execution_id, result.token_id)
        if not all(isinstance(v, str) and v for v in ids):
            raise RpcError("unauthorized")
        try:
            TrustedCaller(result.account_id)
        except InvalidRequest:
            raise RpcError("unauthorized") from None
        return VerifiedBuyer(*ids)

    # -- durable records ---------------------------------------------------------

    def _row(self, account_id: str, request_id: str) -> sqlite3.Row | None:
        return self.store.db.execute(
            "SELECT * FROM purchase_requests WHERE account_id = ? AND request_id = ?",
            (account_id, request_id),
        ).fetchone()

    @staticmethod
    def _intent(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": row["account_id"],
            "execution_id": row["execution_id"],
            "request_id": row["request_id"],
            "payer_account_id": row["payer_account_id"],
            "service_id": row["service_id"],
            "offer_id": row["offer_id"],
            "request_ref": row["request_ref"],
            "asset_code": row["asset_code"],
            "amount": row["amount"],
            "beneficiary_account_id": row["beneficiary_account_id"],
        }

    @staticmethod
    def _order(row: sqlite3.Row) -> dict[str, Any]:
        """What the service is asked to fulfill (no payer identity)."""
        return {
            "fulfillment_id": row["fulfillment_id"],
            "service_id": row["service_id"],
            "offer_id": row["offer_id"],
            "request_ref": row["request_ref"],
            "asset_code": row["asset_code"],
            "amount": row["amount"],
            "beneficiary_account_id": row["beneficiary_account_id"],
        }

    def _bound_order(self, row: sqlite3.Row) -> tuple[dict[str, Any], str] | None:
        """The order and its digest, only if the record's fulfillment
        reference is the one derived from its own intent. None otherwise:
        the service is not asked and nothing is applied."""
        try:
            expected = fulfillment_id(self._intent(row))
        except InvalidPurchaseIntent:
            expected = None
        if expected is None or row["fulfillment_id"] != expected:
            log.critical("purchase %s: fulfillment reference not bound to the intent; "
                         "held for review", row["request_id"])
            return None
        order = self._order(row)
        return order, order_digest(order)

    @staticmethod
    def _correlated(
        answer: object, keys: frozenset[str], fid: str, digest: str,
    ) -> bool:
        """The answer has exactly `keys` and names this fulfillment and order."""
        return (
            isinstance(answer, dict)
            and set(answer) == keys
            and answer["fulfillment_id"] == fid
            and answer["order_digest"] == digest
        )

    @staticmethod
    def _transition_in(
        conn: sqlite3.Connection, row: sqlite3.Row, expected: str, new: str, **cols: Any,
    ) -> bool:
        sets = {"state": new, "updated_at": utc_now(), **cols}
        cursor = conn.execute(
            f"UPDATE purchase_requests SET {', '.join(f'{k} = ?' for k in sets)} "
            "WHERE account_id = ? AND request_id = ? AND state = ?",
            (*sets.values(), row["account_id"], row["request_id"], expected),
        )
        return cursor.rowcount == 1

    def _transition(self, row: sqlite3.Row, expected: str, new: str, **cols: Any) -> bool:
        with transaction(self.store.db) as conn:
            self._transition_in(conn, row, expected, new, **cols)
        return True

    def _record_intent(
        self, buyer: VerifiedBuyer, *, request_id: object, from_account_id: object,
        offer_id: object, request_ref: object,
    ) -> sqlite3.Row:
        """Insert the intent (`reserving`) or return the existing record of
        the same intent. Price, asset, service and beneficiary are copied
        from the offer. Refusals record nothing and may be retried."""
        if not isinstance(offer_id, str) or not ID_RE.fullmatch(offer_id):
            raise RpcError("bad_request", "offer_id is malformed")
        with transaction(self.store.db) as conn:
            offer = conn.execute(
                "SELECT * FROM purchase_offers WHERE offer_id = ?", (offer_id,)
            ).fetchone()
            if offer is None:
                raise RpcError("not_found")
            try:
                intent = normalize_purchase_intent({
                    "account_id": buyer.account_id,
                    "execution_id": buyer.execution_id,
                    "request_id": request_id,
                    "payer_account_id": from_account_id,
                    "service_id": offer["service_id"],
                    "offer_id": offer["offer_id"],
                    "request_ref": request_ref,
                    "asset_code": offer["asset_code"],
                    "amount": offer["price"],
                    "beneficiary_account_id": offer["beneficiary_account_id"],
                })
            except InvalidPurchaseIntent as exc:
                raise RpcError("bad_request", str(exc)) from None
            digest = purchase_digest(intent)
            existing = conn.execute(
                "SELECT * FROM purchase_requests WHERE account_id = ? AND request_id = ?",
                (intent["account_id"], intent["request_id"]),
            ).fetchone()
            if existing is not None:
                if existing["intent_digest"] != digest:
                    raise RpcError("conflict", "request_id was already used for another purchase")
                return existing
            if offer["retired_at"] is not None or offer["service_id"] not in self.services:
                # A retired offer, or one whose service is not registered
                # with this coordinator, looks like an unknown one.
                raise RpcError("not_found")
            source = conn.execute(
                "SELECT a.account_id, a.asset_code, a.kind, a.owner_ref, b.posted, b.held "
                "FROM accounts a JOIN balances b ON b.account_id = a.account_id "
                "WHERE a.account_id = ?",
                (intent["payer_account_id"],),
            ).fetchone()
            if (
                source is None
                or source["kind"] != KIND_AGENT
                or source["owner_ref"] != intent["account_id"]
            ):
                raise RpcError("not_found")
            if source["asset_code"] != intent["asset_code"]:
                raise RpcError("bad_request", "the paying wallet holds another asset")
            if intent["amount"] > source["posted"] - source["held"]:
                # Not authoritative (the hold re-checks), but avoids
                # reserving authority for a purchase that cannot be funded.
                raise RpcError("insufficient_funds")
            now = utc_now()
            conn.execute(
                "INSERT INTO purchase_requests (account_id, request_id, intent_digest, "
                "execution_id, token_id, payer_account_id, service_id, offer_id, "
                "request_ref, asset_code, amount, beneficiary_account_id, fulfillment_id, "
                "state, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'reserving',?,?)",
                (
                    intent["account_id"], intent["request_id"], digest,
                    intent["execution_id"], buyer.token_id, intent["payer_account_id"],
                    intent["service_id"], intent["offer_id"], intent["request_ref"],
                    intent["asset_code"], intent["amount"],
                    intent["beneficiary_account_id"], fulfillment_id(intent), now, now,
                ),
            )
            return conn.execute(
                "SELECT * FROM purchase_requests WHERE account_id = ? AND request_id = ?",
                (intent["account_id"], intent["request_id"]),
            ).fetchone()

    # -- Auth steps --------------------------------------------------------------

    async def _ask(self, verb: str, row: sqlite3.Row, **extra: Any) -> dict[str, Any] | None:
        """One Auth step. None means the outcome is unknown: nothing may be
        released or charged on it."""
        try:
            result = await self.authority.purchase_call(verb, intent=self._intent(row), **extra)
        except RpcError as exc:
            log.warning("purchase %s: %s unresolved (%s); state kept",
                        row["request_id"], verb, exc.code)
            return None
        if not isinstance(result, dict) or result.get("outcome") not in AUTH_OUTCOMES:
            log.error("purchase %s: malformed %s answer; state kept", row["request_id"], verb)
            return None
        reservation_id = result.get("reservation_id")
        if (
            row["reservation_id"] is not None
            and reservation_id is not None
            and reservation_id != row["reservation_id"]
        ):
            log.critical("purchase %s: Auth answered %s for another reservation; state kept",
                         row["request_id"], verb)
            return None
        if result["outcome"] in ("conflict", "unknown"):
            log.critical("purchase %s: Auth answered %s to %s; state kept for review",
                         row["request_id"], result["outcome"], verb)
            return None
        return result

    async def _reserve(self, row: sqlite3.Row) -> bool:
        result = await self._ask("purchase_reserve", row, token_id=row["token_id"])
        if result is None:
            return False
        outcome = result["outcome"]
        if outcome == "reserved":
            reservation_id = result.get("reservation_id")
            if not isinstance(reservation_id, str) or not reservation_id:
                return False
            with transaction(self.store.db) as conn:
                if self._transition_in(conn, row, "reserving", "reserved",
                                       reservation_id=reservation_id):
                    return True
            current = self._row(row["account_id"], row["request_id"])
            if (
                current["state"] in ("cancelled", "denied")
                and current["hold_id"] is None
                and current["reservation_id"] is None
            ):
                # Defence in depth, as for transfers: never leave Auth with
                # a reservation for a request already released here.
                result = await self._ask("purchase_cancel", current,
                                         reason="released_without_hold")
                if result is None or result["outcome"] not in ("cancelled", "denied"):
                    log.critical("purchase %s: orphaned reservation not confirmed released",
                                 row["request_id"])
            return True
        if outcome == "denied":
            return self._transition(row, "reserving", "denied",
                                    reason=result.get("reason") or "denied")
        if outcome == "cancelled":
            return self._transition(row, "reserving", "cancelling",
                                    reason=result.get("reason") or "cancelled")
        log.critical("purchase %s: Auth reports %s before any hold; state kept",
                     row["request_id"], outcome)
        return False

    def _place_hold(self, row: sqlite3.Row) -> bool:
        caller = TrustedCaller(row["account_id"])
        refs = {"purchase_request": row["request_id"], "offer": row["offer_id"]}
        try:
            with transaction(self.store.db) as conn:
                current = conn.execute(
                    "SELECT * FROM purchase_requests WHERE account_id = ? AND request_id = ?",
                    (row["account_id"], row["request_id"]),
                ).fetchone()
                if current["state"] != "reserved":
                    return True
                receipt = self.store._run_in(conn, caller, *self.store._hold_plan(
                    caller, _op_request_id(row["request_id"], "hold"),
                    from_account_id=row["payer_account_id"],
                    payee_account_id=row["beneficiary_account_id"],
                    amount=row["amount"], category=PURCHASE_CATEGORY, refs=refs,
                ))
                if not self._transition_in(conn, current, "reserved", "held",
                                           hold_id=receipt["hold_id"]):
                    raise LedgerInvariantError("purchase changed while placing its hold")
            return True
        except FINAL_HOLD_REFUSALS as exc:
            return self._transition(row, "reserved", "cancelling", reason=exc.code)

    async def _claim(self, row: sqlite3.Row) -> bool:
        result = await self._ask("purchase_claim", row)
        if result is None:
            return False
        outcome = result["outcome"]
        if outcome in ("claimed", "completed", "released"):
            return self._transition(row, "held", "claimed")
        if outcome == "denied":
            return self._release(row, "held", "denied", reason=result.get("reason") or "denied")
        if outcome == "cancelled":
            return self._transition(row, "held", "cancelling",
                                    reason=result.get("reason") or "cancelled")
        log.critical("purchase %s: Auth answered %s to a claim; state kept",
                     row["request_id"], outcome)
        return False

    async def _cancel(self, row: sqlite3.Row) -> bool:
        result = await self._ask("purchase_cancel", row, reason=row["reason"] or "cancelled")
        if result is None:
            return False
        outcome = result["outcome"]
        if outcome == "cancelled":
            return self._release(row, "cancelling", "cancelled",
                                 reason=row["reason"] or "cancelled")
        if outcome == "denied":
            return self._release(row, "cancelling", "denied",
                                 reason=result.get("reason") or "denied")
        if outcome in ("claimed", "completed", "released"):
            if row["hold_id"] is None:
                log.critical("purchase %s: Auth reports a claim but no hold exists",
                             row["request_id"])
                return False
            # Already authorized: fulfillment decides, not the cancellation.
            return self._transition(row, "cancelling", "claimed")
        log.critical("purchase %s: Auth answered %s to a cancellation; state kept",
                     row["request_id"], outcome)
        return False

    # -- funds -------------------------------------------------------------------

    def _void_in(self, conn: sqlite3.Connection, current: sqlite3.Row) -> str | None:
        """Void the purchase's hold if open (idempotent). Returns the void
        operation id, or None if there is no hold."""
        if current["hold_id"] is None:
            return None
        hold = conn.execute(
            "SELECT status, closed_by_operation_id FROM holds WHERE hold_id = ?",
            (current["hold_id"],),
        ).fetchone()
        if hold is None or hold["status"] == "captured":
            raise LedgerInvariantError("purchase hold missing or already captured")
        if hold["status"] == "voided":
            return hold["closed_by_operation_id"]
        caller = TrustedCaller(current["account_id"])
        receipt = self.store._run_in(conn, caller, *self.store._void_plan(
            caller, _op_request_id(current["request_id"], "void"),
            hold_id=current["hold_id"],
            refs={"purchase_request": current["request_id"], "offer": current["offer_id"]},
        ))
        return receipt["operation_id"]

    def _release(self, row: sqlite3.Row, expected: str, final: str, *, reason: str) -> bool:
        """Before the claim: void the hold (if any) and make the record final,
        in one transaction, after Auth durably answered denied/cancelled."""
        with transaction(self.store.db) as conn:
            current = conn.execute(
                "SELECT * FROM purchase_requests WHERE account_id = ? AND request_id = ?",
                (row["account_id"], row["request_id"]),
            ).fetchone()
            if current["state"] != expected:
                return True
            cols: dict[str, Any] = {"reason": reason}
            void_id = self._void_in(conn, current)
            if void_id is not None:
                cols["void_operation_id"] = void_id
            if not self._transition_in(conn, current, expected, final, **cols):
                raise LedgerInvariantError("purchase changed while releasing its hold")
        return True

    async def _fulfill(self, row: sqlite3.Row) -> bool:
        """Ask the service (idempotent per fulfillment reference) and apply a
        CONFIRMED outcome only, and only if the answer is well formed and
        names exactly this purchase's fulfillment and order. Anything else
        (unknown, in progress, malformed, uncorrelated) leaves the hold
        untouched: nothing is charged and nothing is released."""
        service = self.services.get(row["service_id"])
        if service is None:
            log.error("purchase %s: service %s not registered; held for review",
                      row["request_id"], row["service_id"])
            return False
        bound = self._bound_order(row)
        if bound is None:
            return False
        order, digest = bound
        fid = order["fulfillment_id"]
        try:
            # A copy: what the service does with it cannot change what the
            # answer is checked against.
            answer = await service.fulfill(dict(order))
        except RpcError as exc:
            log.warning("purchase %s: fulfillment outcome unknown (%s); hold kept",
                        row["request_id"], exc.code)
            return False
        outcome = answer.get("outcome") if isinstance(answer, dict) else None
        keys = _FULFILL_ANSWER_KEYS.get(outcome) if isinstance(outcome, str) else None
        if keys is None:
            log.critical("purchase %s: service answered %r; state kept for review",
                         row["request_id"], outcome if isinstance(outcome, str) else None)
            return False
        if not self._correlated(answer, keys, fid, digest):
            log.critical("purchase %s: fulfillment answer malformed or for another "
                         "fulfillment; state kept for review", row["request_id"])
            return False
        if outcome == "succeeded":
            result_ref = answer["result_ref"]
            if not isinstance(result_ref, str) or not ID_RE.fullmatch(result_ref):
                log.critical("purchase %s: success without a valid result reference; kept",
                             row["request_id"])
                return False
            return self._settle(row, fid, result_ref)
        if outcome == "failed":
            reason = answer["reason"]
            if not isinstance(reason, str) or not _REASON_RE.fullmatch(reason):
                log.critical("purchase %s: failure without a valid reason; kept",
                             row["request_id"])
                return False
            return self._fail(row, fid, reason)
        return False  # in_progress: the outcome is not known yet

    def _settle(self, row: sqlite3.Row, fid: str, result_ref: str) -> bool:
        """Capture the whole hold and record the result reference, in one
        transaction, after the service durably confirmed success for
        fulfillment `fid` (checked again against the record here)."""
        caller = TrustedCaller(row["account_id"])
        refs = {
            "purchase_request": row["request_id"], "offer": row["offer_id"],
            "fulfillment": fid, "result": result_ref,
        }
        try:
            with transaction(self.store.db) as conn:
                current = conn.execute(
                    "SELECT * FROM purchase_requests WHERE account_id = ? AND request_id = ?",
                    (row["account_id"], row["request_id"]),
                ).fetchone()
                if current["state"] != "claimed":
                    return True
                if current["fulfillment_id"] != fid:
                    log.critical("purchase %s: success is for another fulfillment; kept",
                                 row["request_id"])
                    return False
                receipt = self.store._run_in(conn, caller, *self.store._capture_plan(
                    caller, _op_request_id(row["request_id"], "capture"),
                    hold_id=current["hold_id"], amount=current["amount"], refs=refs,
                ))
                if not self._transition_in(conn, current, "claimed", "completed",
                                           capture_operation_id=receipt["operation_id"],
                                           result_ref=result_ref):
                    raise LedgerInvariantError("purchase changed while capturing")
            return True
        except BalanceError:
            log.critical("purchase %s: fulfilled but not capturable; kept for review",
                         row["request_id"], exc_info=True)
            return False

    def _fail(self, row: sqlite3.Row, fid: str, reason: str) -> bool:
        """Void the hold and make the record `failed`, in one transaction,
        after the service durably confirmed it did not fulfill `fid`
        (checked again against the record here)."""
        with transaction(self.store.db) as conn:
            current = conn.execute(
                "SELECT * FROM purchase_requests WHERE account_id = ? AND request_id = ?",
                (row["account_id"], row["request_id"]),
            ).fetchone()
            if current["state"] != "claimed":
                return True
            if current["fulfillment_id"] != fid:
                log.critical("purchase %s: failure is for another fulfillment; kept",
                             row["request_id"])
                return False
            void_id = self._void_in(conn, current)
            if not self._transition_in(conn, current, "claimed", "failed",
                                       reason=reason, void_operation_id=void_id):
                raise LedgerInvariantError("purchase changed while releasing its hold")
        return True

    async def _finalize(self, row: sqlite3.Row) -> bool:
        if row["state"] == "completed":
            result = await self._ask("purchase_complete", row,
                                     operation_id=row["capture_operation_id"])
            expected = "completed"
        else:
            result = await self._ask("purchase_release", row,
                                     operation_id=row["void_operation_id"],
                                     reason=row["reason"])
            expected = "released"
        if result is None:
            return False
        if result["outcome"] != expected:
            log.critical("purchase %s: Auth answered %s to finalization; kept for review",
                         row["request_id"], result["outcome"])
            return False
        with transaction(self.store.db) as conn:
            conn.execute(
                "UPDATE purchase_requests SET auth_finalized = 1, updated_at = ? "
                "WHERE account_id = ? AND request_id = ? AND state = ? AND auth_finalized = 0",
                (utc_now(), row["account_id"], row["request_id"], row["state"]),
            )
        return True

    async def _drive(self, account_id: str, request_id: str) -> sqlite3.Row:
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
                progressed = await self._fulfill(row)
            elif state == "cancelling":
                progressed = await self._cancel(row)
            elif state in ("completed", "failed") and not row["auth_finalized"]:
                progressed = await self._finalize(row)
            else:
                break
            if not progressed:
                break
        return self._row(account_id, request_id)

    # -- views and operations ------------------------------------------------------

    def _view(self, row: sqlite3.Row) -> dict[str, Any]:
        """What the paying account sees. Exact integers; no token,
        execution, reservation, grant, digest or fulfillment reference."""
        return {
            "request_id": row["request_id"],
            "state": row["state"],
            "final": row["state"] in PURCHASE_TERMINAL_STATES,
            "charged": row["state"] == "completed",
            "payer_account_id": row["payer_account_id"],
            "service_id": row["service_id"],
            "offer_id": row["offer_id"],
            "request_ref": row["request_ref"],
            "beneficiary_account_id": row["beneficiary_account_id"],
            "asset_code": row["asset_code"],
            "precision": self.store._asset(self.store.db, row["asset_code"])["precision"],
            "amount": row["amount"],
            "reason": row["reason"],
            "hold_id": row["hold_id"],
            "operation_id": row["capture_operation_id"],
            "void_operation_id": row["void_operation_id"],
            "result_ref": row["result_ref"],
        }

    async def submit(
        self, buyer: VerifiedBuyer, *, request_id: object, from_account_id: object,
        offer_id: object, request_ref: object,
    ) -> dict[str, Any]:
        row = self._record_intent(
            buyer, request_id=request_id, from_account_id=from_account_id,
            offer_id=offer_id, request_ref=request_ref,
        )
        return self._view(await self._drive(row["account_id"], row["request_id"]))

    def status(self, buyer: VerifiedBuyer, request_id: object) -> dict[str, Any]:
        """Read-only and free."""
        if not isinstance(request_id, str) or not request_id:
            raise RpcError("bad_request", "request_id is required")
        row = self._row(buyer.account_id, request_id)
        if row is None:
            raise RpcError("not_found")
        return self._view(row)

    async def cancel(self, buyer: VerifiedBuyer, request_id: object) -> dict[str, Any]:
        """Cancel before the claim. After the claim, the service's outcome
        decides; the purchase is returned as it is."""
        if not isinstance(request_id, str) or not request_id:
            raise RpcError("bad_request", "request_id is required")
        for _ in range(3):
            row = self._row(buyer.account_id, request_id)
            if row is None:
                raise RpcError("not_found")
            if row["state"] not in ("reserving", "reserved", "held"):
                break
            with transaction(self.store.db) as conn:
                if self._transition_in(conn, row, row["state"], "cancelling",
                                       reason="cancelled_by_payer"):
                    break
        return self._view(await self._drive(buyer.account_id, request_id))

    async def result(self, buyer: VerifiedBuyer, request_id: object) -> dict[str, Any]:
        """The paid result, free of charge, any number of times, but only
        after settlement (`completed`). Before that: `not_settled`, and no
        content is fetched. The result is read from the service's durable
        store, so a lost response is recovered by asking again."""
        if not isinstance(request_id, str) or not request_id:
            raise RpcError("bad_request", "request_id is required")
        row = self._row(buyer.account_id, request_id)
        if row is None:
            raise RpcError("not_found")
        if row["state"] != "completed":
            raise RpcError("not_settled")
        service = self.services.get(row["service_id"])
        if service is None:
            raise RpcError("service_unavailable")
        bound = self._bound_order(row)
        if bound is None:
            raise RpcError("service_unavailable")
        order, digest = bound
        try:
            answer = await service.result(dict(order))
        except RpcError:
            raise RpcError("service_unavailable") from None
        if (
            not self._correlated(answer, _RESULT_ANSWER_KEYS,
                                 order["fulfillment_id"], digest)
            or answer["outcome"] != "succeeded"
            or answer["result_ref"] != row["result_ref"]
            or not isinstance(answer["content"], str)
        ):
            log.critical("purchase %s: service result does not match the settled "
                         "fulfillment and reference", request_id)
            raise RpcError("service_unavailable")
        return {
            "request_id": row["request_id"],
            "result_ref": row["result_ref"],
            "content": answer["content"],
        }

    async def reconcile(self, *, limit: int = 100) -> dict[str, int]:
        """Drive every unresolved purchase from durable state (after a
        restart, an outage or lost replies). Needs no token: Auth re-checks
        the stored reservation's own credential at the claim, so recovery
        never authorizes anew; the service answers from its own durable
        record, so recovery never re-runs work. Bounded and fair, with a
        durable rotating cursor, exactly as for transfers."""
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
                log.exception("purchase %s: reconciliation failed; state kept",
                              key["request_id"])
                summary["unresolved"] += 1
                continue
            done = row["state"] in PURCHASE_TERMINAL_STATES and (
                row["state"] not in ("completed", "failed") or row["auth_finalized"]
            )
            summary["resolved" if done else "unresolved"] += 1
        return summary

    def _next_batch(self, limit: int) -> list[sqlite3.Row]:
        unresolved = (
            "(state NOT IN ('completed', 'failed', 'cancelled', 'denied') "
            "OR (state IN ('completed', 'failed') AND auth_finalized = 0))"
        )
        columns = "SELECT created_at, account_id, request_id FROM purchase_requests"
        order = "ORDER BY created_at, account_id, request_id"
        with transaction(self.store.db) as conn:
            cursor = conn.execute(
                "SELECT created_at, account_id, request_id FROM purchase_reconcile_cursor "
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
                    keys += conn.execute(
                        f"{columns} WHERE {unresolved} "
                        f"AND (created_at, account_id, request_id) <= (?, ?, ?) {order} LIMIT ?",
                        (*position, limit - len(keys)),
                    ).fetchall()
            if keys:
                last = keys[-1]
                conn.execute(
                    "INSERT INTO purchase_reconcile_cursor "
                    "(singleton, created_at, account_id, request_id, updated_at) "
                    "VALUES (1, ?, ?, ?, ?) ON CONFLICT(singleton) DO UPDATE SET "
                    "created_at = excluded.created_at, account_id = excluded.account_id, "
                    "request_id = excluded.request_id, updated_at = excluded.updated_at",
                    (last["created_at"], last["account_id"], last["request_id"], utc_now()),
                )
        return keys

    def verify_purchases(self) -> dict[str, Any]:
        """Each purchase matches its offer and the ledger: a completed one has
        exactly one capture of exactly the price to the beneficiary, closing
        its hold; a failed one a voided hold; a cancelled or denied one a
        voided hold or none; an in-flight one an open hold of exactly the
        price, or none yet. Read-only; complements BalanceStore.verify()."""
        problems: list[str] = []
        with transaction(self.store.db, immediate=False) as conn:
            rows = conn.execute("SELECT * FROM purchase_requests").fetchall()
            for row in rows:
                label = f"purchase {row['account_id']}/{row['request_id']}"
                offer = conn.execute(
                    "SELECT * FROM purchase_offers WHERE offer_id = ?", (row["offer_id"],)
                ).fetchone()
                if offer is None or (
                    offer["service_id"], offer["asset_code"], offer["price"],
                    offer["beneficiary_account_id"],
                ) != (
                    row["service_id"], row["asset_code"], row["amount"],
                    row["beneficiary_account_id"],
                ):
                    problems.append(f"{label}: does not match its offer")
                    continue
                if row["fulfillment_id"] != fulfillment_id(self._intent(row)):
                    problems.append(f"{label}: fulfillment reference not bound to the intent")
                hold = None
                if row["hold_id"] is not None:
                    hold = conn.execute(
                        "SELECT * FROM holds WHERE hold_id = ?", (row["hold_id"],)
                    ).fetchone()
                    if hold is None or (
                        hold["account_id"], hold["payee_account_id"], hold["amount"],
                        hold["asset_code"], hold["initiator"],
                    ) != (
                        row["payer_account_id"], row["beneficiary_account_id"], row["amount"],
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
                        or op["category"] != PURCHASE_CATEGORY
                        or op["amount"] != row["amount"] or op["hold_id"] != row["hold_id"]
                        or hold["status"] != "captured"
                        or hold["closed_by_operation_id"] != op["operation_id"]
                    ):
                        problems.append(f"{label}: capture does not match")
                elif state in ("failed", "cancelled", "denied"):
                    if state == "failed" and hold is None:
                        problems.append(f"{label}: failed purchase without a hold")
                    elif hold is not None and (
                        hold["status"] != "voided"
                        or hold["closed_by_operation_id"] != row["void_operation_id"]
                    ):
                        problems.append(f"{label}: released purchase still holds funds")
                elif hold is not None and hold["status"] != "open":
                    problems.append(f"{label}: in-flight purchase hold is {hold['status']}")
        return {"ok": not problems, "problems": problems, "purchases": len(rows)}

    # -- RPC handlers ------------------------------------------------------------

    @staticmethod
    def _check_args(args: dict[str, Any], *names: str) -> None:
        unexpected = set(args) - _COMMON_ARGS - set(names)
        if unexpected:
            # Identity comes from the token; price, asset, beneficiary and
            # service come from the offer. Nothing else is accepted.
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
            log.exception("balance purchase failed")
            raise RpcError("balance_unavailable") from None

    async def purchase_submit(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, *_SUBMIT_ARGS)
        buyer = await self.verify(args.get("token"), args.get("source_ip"))
        return await self._guard(self.submit(buyer, **{k: args.get(k) for k in _SUBMIT_ARGS}))

    async def purchase_status(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        buyer = await self.verify(args.get("token"), args.get("source_ip"))

        async def read() -> dict[str, Any]:
            return self.status(buyer, args.get("request_id"))
        return await self._guard(read())

    async def purchase_cancel(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        buyer = await self.verify(args.get("token"), args.get("source_ip"))
        return await self._guard(self.cancel(buyer, args.get("request_id")))

    async def purchase_result(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        buyer = await self.verify(args.get("token"), args.get("source_ip"))
        return await self._guard(self.result(buyer, args.get("request_id")))


def build_purchase_server(
    purchases: BalancePurchases,
    socket_path: str | Path,
    *,
    caller_roles: Iterable[Role],
) -> RpcServer:
    """A unix-socket server for the four purchase verbs, reachable only from
    the explicitly named internal caller role(s), with the same rules as the
    read and transfer servers. Nothing starts this server."""
    uids = check_caller_roles(purchases.config, caller_roles, interface="purchase")
    handlers = {
        "purchase_submit": purchases.purchase_submit,
        "purchase_status": purchases.purchase_status,
        "purchase_cancel": purchases.purchase_cancel,
        "purchase_result": purchases.purchase_result,
    }
    policy = UidPolicy(verb_uids={verb: set(uids) for verb in PURCHASE_VERBS})
    return RpcServer(socket_path, handlers=handlers, policy=policy)
