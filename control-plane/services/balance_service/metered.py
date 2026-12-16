"""Balance & Transactions: metered activity settlement (opt-in).

What this is
------------
A reusable protocol for paid resource consumption (inference and other
metered work) charged at the VERIFIED COST ACTUALLY INCURRED, up to an
authorized maximum, whether the requested action succeeded or failed.
Opt-in, internal (unix socket, explicitly named caller roles), off by
default, started by nothing in this repository. Not a second ledger: money
moves only through the existing hold, partial capture and void operations.

How it differs from fixed-price purchases (purchases.py)
--------------------------------------------------------
A purchase is priced on success: success captures the price, a confirmed
failure voids it. Here the action outcome is NOT cost evidence. Only the
trusted metering service's usage evidence decides the charge:

* not dispatched (definitive): the work never ran -> zero, the hold is voided;
* dispatched, cost unknown (running, timeout, lost reply, no telemetry,
  malformed or uncorrelated answer): nothing changes; the hold stays;
* final verified cost C (exact integer subunits; zero allowed): the agent is
  charged min(C, max) by ONE partial capture that releases the rest of the
  hold in the same operation; C == 0 voids the hold;
* C > max (overrun): the agent is charged exactly the held maximum, and the
  unfunded difference C - max is recorded IN FULL as a durable system-side
  incident (`metered_incidents`), never as agent debt, credit, issuance or
  any other posting. The service's metered gate closes until an owner
  resolves the incident;
* ambiguous or conflicting evidence: kept visible as an incident; never
  silently applied, discarded or overwritten.

Who decides what
----------------
* Account & Authority: identity, permission and limits. A `balance_metered`
  token names the account and execution; a metered grant for this asset and
  service, with an exact lifetime subunit limit, must have room for the
  authorized MAXIMUM. Read, transfer and purchase tokens or grants never
  authorize metered work, nor does the legacy USD reservation path.
* This store: funds. The paying wallet must be the account's own agent
  wallet with the maximum available; the maximum is held before dispatch.
* The trusted metering service: dispatch and cost evidence. Quote, maximum,
  service, asset and beneficiary come from the quote (`metered_quotes`,
  registered by an explicit setup caller for that service), never from the
  payer, who names only the quote, its wallet, a request reference and an id.

Protocol (durable on each side; no network wait inside a SQLite transaction)
----------------------------------------------------------------------------
1. Record the intent (`reserving`), bound to the full intent digest.
2. Auth `metered_reserve`: authority for the maximum, before any hold.
3. Hold the maximum for the beneficiary (`held`).
4. Auth `metered_claim`: the single-use ordering point, BEFORE dispatch. A
   freeze, revocation or denial committed before it means no dispatch.
5. In ONE transaction: the gate check (no open incident for the service)
   and `claimed -> dispatching`; only then is `dispatch` called, once. A
   closed gate settles the request as not dispatched (zero) instead. Later
   attempts only ask `status`, never dispatch again.
6. Settle on the service's correlated evidence (above), in two steps:
   a. evidence first: verified overrun evidence (the `overrun` incident with
      the verified cost, the PROPOSED charge and the unfunded difference)
      and any additional or conflicting statements are committed, with their
      outbox events, and the service's gate is closed, BEFORE money moves;
   b. then, in one transaction, the capture (or void), the COMMITTED charge
      on the overrun incident and `dispatching -> settled`.
   If (b) fails, (a) stays: the incident is kept, the gate stays closed, the
   hold stays, and `reconcile()` retries (b) from the persisted evidence
   without asking the service again. Settlement is bound to the first
   persisted overrun evidence; anything that later disagrees is recorded as
   conflicting evidence, never applied.
7. Auth `metered_settle`: the charge stays counted; the rest is released.

Evidence is identified by its content (the statement bound to its dispatch,
`evidence_digest`): identical evidence is recorded once; a new statement is
`additional_evidence`; another final statement, or changed content under a
statement id already seen, is `conflicting_evidence`. Nothing is suppressed
and nothing is charged twice: one capture request id per activity, at most
one overrun incident per activity, and settlement only from `dispatching`.

Incidents are recorded through the store's transactional outbox
(`balance.metered_incident_opened` / `_resolved`, metered_events.py) and
delivered to the Trusted Log by the existing opt-in relay; their payloads
carry evidence digests only, never raw evidence.

`reconcile()` drives unresolved requests from durable state (bounded, fair,
durable cursor). `review_evidence()` re-reads the evidence of settled
requests and records late, additional or conflicting evidence as incidents,
without touching the ledger.
"""

from __future__ import annotations

import hashlib
import json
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
    BALANCE_METERED_CAPABILITY,
    BALANCE_METERED_FLAG,
    BALANCE_SECTION,
    Config,
    ConfigError,
    Role,
    balance_account_metered_enabled,
)
from common.dbutil import transaction, utc_now
from common.metered_intent import (
    InvalidMeteredIntent,
    answer_digest,
    check_statement,
    check_statements,
    dispatch_digest,
    dispatch_id,
    evidence_digest,
    metered_digest,
    normalize_metered_intent,
)
from common.purchase_intent import SERVICE_ID_RE
from common.sockrpc import CallContext, RpcError, RpcServer, UidPolicy

from .account_reads import check_caller_roles
from .amounts import check_amount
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
from .metered_events import enqueue_incident_opened, enqueue_incident_resolved
from .metered_schema import METERED_TERMINAL_STATES
from .store import (
    CAP_CORRECT,
    CAP_SETUP,
    CAP_SYSTEM,
    ID_RE,
    KIND_AGENT,
    KIND_SYSTEM,
    BalanceStore,
    TrustedCaller,
    _check_asset_code,
    _check_id,
    _require,
)

log = logging.getLogger(__name__)

#: Verbs of the metered interface. Nothing else is reachable through it.
METERED_VERBS = ("metered_submit", "metered_status", "metered_cancel", "metered_receipt")

USABLE_STATES = frozenset({"ACTIVE", "THROTTLED"})

#: Category of the hold, capture and void operations of metered activity.
#: Distinct from "transfer" and "purchase".
METERED_CATEGORY = "metered"

AUTH_OUTCOMES = frozenset({
    "reserved", "claimed", "settled", "cancelled", "denied", "conflict", "unknown",
})

FINAL_HOLD_REFUSALS = (
    InsufficientFunds, NotAuthorized, NotFound, InvalidRequest, IdempotencyConflict,
)

_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
_COMMON_ARGS = frozenset({"token", "source_ip"})
_SUBMIT_ARGS = ("request_id", "from_account_id", "quote_id", "request_ref")

#: Every service answer names the dispatch it is about.
_CORRELATION_KEYS = frozenset({"outcome", "dispatch_id", "dispatch_digest"})
_ANSWER_KEYS = {
    "not_dispatched": _CORRELATION_KEYS | {"reason"},
    "running": _CORRELATION_KEYS,
    "final": _CORRELATION_KEYS | {"statements"},
}
#: Bound on how much of an answer is kept as incident detail.
_DETAIL_MAX = 4096


class MeteringService(Protocol):
    """What the coordinator needs from a trusted metering service (see
    services/synthetic_service/metering.py for the contract). Both calls
    raise RpcError when the outcome is unknown. Every answer about a
    recorded dispatch carries its `dispatch_id` and `dispatch_digest`."""

    service_id: str

    async def dispatch(self, d: dict[str, Any]) -> dict[str, Any]: ...

    async def status(self, d: dict[str, Any]) -> dict[str, Any]: ...


def check_account_metered_config(config: Config, *, process_uid: int | None = None) -> int:
    """Return the Balance uid, or raise ConfigError (fail closed)."""
    section = config.section(BALANCE_SECTION)
    flag = section.get(BALANCE_METERED_FLAG, False)
    if type(flag) is not bool:
        raise ConfigError(f"{BALANCE_SECTION}.{BALANCE_METERED_FLAG} must be true or false")
    if not flag:
        raise ConfigError(
            "Balance metered settlement is not enabled "
            f"({BALANCE_SECTION}.{BALANCE_METERED_FLAG} is not true)"
        )
    if not config.has_role(Role.BALANCE):
        raise ConfigError(
            "Balance metered settlement needs service_users.balance; "
            "no Balance service identity is configured"
        )
    if not balance_account_metered_enabled(config):
        raise ConfigError("Balance metered settlement is not enabled")
    uid = config.uid(Role.BALANCE)
    others = sorted(r.value for r in config.roles_of_uid(uid) if r is not Role.BALANCE)
    if config.is_production:
        if others:
            raise ConfigError(
                f"Refusing Balance metered settlement in production: the Balance uid {uid} "
                f"is shared with {', '.join(others)}"
            )
        running_as = os.geteuid() if process_uid is None else process_uid
        if running_as != uid:
            raise ConfigError(
                "Refusing Balance metered settlement in production: this process does "
                "not run as the configured Balance user"
            )
    elif others:
        log.warning(
            "DEVELOPMENT MODE: the Balance process shares uid %s with %s; "
            "service isolation is NOT enforced.", uid, ", ".join(others),
        )
    return uid


# --------------------------------------------------------------------------
# Quotes (service-side configuration) and incidents (owner reconciliation)
# --------------------------------------------------------------------------


def define_quote(
    store: BalanceStore,
    caller: TrustedCaller,
    quote_id: str,
    *,
    service_id: str,
    asset_code: str,
    max_cost: int,
    beneficiary_account_id: str,
) -> dict[str, Any]:
    """Register one immutable quote of a trusted metering service (`setup`
    capability): the authorized maximum cost per activity, the asset and
    the beneficiary, a `system` wallet of that asset owned by the service.
    Idempotent for identical values; different values are refused (a new
    maximum is a new quote id). Moves no money; writes no event."""
    store._require_writable()
    _require(caller, CAP_SETUP)
    quote_id = _check_id(quote_id, "quote_id")
    if not isinstance(service_id, str) or not SERVICE_ID_RE.fullmatch(service_id):
        raise InvalidRequest("service_id is malformed")
    asset_code = _check_asset_code(asset_code)
    max_cost = check_amount(max_cost, name="max_cost")
    beneficiary_account_id = _check_id(beneficiary_account_id, "beneficiary_account_id")
    with transaction(store.db) as conn:
        existing = conn.execute(
            "SELECT * FROM metered_quotes WHERE quote_id = ?", (quote_id,)
        ).fetchone()
        values = (service_id, asset_code, max_cost, beneficiary_account_id)
        if existing is not None:
            if (existing["service_id"], existing["asset_code"], existing["max_cost"],
                    existing["beneficiary_account_id"]) != values:
                raise SetupConflict(f"quote {quote_id} exists with other values")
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
            "INSERT INTO metered_quotes (quote_id, service_id, asset_code, max_cost, "
            "beneficiary_account_id, created_at, created_by) VALUES (?,?,?,?,?,?,?)",
            (quote_id, *values, utc_now(), caller.acting),
        )
        row = conn.execute(
            "SELECT * FROM metered_quotes WHERE quote_id = ?", (quote_id,)
        ).fetchone()
        return {**dict(row), "created": True}


def retire_quote(store: BalanceStore, caller: TrustedCaller, quote_id: str) -> bool:
    """Stop new activity under a quote (`setup` capability). Activity
    already recorded under it continues. Final; False if already retired."""
    store._require_writable()
    _require(caller, CAP_SETUP)
    quote_id = _check_id(quote_id, "quote_id")
    with transaction(store.db) as conn:
        row = conn.execute(
            "SELECT retired_at FROM metered_quotes WHERE quote_id = ?", (quote_id,)
        ).fetchone()
        if row is None:
            raise NotFound(f"unknown quote {quote_id}")
        if row["retired_at"] is not None:
            return False
        conn.execute(
            "UPDATE metered_quotes SET retired_at = ? WHERE quote_id = ?",
            (utc_now(), quote_id),
        )
        return True


def list_incidents(
    store: BalanceStore, caller: TrustedCaller, *, service_id: str | None = None,
    state: str | None = "open",
) -> list[dict[str, Any]]:
    """System-side metered incidents for owner reconciliation (`correct` or
    `system` capability). Never exposed through the payer interface."""
    if not isinstance(caller, TrustedCaller) or not (
        caller.can(CAP_CORRECT) or caller.can(CAP_SYSTEM)
    ):
        raise NotAuthorized("caller may not read metered incidents")
    clauses, params = [], []
    if service_id is not None:
        clauses.append("service_id = ?")
        params.append(service_id)
    if state is not None:
        clauses.append("state = ?")
        params.append(state)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return [dict(r) for r in store.db.execute(
        f"SELECT * FROM metered_incidents {where} ORDER BY created_at, incident_id", params,
    )]


def resolve_incident(
    store: BalanceStore, caller: TrustedCaller, incident_id: str, *, resolution: str,
) -> bool:
    """Explicit owner resolution of one incident (`correct` capability):
    `open` -> `resolved`, once, with a short resolution code. It records the
    owner's decision only: it posts nothing, changes no charge and does not
    touch the evidence. Any real remedy (for example a referenced
    compensation, or provider-side follow-up) is a separate, explicit act.
    When the last open incident of a service is resolved, its metered gate
    opens again. False if already resolved.

    An overrun whose charge has not committed yet (its settlement failed
    and awaits `reconcile()`) cannot be resolved: the gate stays closed
    until the activity is actually settled. The resolution is written to the
    outbox (`balance.metered_incident_resolved`) in the same transaction."""
    store._require_writable()
    _require(caller, CAP_CORRECT)
    incident_id = _check_id(incident_id, "incident_id")
    if not isinstance(resolution, str) or not _REASON_RE.fullmatch(resolution):
        raise InvalidRequest("resolution must be a short lowercase code")
    with transaction(store.db) as conn:
        row = conn.execute(
            "SELECT * FROM metered_incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone()
        if row is None:
            raise NotFound(f"unknown incident {incident_id}")
        if row["state"] != "open":
            return False
        if row["kind"] == "overrun" and row["charge_operation_id"] is None:
            raise InvalidRequest(
                "the overrun's settlement has not committed; it stays open until reconciled"
            )
        cursor = conn.execute(
            "UPDATE metered_incidents SET state = 'resolved', resolved_at = ?, "
            "resolved_by = ?, resolution = ? WHERE incident_id = ? AND state = 'open'",
            (utc_now(), caller.acting, resolution, incident_id),
        )
        if cursor.rowcount != 1:
            raise LedgerInvariantError("metered incident changed while resolving it")
        enqueue_incident_resolved(conn, conn.execute(
            "SELECT * FROM metered_incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone())
        return True


def gate_open(store: BalanceStore, service_id: str) -> bool:
    """True if no incident of this service is open (see BalanceMetered)."""
    return _gate_open_in(store.db, service_id)


def _gate_open_in(conn: sqlite3.Connection, service_id: str) -> bool:
    return conn.execute(
        "SELECT 1 FROM metered_incidents WHERE service_id = ? AND state = 'open' LIMIT 1",
        (service_id,),
    ).fetchone() is None


# --------------------------------------------------------------------------
# Coordinator
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedPayer:
    """Identity established by Auth introspection of a `balance_metered`
    token. The token itself is never stored."""

    account_id: str
    execution_id: str
    token_id: str


def _op_request_id(request_id: str, step: str) -> str:
    """Request id of an activity's own hold, capture or void: its own
    namespace (`metered:`), distinct from `transfer:` and `purchase:`; `:`
    cannot occur in a request id, so none can collide."""
    return f"metered:{request_id}:{step}"


def _detail(answer: Any) -> str:
    try:
        text = json.dumps(answer, sort_keys=True, separators=(",", ":"))
    except (TypeError, ValueError):
        text = repr(answer)
    return text[:_DETAIL_MAX]


class BalanceMetered:
    """The metered activity coordinator. Build only through explicit
    configuration, on a WRITABLE store, with the trusted metering services
    registered explicitly."""

    MAX_STEPS = 16

    def __init__(
        self,
        store: BalanceStore,
        config: Config,
        *,
        services: Mapping[str, MeteringService],
        authority: Any | None = None,
        process_uid: int | None = None,
    ) -> None:
        self.balance_uid = check_account_metered_config(config, process_uid=process_uid)
        if getattr(store, "read_only", True):
            raise ConfigError("Balance metered settlement needs a writable store connection")
        checked: dict[str, MeteringService] = {}
        for service_id, service in dict(services).items():
            if (
                not isinstance(service_id, str)
                or not SERVICE_ID_RE.fullmatch(service_id)
                or getattr(service, "service_id", None) != service_id
            ):
                raise ConfigError(f"metering service {service_id!r} is misregistered")
            checked[service_id] = service
        self.config = config
        self.store = store
        self.services = checked
        #: Anything with AuthClient.introspect and AuthClient.metered_call.
        self.authority = authority or AuthClient(config.paths.auth_socket)
        #: Dispatch ids this coordinator is dispatching right now. Within
        #: this process, a concurrent drive does not ask `status` meanwhile
        #: (which would tombstone an id whose dispatch is still in flight).
        #: Across processes the service's tombstone keeps this safe anyway.
        self._inflight: set[str] = set()

    # -- identity --------------------------------------------------------------

    def _require_enabled(self) -> None:
        if not balance_account_metered_enabled(self.config):
            raise RpcError("denied")

    async def verify(self, token: object, source_ip: object) -> VerifiedPayer:
        self._require_enabled()
        if not isinstance(token, str) or not token:
            raise RpcError("unauthorized")
        if source_ip is not None and not isinstance(source_ip, str):
            raise RpcError("bad_request", "source_ip must be a string")
        result = await self.authority.introspect(
            token, capability=BALANCE_METERED_CAPABILITY, source_ip=source_ip,
        )
        if not result.valid:
            if result.reason == "auth_unavailable":
                raise RpcError("auth_unavailable")
            raise RpcError("unauthorized")
        if (
            result.capability != BALANCE_METERED_CAPABILITY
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
        return VerifiedPayer(*ids)

    # -- durable records ---------------------------------------------------------

    def _row(self, account_id: str, request_id: str) -> sqlite3.Row | None:
        return self.store.db.execute(
            "SELECT * FROM metered_requests WHERE account_id = ? AND request_id = ?",
            (account_id, request_id),
        ).fetchone()

    @staticmethod
    def _current(conn: sqlite3.Connection, row: sqlite3.Row) -> sqlite3.Row:
        return conn.execute(
            "SELECT * FROM metered_requests WHERE account_id = ? AND request_id = ?",
            (row["account_id"], row["request_id"]),
        ).fetchone()

    @staticmethod
    def _intent(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": row["account_id"],
            "execution_id": row["execution_id"],
            "request_id": row["request_id"],
            "payer_account_id": row["payer_account_id"],
            "service_id": row["service_id"],
            "quote_id": row["quote_id"],
            "request_ref": row["request_ref"],
            "asset_code": row["asset_code"],
            "max_amount": row["max_amount"],
            "beneficiary_account_id": row["beneficiary_account_id"],
        }

    @staticmethod
    def _dispatch(row: sqlite3.Row) -> dict[str, Any]:
        """What the service is asked to run (no payer identity)."""
        return {
            "dispatch_id": row["dispatch_id"],
            "service_id": row["service_id"],
            "quote_id": row["quote_id"],
            "request_ref": row["request_ref"],
            "asset_code": row["asset_code"],
            "max_amount": row["max_amount"],
            "beneficiary_account_id": row["beneficiary_account_id"],
        }

    def _bound_dispatch(self, row: sqlite3.Row) -> tuple[dict[str, Any], str] | None:
        """The dispatch request and its digest, only if the record's dispatch
        reference is the one derived from its own intent."""
        try:
            expected = dispatch_id(self._intent(row))
        except InvalidMeteredIntent:
            expected = None
        if expected is None or row["dispatch_id"] != expected:
            log.critical("metered %s: dispatch reference not bound to the intent; "
                         "held for review", row["request_id"])
            return None
        d = self._dispatch(row)
        return d, dispatch_digest(d)

    @staticmethod
    def _transition_in(
        conn: sqlite3.Connection, row: sqlite3.Row, expected: str, new: str, **cols: Any,
    ) -> bool:
        sets = {"state": new, "updated_at": utc_now(), **cols}
        cursor = conn.execute(
            f"UPDATE metered_requests SET {', '.join(f'{k} = ?' for k in sets)} "
            "WHERE account_id = ? AND request_id = ? AND state = ?",
            (*sets.values(), row["account_id"], row["request_id"], expected),
        )
        return cursor.rowcount == 1

    def _transition(self, row: sqlite3.Row, expected: str, new: str, **cols: Any) -> bool:
        with transaction(self.store.db) as conn:
            self._transition_in(conn, row, expected, new, **cols)
        return True

    def _record_intent(
        self, payer: VerifiedPayer, *, request_id: object, from_account_id: object,
        quote_id: object, request_ref: object,
    ) -> sqlite3.Row:
        """Insert the intent (`reserving`) or return the existing record of
        the same intent. Maximum, asset, service and beneficiary are copied
        from the quote. Refusals record nothing and may be retried."""
        if not isinstance(quote_id, str) or not ID_RE.fullmatch(quote_id):
            raise RpcError("bad_request", "quote_id is malformed")
        with transaction(self.store.db) as conn:
            quote = conn.execute(
                "SELECT * FROM metered_quotes WHERE quote_id = ?", (quote_id,)
            ).fetchone()
            if quote is None:
                raise RpcError("not_found")
            try:
                intent = normalize_metered_intent({
                    "account_id": payer.account_id,
                    "execution_id": payer.execution_id,
                    "request_id": request_id,
                    "payer_account_id": from_account_id,
                    "service_id": quote["service_id"],
                    "quote_id": quote["quote_id"],
                    "request_ref": request_ref,
                    "asset_code": quote["asset_code"],
                    "max_amount": quote["max_cost"],
                    "beneficiary_account_id": quote["beneficiary_account_id"],
                })
            except InvalidMeteredIntent as exc:
                raise RpcError("bad_request", str(exc)) from None
            digest = metered_digest(intent)
            existing = conn.execute(
                "SELECT * FROM metered_requests WHERE account_id = ? AND request_id = ?",
                (intent["account_id"], intent["request_id"]),
            ).fetchone()
            if existing is not None:
                if existing["intent_digest"] != digest:
                    raise RpcError("conflict", "request_id was already used for other activity")
                return existing
            if quote["retired_at"] is not None or quote["service_id"] not in self.services:
                raise RpcError("not_found")
            if not _gate_open_in(conn, quote["service_id"]):
                # New risky metered work stays blocked until an owner
                # resolves the service's open incident(s).
                raise RpcError("service_gated")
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
            if intent["max_amount"] > source["posted"] - source["held"]:
                raise RpcError("insufficient_funds")
            now = utc_now()
            conn.execute(
                "INSERT INTO metered_requests (account_id, request_id, intent_digest, "
                "execution_id, token_id, payer_account_id, service_id, quote_id, "
                "request_ref, asset_code, max_amount, beneficiary_account_id, dispatch_id, "
                "state, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'reserving',?,?)",
                (
                    intent["account_id"], intent["request_id"], digest,
                    intent["execution_id"], payer.token_id, intent["payer_account_id"],
                    intent["service_id"], intent["quote_id"], intent["request_ref"],
                    intent["asset_code"], intent["max_amount"],
                    intent["beneficiary_account_id"], dispatch_id(intent), now, now,
                ),
            )
            return conn.execute(
                "SELECT * FROM metered_requests WHERE account_id = ? AND request_id = ?",
                (intent["account_id"], intent["request_id"]),
            ).fetchone()

    # -- incidents ---------------------------------------------------------------

    @staticmethod
    def _insert_incident_in(
        conn: sqlite3.Connection, row: sqlite3.Row, kind: str, *, dedupe_key: str,
        evidence_ref: str, detail: Any, statement_id: str | None = None,
        digest: str | None = None, actual_cost: int | None = None,
        proposed_charge: int | None = None, unfunded_amount: int | None = None,
    ) -> tuple[str, bool]:
        """Record one incident once (deterministic id from its dedupe key),
        with its `balance.metered_incident_opened` outbox event in the same
        transaction. Returns (incident id, newly recorded)."""
        existing = conn.execute(
            "SELECT incident_id FROM metered_incidents WHERE dedupe_key = ?", (dedupe_key,)
        ).fetchone()
        if existing is not None:
            return existing["incident_id"], False
        incident_id = "inc_" + hashlib.sha256(dedupe_key.encode()).hexdigest()[:32]
        conn.execute(
            "INSERT INTO metered_incidents (incident_id, dedupe_key, kind, account_id, "
            "request_id, service_id, asset_code, dispatch_id, evidence_ref, statement_id, "
            "evidence_digest, max_amount, actual_cost, proposed_charge, unfunded_amount, "
            "detail, state, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'open',?)",
            (
                incident_id, dedupe_key, kind, row["account_id"], row["request_id"],
                row["service_id"], row["asset_code"], row["dispatch_id"], evidence_ref,
                statement_id, digest, row["max_amount"], actual_cost, proposed_charge,
                unfunded_amount, _detail(detail), utc_now(),
            ),
        )
        enqueue_incident_opened(conn, conn.execute(
            "SELECT * FROM metered_incidents WHERE incident_id = ?", (incident_id,)
        ).fetchone())
        return incident_id, True

    def _answer_incident_in(self, conn: sqlite3.Connection, row: sqlite3.Row, kind: str,
                            answer: Any) -> bool:
        """An incident about a whole answer (ambiguous, or conflicting as a
        whole), identified by the answer's content digest: the same answer
        again is the same incident, a changed one is a new incident."""
        ref = answer_digest(answer)
        return self._insert_incident_in(
            conn, row, kind, evidence_ref=ref, detail=answer,
            dedupe_key=f"{kind}:{row['account_id']}:{row['request_id']}:{ref}",
        )[1]

    def _statement_incident_in(
        self, conn: sqlite3.Connection, row: sqlite3.Row, kind: str, ref: str,
        statement: dict[str, Any], *, proposed_charge: int | None = None,
        unfunded_amount: int | None = None,
    ) -> tuple[str, bool]:
        """An incident about one cost statement, identified by its CONTENT
        (the statement bound to its dispatch): identical evidence is recorded
        once per activity, whatever it is later seen as; changed content
        under the same statement id is a different, new record."""
        digest = evidence_digest(ref, statement)
        existing = conn.execute(
            "SELECT incident_id, kind FROM metered_incidents WHERE account_id = ? "
            "AND request_id = ? AND evidence_digest = ?",
            (row["account_id"], row["request_id"], digest),
        ).fetchone()
        if existing is not None:
            if kind == "overrun" and existing["kind"] != "overrun":
                raise LedgerInvariantError("overrun evidence already recorded as another kind")
            return existing["incident_id"], False
        return self._insert_incident_in(
            conn, row, kind, evidence_ref=statement["statement_id"], detail=statement,
            dedupe_key=f"evidence:{row['account_id']}:{row['request_id']}:{digest}",
            statement_id=statement["statement_id"], digest=digest,
            actual_cost=statement["actual_cost"], proposed_charge=proposed_charge,
            unfunded_amount=unfunded_amount,
        )

    def _record_statements_in(
        self, conn: sqlite3.Connection, row: sqlite3.Row, ref: str,
        statements: list[dict[str, Any]], *, bound_id: str | None, bound_digest: str | None,
    ) -> int:
        """Compare statements with the evidence the settlement is (or will
        be) bound to, and record every one that differs: a new amendment is
        `additional_evidence`; another final statement, changed content under
        a statement id already seen, or any statement about activity settled
        as not dispatched (no bound evidence) is `conflicting_evidence`.
        Identical evidence already recorded is not recorded again. Returns
        how many statements differ (new or already recorded)."""
        seen: dict[str, set[str]] = {}
        for r in conn.execute(
            "SELECT statement_id, evidence_digest FROM metered_incidents "
            "WHERE account_id = ? AND request_id = ? AND evidence_digest IS NOT NULL",
            (row["account_id"], row["request_id"]),
        ):
            seen.setdefault(r["statement_id"], set()).add(r["evidence_digest"])
        if bound_id is not None:
            seen.setdefault(bound_id, set()).add(bound_digest)
        known = {d for digests in seen.values() for d in digests}
        differing = 0
        for statement in statements:
            digest = evidence_digest(ref, statement)
            if bound_digest is not None and digest == bound_digest:
                continue
            differing += 1
            if digest in known:
                continue
            if (
                bound_digest is None
                or statement["statement_id"] in seen
                or statement["kind"] == "final"
            ):
                kind = "conflicting_evidence"
            else:
                kind = "additional_evidence"
            self._statement_incident_in(conn, row, kind, ref, statement)
            seen.setdefault(statement["statement_id"], set()).add(digest)
            known.add(digest)
        return differing

    @staticmethod
    def _pending_overrun_in(conn: sqlite3.Connection, row: sqlite3.Row) -> sqlite3.Row | None:
        """The overrun of this activity whose evidence is persisted but whose
        charge has not committed yet (at most one; unique index)."""
        return conn.execute(
            "SELECT * FROM metered_incidents WHERE account_id = ? AND request_id = ? "
            "AND kind = 'overrun' AND charge_operation_id IS NULL",
            (row["account_id"], row["request_id"]),
        ).fetchone()

    @staticmethod
    def _persisted_final(row: sqlite3.Row, incident: sqlite3.Row) -> dict[str, Any] | None:
        """The final statement persisted with an overrun incident, re-checked
        against its stored digest; None (logged) if it does not check out."""
        try:
            statement = check_statement(json.loads(incident["detail"]))
            ok = (
                statement["kind"] == "final"
                and statement["statement_id"] == incident["statement_id"]
                and statement["actual_cost"] == incident["actual_cost"]
                and evidence_digest(row["dispatch_id"], statement) == incident["evidence_digest"]
            )
        except (TypeError, ValueError):
            ok = False
        if not ok:
            log.critical("metered %s: persisted overrun evidence does not check out; "
                         "hold kept for review", row["request_id"])
            return None
        return statement

    def _flag(self, row: sqlite3.Row, kind: str, answer: Any) -> None:
        with transaction(self.store.db) as conn:
            self._answer_incident_in(conn, self._current(conn, row), kind, answer)
        log.critical("metered %s: %s recorded for review; gate of %s closed",
                     row["request_id"], kind, row["service_id"])

    # -- Auth steps --------------------------------------------------------------

    async def _ask(self, verb: str, row: sqlite3.Row, **extra: Any) -> dict[str, Any] | None:
        """One Auth step. None means the outcome is unknown: nothing may be
        released or charged on it."""
        try:
            result = await self.authority.metered_call(verb, intent=self._intent(row), **extra)
        except RpcError as exc:
            log.warning("metered %s: %s unresolved (%s); state kept",
                        row["request_id"], verb, exc.code)
            return None
        if not isinstance(result, dict) or result.get("outcome") not in AUTH_OUTCOMES:
            log.error("metered %s: malformed %s answer; state kept", row["request_id"], verb)
            return None
        reservation_id = result.get("reservation_id")
        if (
            row["reservation_id"] is not None
            and reservation_id is not None
            and reservation_id != row["reservation_id"]
        ):
            log.critical("metered %s: Auth answered %s for another reservation; state kept",
                         row["request_id"], verb)
            return None
        if result["outcome"] in ("conflict", "unknown"):
            log.critical("metered %s: Auth answered %s to %s; state kept for review",
                         row["request_id"], result["outcome"], verb)
            return None
        return result

    async def _reserve(self, row: sqlite3.Row) -> bool:
        result = await self._ask("metered_reserve", row, token_id=row["token_id"])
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
                # Never leave Auth with a reservation for a request already
                # released here.
                result = await self._ask("metered_cancel", current,
                                         reason="released_without_hold")
                if result is None or result["outcome"] not in ("cancelled", "denied"):
                    log.critical("metered %s: orphaned reservation not confirmed released",
                                 row["request_id"])
            return True
        if outcome == "denied":
            return self._transition(row, "reserving", "denied",
                                    reason=result.get("reason") or "denied")
        if outcome == "cancelled":
            return self._transition(row, "reserving", "cancelling",
                                    reason=result.get("reason") or "cancelled")
        log.critical("metered %s: Auth reports %s before any hold; state kept",
                     row["request_id"], outcome)
        return False

    def _place_hold(self, row: sqlite3.Row) -> bool:
        caller = TrustedCaller(row["account_id"])
        refs = {"metered_request": row["request_id"], "quote": row["quote_id"]}
        try:
            with transaction(self.store.db) as conn:
                current = self._current(conn, row)
                if current["state"] != "reserved":
                    return True
                receipt = self.store._run_in(conn, caller, *self.store._hold_plan(
                    caller, _op_request_id(row["request_id"], "hold"),
                    from_account_id=row["payer_account_id"],
                    payee_account_id=row["beneficiary_account_id"],
                    amount=row["max_amount"], category=METERED_CATEGORY, refs=refs,
                ))
                if not self._transition_in(conn, current, "reserved", "held",
                                           hold_id=receipt["hold_id"]):
                    raise LedgerInvariantError("metered request changed while placing its hold")
            return True
        except FINAL_HOLD_REFUSALS as exc:
            return self._transition(row, "reserved", "cancelling", reason=exc.code)

    async def _claim(self, row: sqlite3.Row) -> bool:
        if not _gate_open_in(self.store.db, row["service_id"]):
            # Not yet claimed: give the authority back instead of claiming
            # work that may not be dispatched.
            return self._transition(row, "held", "cancelling", reason="service_gated")
        result = await self._ask("metered_claim", row)
        if result is None:
            return False
        outcome = result["outcome"]
        if outcome in ("claimed", "settled"):
            return self._transition(row, "held", "claimed")
        if outcome == "denied":
            return self._release(row, "held", "denied", reason=result.get("reason") or "denied")
        if outcome == "cancelled":
            return self._transition(row, "held", "cancelling",
                                    reason=result.get("reason") or "cancelled")
        log.critical("metered %s: Auth answered %s to a claim; state kept",
                     row["request_id"], outcome)
        return False

    async def _cancel(self, row: sqlite3.Row) -> bool:
        result = await self._ask("metered_cancel", row, reason=row["reason"] or "cancelled")
        if result is None:
            return False
        outcome = result["outcome"]
        if outcome == "cancelled":
            return self._release(row, "cancelling", "cancelled",
                                 reason=row["reason"] or "cancelled")
        if outcome == "denied":
            return self._release(row, "cancelling", "denied",
                                 reason=result.get("reason") or "denied")
        if outcome in ("claimed", "settled"):
            if row["hold_id"] is None:
                log.critical("metered %s: Auth reports a claim but no hold exists",
                             row["request_id"])
                return False
            # Already authorized: the activity proceeds to settlement.
            return self._transition(row, "cancelling", "claimed")
        log.critical("metered %s: Auth answered %s to a cancellation; state kept",
                     row["request_id"], outcome)
        return False

    # -- funds -------------------------------------------------------------------

    def _void_in(self, conn: sqlite3.Connection, current: sqlite3.Row,
                 refs: dict[str, str] | None = None) -> str | None:
        """Void the hold if open (idempotent). Returns the void operation id,
        or None if there is no hold."""
        if current["hold_id"] is None:
            return None
        hold = conn.execute(
            "SELECT status, closed_by_operation_id FROM holds WHERE hold_id = ?",
            (current["hold_id"],),
        ).fetchone()
        if hold is None or hold["status"] == "captured":
            raise LedgerInvariantError("metered hold missing or already captured")
        if hold["status"] == "voided":
            return hold["closed_by_operation_id"]
        caller = TrustedCaller(current["account_id"])
        receipt = self.store._run_in(conn, caller, *self.store._void_plan(
            caller, _op_request_id(current["request_id"], "void"),
            hold_id=current["hold_id"],
            refs=refs or {"metered_request": current["request_id"],
                          "quote": current["quote_id"]},
        ))
        return receipt["operation_id"]

    def _release(self, row: sqlite3.Row, expected: str, final: str, *, reason: str) -> bool:
        """Before the claim: void the hold (if any) and make the record final,
        in one transaction, after Auth durably answered denied/cancelled."""
        with transaction(self.store.db) as conn:
            current = self._current(conn, row)
            if current["state"] != expected:
                return True
            cols: dict[str, Any] = {"reason": reason}
            void_id = self._void_in(conn, current)
            if void_id is not None:
                cols["void_operation_id"] = void_id
            if not self._transition_in(conn, current, expected, final, **cols):
                raise LedgerInvariantError("metered request changed while releasing its hold")
        return True

    def _settle_zero_in(self, conn: sqlite3.Connection, current: sqlite3.Row,
                        expected: str, reason: str) -> None:
        """Definitively not dispatched: void the hold and settle at zero, in
        the caller's transaction."""
        void_id = self._void_in(conn, current, refs={
            "metered_request": current["request_id"], "quote": current["quote_id"],
            "dispatch": current["dispatch_id"],
        })
        if not self._transition_in(
            conn, current, expected, "settled", settlement_basis="not_dispatched",
            actual_cost=0, charged_amount=0, reason=reason, void_operation_id=void_id,
        ):
            raise LedgerInvariantError("metered request changed while settling")

    # -- dispatch and evidence -----------------------------------------------------

    def _service(self, row: sqlite3.Row) -> MeteringService | None:
        service = self.services.get(row["service_id"])
        if service is None:
            log.error("metered %s: service %s not registered; held for review",
                      row["request_id"], row["service_id"])
        return service

    async def _begin_dispatch(self, row: sqlite3.Row) -> bool:
        """From `claimed`: the gate check and `claimed -> dispatching` in one
        transaction, then ONE dispatch call. A closed gate settles the
        request as not dispatched instead (no call is made)."""
        service = self._service(row)
        if service is None:
            return False
        bound = self._bound_dispatch(row)
        if bound is None:
            return False
        d, digest = bound
        with transaction(self.store.db) as conn:
            current = self._current(conn, row)
            if current["state"] != "claimed":
                return True
            if not _gate_open_in(conn, row["service_id"]):
                self._settle_zero_in(conn, current, "claimed", "service_gated")
                return True
            if not self._transition_in(conn, current, "claimed", "dispatching"):
                raise LedgerInvariantError("metered request changed while dispatching")
        self._inflight.add(d["dispatch_id"])
        try:
            # A copy: what the service does with it cannot change what the
            # answer is checked against.
            answer = await service.dispatch(dict(d))
        except RpcError as exc:
            log.warning("metered %s: dispatch outcome unknown (%s); hold kept",
                        row["request_id"], exc.code)
            return False
        finally:
            self._inflight.discard(d["dispatch_id"])
        return self._apply(row, answer, d["dispatch_id"], digest)

    async def _poll(self, row: sqlite3.Row) -> bool:
        """From `dispatching`: ask `status` only. Never dispatches again.

        If verified overrun evidence is already persisted (an earlier
        settlement attempt failed after committing it), settlement is retried
        from that evidence, without asking the service: it is bound to it."""
        if row["dispatch_id"] in self._inflight:
            return False
        pending = self._pending_overrun_in(self.store.db, row)
        if pending is not None:
            if self._bound_dispatch(row) is None:
                return False
            final = self._persisted_final(row, pending)
            if final is None:
                return False
            return self._commit_settlement(row, row["dispatch_id"], final)
        service = self._service(row)
        if service is None:
            return False
        bound = self._bound_dispatch(row)
        if bound is None:
            return False
        d, digest = bound
        try:
            answer = await service.status(dict(d))
        except RpcError as exc:
            log.warning("metered %s: status unknown (%s); hold kept",
                        row["request_id"], exc.code)
            return False
        return self._apply(row, answer, d["dispatch_id"], digest)

    @staticmethod
    def _is_about(answer: Any, ref: str, digest: str) -> bool:
        return (
            isinstance(answer, dict)
            and answer.get("dispatch_id") == ref
            and answer.get("dispatch_digest") == digest
        )

    def _apply(self, row: sqlite3.Row, answer: Any, ref: str, digest: str) -> bool:
        """Apply a correlated, well-formed answer; anything else changes no
        funds. A correlated but malformed answer is recorded as ambiguous
        evidence (an incident); an uncorrelated one cannot be attributed and
        is only logged."""
        if not self._is_about(answer, ref, digest):
            log.critical("metered %s: answer malformed or about another dispatch; "
                         "state kept for review", row["request_id"])
            return False
        outcome = answer.get("outcome")
        keys = _ANSWER_KEYS.get(outcome) if isinstance(outcome, str) else None
        if keys is None or set(answer) != keys:
            self._flag(row, "ambiguous_evidence", answer)
            return False
        if outcome == "running":
            return False
        if outcome == "not_dispatched":
            reason = answer["reason"]
            if not isinstance(reason, str) or not _REASON_RE.fullmatch(reason):
                self._flag(row, "ambiguous_evidence", answer)
                return False
            with transaction(self.store.db) as conn:
                current = self._current(conn, row)
                if current["state"] != "dispatching":
                    return True
                if self._pending_overrun_in(conn, current) is not None:
                    # Verified overrun evidence is already persisted: this
                    # answer contradicts it. Recorded, never applied.
                    self._answer_incident_in(conn, current, "conflicting_evidence", answer)
                    return False
                self._settle_zero_in(conn, current, "dispatching", reason)
            return True
        try:
            statements = check_statements(answer["statements"])
        except InvalidMeteredIntent:
            self._flag(row, "ambiguous_evidence", answer)
            return False
        return self._settle_usage(row, ref, statements)

    def _settle_usage(self, row: sqlite3.Row, ref: str,
                      statements: list[dict[str, Any]]) -> bool:
        """Settle on verified usage evidence, in two steps.

        (a) Evidence first, committed on its own: an overrun incident (the
        verified cost, the PROPOSED charge = the held maximum, the full
        unfunded difference) and every additional or conflicting statement,
        with their outbox events. From here the service's gate is closed,
        whatever happens to the money. If overrun evidence of this activity
        was already persisted by an earlier attempt, the settlement stays
        bound to it and this answer's differing statements are recorded as
        conflicting evidence.

        (b) The money: see _commit_settlement."""
        with transaction(self.store.db) as conn:
            current = self._current(conn, row)
            if current["state"] != "dispatching":
                return True
            if current["dispatch_id"] != ref:
                log.critical("metered %s: evidence is for another dispatch; kept",
                             row["request_id"])
                return False
            pending = self._pending_overrun_in(conn, current)
            if pending is not None:
                final = self._persisted_final(current, pending)
                if final is None:
                    return False
            else:
                final = statements[0]
                maximum = current["max_amount"]
                if final["actual_cost"] > maximum:
                    # The unfunded difference is recorded in full, on the
                    # system side. It is never charged, posted or owed.
                    self._statement_incident_in(
                        conn, current, "overrun", ref, final, proposed_charge=maximum,
                        unfunded_amount=final["actual_cost"] - maximum,
                    )
            differing = self._record_statements_in(
                conn, current, ref, statements, bound_id=final["statement_id"],
                bound_digest=evidence_digest(ref, final),
            )
        if pending is not None or differing or final["actual_cost"] > row["max_amount"]:
            log.critical("metered %s: evidence recorded for review before settlement; "
                         "gate of %s closed", row["request_id"], row["service_id"])
        return self._commit_settlement(row, ref, final)

    def _commit_settlement(self, row: sqlite3.Row, ref: str, final: dict[str, Any]) -> bool:
        """Charge the verified cost, capped at the held maximum, in ONE
        transaction with the capture (or void), the COMMITTED charge of an
        overrun incident and `dispatching -> settled`. A failure rolls back
        only this step: the evidence, the incident and the closed gate stay,
        and reconcile() retries from the persisted evidence."""
        actual = final["actual_cost"]
        try:
            with transaction(self.store.db) as conn:
                current = self._current(conn, row)
                if current["state"] != "dispatching":
                    return True
                if current["dispatch_id"] != ref:
                    raise LedgerInvariantError("evidence is for another dispatch")
                maximum = current["max_amount"]
                charged = min(actual, maximum)
                digest = evidence_digest(ref, final)
                refs = {
                    "metered_request": current["request_id"], "quote": current["quote_id"],
                    "dispatch": ref, "evidence": final["statement_id"],
                }
                cols: dict[str, Any] = {
                    "settlement_basis": "usage_evidence",
                    "evidence_id": final["statement_id"],
                    "evidence_digest": digest,
                    "actual_cost": actual,
                    "charged_amount": charged,
                    "action_outcome": final["action_outcome"],
                }
                incident = None
                if actual > maximum:
                    incident = self._pending_overrun_in(conn, current)
                    if incident is None or incident["evidence_digest"] != digest:
                        raise LedgerInvariantError(
                            "overrun evidence was not persisted before settlement"
                        )
                    refs["incident"] = incident["incident_id"]
                    cols["overrun_incident_id"] = incident["incident_id"]
                caller = TrustedCaller(current["account_id"])
                if charged > 0:
                    receipt = self.store._run_in(conn, caller, *self.store._capture_plan(
                        caller, _op_request_id(current["request_id"], "capture"),
                        hold_id=current["hold_id"], amount=charged, refs=refs,
                    ))
                    cols["capture_operation_id"] = receipt["operation_id"]
                else:
                    cols["void_operation_id"] = self._void_in(conn, current, refs=refs)
                if incident is not None:
                    # The proposed charge is now the committed one.
                    cursor = conn.execute(
                        "UPDATE metered_incidents SET charged_amount = ?, "
                        "charge_operation_id = ? WHERE incident_id = ? "
                        "AND charge_operation_id IS NULL",
                        (charged, cols["capture_operation_id"], incident["incident_id"]),
                    )
                    if cursor.rowcount != 1:
                        raise LedgerInvariantError("overrun charge changed while settling")
                if not self._transition_in(conn, current, "dispatching", "settled", **cols):
                    raise LedgerInvariantError("metered request changed while settling")
            return True
        except BalanceError:
            log.critical("metered %s: verified cost not settleable yet; evidence, incident "
                         "and hold kept, gate closed; retried by reconcile()",
                         row["request_id"], exc_info=True)
            return False

    async def _finalize(self, row: sqlite3.Row) -> bool:
        operation_id = row["capture_operation_id"] or row["void_operation_id"]
        result = await self._ask("metered_settle", row, operation_id=operation_id,
                                 charged_amount=row["charged_amount"])
        if result is None:
            return False
        if result["outcome"] != "settled" or result.get("charged_amount") != row["charged_amount"]:
            log.critical("metered %s: Auth answered %s to settlement; kept for review",
                         row["request_id"], result["outcome"])
            return False
        with transaction(self.store.db) as conn:
            conn.execute(
                "UPDATE metered_requests SET auth_finalized = 1, updated_at = ? "
                "WHERE account_id = ? AND request_id = ? AND state = 'settled' "
                "AND auth_finalized = 0",
                (utc_now(), row["account_id"], row["request_id"]),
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
                progressed = await self._begin_dispatch(row)
            elif state == "dispatching":
                progressed = await self._poll(row)
            elif state == "cancelling":
                progressed = await self._cancel(row)
            elif state == "settled" and not row["auth_finalized"]:
                progressed = await self._finalize(row)
            else:
                break
            if not progressed:
                break
        return self._row(account_id, request_id)

    # -- views and operations ------------------------------------------------------

    def _has_incident(self, row: sqlite3.Row) -> bool:
        return self.store.db.execute(
            "SELECT 1 FROM metered_incidents WHERE account_id = ? AND request_id = ? LIMIT 1",
            (row["account_id"], row["request_id"]),
        ).fetchone() is not None

    def _view(self, row: sqlite3.Row) -> dict[str, Any]:
        """What the paying account sees about its own activity. Exact
        integers; no token, execution, reservation, grant, digest, dispatch
        reference or incident detail. `actual_cost` is the verified incurred
        cost, `charged_amount` what the agent paid, `uncharged_cost` the part
        of the verified cost above the authorized maximum (recorded on the
        system side, never owed by the agent)."""
        settled = row["state"] == "settled"
        return {
            "request_id": row["request_id"],
            "state": row["state"],
            "final": row["state"] in METERED_TERMINAL_STATES,
            "payer_account_id": row["payer_account_id"],
            "service_id": row["service_id"],
            "quote_id": row["quote_id"],
            "request_ref": row["request_ref"],
            "beneficiary_account_id": row["beneficiary_account_id"],
            "asset_code": row["asset_code"],
            "precision": self.store._asset(self.store.db, row["asset_code"])["precision"],
            "max_amount": row["max_amount"],
            "settlement_basis": row["settlement_basis"],
            "actual_cost": row["actual_cost"],
            "charged_amount": row["charged_amount"],
            "released_amount": row["max_amount"] - row["charged_amount"] if settled else None,
            "uncharged_cost": row["actual_cost"] - row["charged_amount"] if settled else None,
            "action_outcome": row["action_outcome"],
            "under_review": self._has_incident(row),
            "reason": row["reason"],
            "hold_id": row["hold_id"],
            "operation_id": row["capture_operation_id"],
            "void_operation_id": row["void_operation_id"],
        }

    async def submit(
        self, payer: VerifiedPayer, *, request_id: object, from_account_id: object,
        quote_id: object, request_ref: object,
    ) -> dict[str, Any]:
        row = self._record_intent(
            payer, request_id=request_id, from_account_id=from_account_id,
            quote_id=quote_id, request_ref=request_ref,
        )
        return self._view(await self._drive(row["account_id"], row["request_id"]))

    def _own(self, payer: VerifiedPayer, request_id: object) -> sqlite3.Row:
        if not isinstance(request_id, str) or not request_id:
            raise RpcError("bad_request", "request_id is required")
        row = self._row(payer.account_id, request_id)
        if row is None:
            raise RpcError("not_found")
        return row

    def status(self, payer: VerifiedPayer, request_id: object) -> dict[str, Any]:
        """Read-only and free."""
        return self._view(self._own(payer, request_id))

    async def cancel(self, payer: VerifiedPayer, request_id: object) -> dict[str, Any]:
        """Cancel before the claim. After the claim, the activity can only be
        settled on the service's evidence; it is returned as it is."""
        for _ in range(3):
            row = self._own(payer, request_id)
            if row["state"] not in ("reserving", "reserved", "held"):
                break
            with transaction(self.store.db) as conn:
                if self._transition_in(conn, row, row["state"], "cancelling",
                                       reason="cancelled_by_payer"):
                    break
        return self._view(await self._drive(payer.account_id, request_id))

    def receipt(self, payer: VerifiedPayer, request_id: object) -> dict[str, Any]:
        """The settlement receipt of the payer's own activity, free and
        repeatable; `not_settled` before settlement. Read from durable
        records only, so a lost response is recovered by asking again."""
        row = self._own(payer, request_id)
        if row["state"] != "settled":
            raise RpcError("not_settled")
        op_id = row["capture_operation_id"] or row["void_operation_id"]
        op = self.store.get_operation(TrustedCaller(row["account_id"]), op_id)
        return {
            **self._view(row),
            "evidence_id": row["evidence_id"],
            "operation": {k: op.get(k) for k in (
                "operation_id", "op_type", "category", "asset_code", "amount",
                "payer_account_id", "payee_account_id", "hold_id", "hold_amount",
                "released_amount", "refs", "created_at",
            )},
        }

    # -- reconciliation ------------------------------------------------------------

    async def reconcile(self, *, limit: int = 100) -> dict[str, int]:
        """Drive every unresolved activity from durable state (after a
        restart, an outage or lost replies). Needs no token: Auth re-checks
        the stored reservation's credential at the claim, and claimed work
        is settled on evidence without fresh authority. The service answers
        `status` from its own record, so recovery never dispatches again.
        Bounded and fair, with a durable rotating cursor."""
        self._require_enabled()
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("limit must be an integer from 1 to 10000")
        unresolved = (
            "(state NOT IN ('settled', 'cancelled', 'denied') "
            "OR (state = 'settled' AND auth_finalized = 0))"
        )
        summary = {"examined": 0, "resolved": 0, "unresolved": 0}
        for key in self._next_batch("drive", unresolved, limit):
            summary["examined"] += 1
            try:
                row = await self._drive(key["account_id"], key["request_id"])
            except (BalanceError, sqlite3.Error):
                log.exception("metered %s: reconciliation failed; state kept",
                              key["request_id"])
                summary["unresolved"] += 1
                continue
            done = row["state"] in METERED_TERMINAL_STATES and (
                row["state"] != "settled" or row["auth_finalized"]
            )
            summary["resolved" if done else "unresolved"] += 1
        return summary

    async def review_evidence(self, *, limit: int = 100) -> dict[str, int]:
        """Re-read the service's evidence of SETTLED activity and record, as
        incidents, anything that does not match the settled receipt: late
        additional statements, or a final statement or outcome that differs
        from the one the settlement is bound to. Never posts, never changes
        a charge or a receipt. Bounded and fair (own durable cursor)."""
        self._require_enabled()
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("limit must be an integer from 1 to 10000")
        summary = {"examined": 0, "consistent": 0, "flagged": 0, "unavailable": 0}
        for key in self._next_batch("evidence", "state = 'settled'", limit):
            summary["examined"] += 1
            row = self._row(key["account_id"], key["request_id"])
            outcome = await self._review_one(row)
            summary[outcome] += 1
        return summary

    async def _review_one(self, row: sqlite3.Row) -> str:
        service = self._service(row)
        bound = self._bound_dispatch(row) if service is not None else None
        if bound is None:
            return "unavailable"
        d, digest = bound
        try:
            answer = await service.status(dict(d))
        except RpcError:
            return "unavailable"
        if not self._is_about(answer, d["dispatch_id"], digest):
            log.critical("metered %s: review answer about another dispatch", row["request_id"])
            return "unavailable"
        kind, statements = self._review_finding(row, answer)
        if kind is None and statements is None:
            return "consistent"
        with transaction(self.store.db) as conn:
            current = self._current(conn, row)
            differing = 0
            if kind is not None:
                self._answer_incident_in(conn, current, kind, answer)
                differing += 1
            if statements is not None:
                # Compared with the evidence the settlement is bound to (none
                # if it was settled as not dispatched).
                differing += self._record_statements_in(
                    conn, current, d["dispatch_id"], statements,
                    bound_id=current["evidence_id"], bound_digest=current["evidence_digest"],
                )
        if not differing:
            return "consistent"
        log.critical("metered %s: evidence after settlement recorded for review",
                     row["request_id"])
        return "flagged"

    def _review_finding(
        self, row: sqlite3.Row, answer: dict[str, Any],
    ) -> tuple[str | None, list[dict[str, Any]] | None]:
        """For one correlated answer about a settled activity: (kind of an
        incident about the whole answer, or None; validated statements to
        compare one by one with the settled evidence, or None)."""
        outcome = answer.get("outcome")
        keys = _ANSWER_KEYS.get(outcome) if isinstance(outcome, str) else None
        if keys is None or set(answer) != keys:
            return "ambiguous_evidence", None
        if outcome == "not_dispatched":
            if row["settlement_basis"] == "not_dispatched":
                return None, None
            return "conflicting_evidence", None
        if outcome != "final":
            return "conflicting_evidence", None
        try:
            return None, check_statements(answer["statements"])
        except InvalidMeteredIntent:
            return "ambiguous_evidence", None

    def _next_batch(self, pass_name: str, where: str, limit: int) -> list[sqlite3.Row]:
        columns = "SELECT created_at, account_id, request_id FROM metered_requests"
        order = "ORDER BY created_at, account_id, request_id"
        with transaction(self.store.db) as conn:
            cursor = conn.execute(
                "SELECT created_at, account_id, request_id FROM metered_reconcile_cursor "
                "WHERE pass = ?", (pass_name,),
            ).fetchone()
            if cursor is None:
                keys = conn.execute(
                    f"{columns} WHERE {where} {order} LIMIT ?", (limit,),
                ).fetchall()
            else:
                position = (cursor["created_at"], cursor["account_id"], cursor["request_id"])
                keys = conn.execute(
                    f"{columns} WHERE {where} "
                    f"AND (created_at, account_id, request_id) > (?, ?, ?) {order} LIMIT ?",
                    (*position, limit),
                ).fetchall()
                if len(keys) < limit:
                    keys += conn.execute(
                        f"{columns} WHERE {where} "
                        f"AND (created_at, account_id, request_id) <= (?, ?, ?) {order} LIMIT ?",
                        (*position, limit - len(keys)),
                    ).fetchall()
            if keys:
                last = keys[-1]
                conn.execute(
                    "INSERT INTO metered_reconcile_cursor "
                    "(pass, created_at, account_id, request_id, updated_at) "
                    "VALUES (?, ?, ?, ?, ?) ON CONFLICT(pass) DO UPDATE SET "
                    "created_at = excluded.created_at, account_id = excluded.account_id, "
                    "request_id = excluded.request_id, updated_at = excluded.updated_at",
                    (pass_name, last["created_at"], last["account_id"], last["request_id"],
                     utc_now()),
                )
        return keys

    def verify_metered(self) -> dict[str, Any]:
        """Each record matches its quote and the ledger. Settled: the charge
        is min(verified cost, maximum); a positive charge is exactly one
        capture of that amount to the beneficiary that closed the hold and
        released the rest; a zero charge is a voided hold; an overrun has
        its incident with the full unfunded difference. Cancelled or denied:
        voided hold or none. In flight: an open hold of exactly the maximum,
        or none yet. Read-only; complements BalanceStore.verify()."""
        problems: list[str] = []
        with transaction(self.store.db, immediate=False) as conn:
            rows = conn.execute("SELECT * FROM metered_requests").fetchall()
            for row in rows:
                label = f"metered {row['account_id']}/{row['request_id']}"
                quote = conn.execute(
                    "SELECT * FROM metered_quotes WHERE quote_id = ?", (row["quote_id"],)
                ).fetchone()
                if quote is None or (
                    quote["service_id"], quote["asset_code"], quote["max_cost"],
                    quote["beneficiary_account_id"],
                ) != (
                    row["service_id"], row["asset_code"], row["max_amount"],
                    row["beneficiary_account_id"],
                ):
                    problems.append(f"{label}: does not match its quote")
                    continue
                if row["dispatch_id"] != dispatch_id(self._intent(row)):
                    problems.append(f"{label}: dispatch reference not bound to the intent")
                hold = None
                if row["hold_id"] is not None:
                    hold = conn.execute(
                        "SELECT * FROM holds WHERE hold_id = ?", (row["hold_id"],)
                    ).fetchone()
                    if hold is None or (
                        hold["account_id"], hold["payee_account_id"], hold["amount"],
                        hold["asset_code"], hold["initiator"],
                    ) != (
                        row["payer_account_id"], row["beneficiary_account_id"],
                        row["max_amount"], row["asset_code"], row["account_id"],
                    ):
                        problems.append(f"{label}: hold does not match the intent")
                        continue
                state = row["state"]
                if state == "settled":
                    if hold is None:
                        problems.append(f"{label}: settled without a hold")
                        continue
                    charged, actual = row["charged_amount"], row["actual_cost"]
                    if charged != min(actual, row["max_amount"]):
                        problems.append(f"{label}: charge is not the capped verified cost")
                    if charged > 0:
                        op = conn.execute(
                            "SELECT * FROM operations WHERE operation_id = ?",
                            (row["capture_operation_id"],),
                        ).fetchone()
                        if (
                            op is None or op["op_type"] != "capture"
                            or op["category"] != METERED_CATEGORY
                            or op["amount"] != charged or op["hold_id"] != row["hold_id"]
                            or hold["status"] != "captured"
                            or hold["captured_amount"] != charged
                            or hold["released_amount"] != row["max_amount"] - charged
                            or hold["closed_by_operation_id"] != op["operation_id"]
                        ):
                            problems.append(f"{label}: capture does not match the charge")
                    elif (
                        hold["status"] != "voided"
                        or hold["closed_by_operation_id"] != row["void_operation_id"]
                    ):
                        problems.append(f"{label}: zero charge without a voided hold")
                    if actual > row["max_amount"]:
                        inc = conn.execute(
                            "SELECT * FROM metered_incidents WHERE incident_id = ?",
                            (row["overrun_incident_id"],),
                        ).fetchone()
                        if inc is None or inc["kind"] != "overrun" or (
                            inc["account_id"], inc["request_id"], inc["actual_cost"],
                            inc["proposed_charge"], inc["charged_amount"],
                            inc["unfunded_amount"], inc["charge_operation_id"],
                            inc["evidence_digest"],
                        ) != (
                            row["account_id"], row["request_id"], actual, row["max_amount"],
                            charged, actual - row["max_amount"],
                            row["capture_operation_id"], row["evidence_digest"],
                        ):
                            problems.append(f"{label}: overrun not recorded in full")
                elif state in ("cancelled", "denied"):
                    if hold is not None and (
                        hold["status"] != "voided"
                        or hold["closed_by_operation_id"] != row["void_operation_id"]
                    ):
                        problems.append(f"{label}: released activity still holds funds")
                elif hold is not None and hold["status"] != "open":
                    problems.append(f"{label}: in-flight hold is {hold['status']}")
            # Overruns: a proposed charge awaits settlement only while its
            # activity is still dispatching; a committed one is exactly the
            # settled activity's capture.
            for inc in conn.execute(
                "SELECT i.*, r.state AS request_state, r.overrun_incident_id AS bound_incident "
                "FROM metered_incidents i JOIN metered_requests r "
                "ON r.account_id = i.account_id AND r.request_id = i.request_id "
                "WHERE i.kind = 'overrun'"
            ):
                label = f"incident {inc['incident_id']}"
                if inc["charge_operation_id"] is None:
                    if inc["request_state"] != "dispatching":
                        problems.append(f"{label}: proposed charge of a request that is "
                                        f"{inc['request_state']}")
                elif inc["request_state"] != "settled" or (
                    inc["bound_incident"] != inc["incident_id"]
                ):
                    problems.append(f"{label}: committed charge not bound to its settlement")
        return {"ok": not problems, "problems": problems, "requests": len(rows)}

    # -- RPC handlers ------------------------------------------------------------

    @staticmethod
    def _check_args(args: dict[str, Any], *names: str) -> None:
        unexpected = set(args) - _COMMON_ARGS - set(names)
        if unexpected:
            # Identity comes from the token; maximum, asset, beneficiary and
            # service come from the quote; cost comes only from the service.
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
            log.exception("balance metered settlement failed")
            raise RpcError("balance_unavailable") from None

    async def metered_submit(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, *_SUBMIT_ARGS)
        payer = await self.verify(args.get("token"), args.get("source_ip"))
        return await self._guard(self.submit(payer, **{k: args.get(k) for k in _SUBMIT_ARGS}))

    async def metered_status(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        payer = await self.verify(args.get("token"), args.get("source_ip"))

        async def read() -> dict[str, Any]:
            return self.status(payer, args.get("request_id"))
        return await self._guard(read())

    async def metered_cancel(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        payer = await self.verify(args.get("token"), args.get("source_ip"))
        return await self._guard(self.cancel(payer, args.get("request_id")))

    async def metered_receipt(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        self._check_args(args, "request_id")
        payer = await self.verify(args.get("token"), args.get("source_ip"))

        async def read() -> dict[str, Any]:
            return self.receipt(payer, args.get("request_id"))
        return await self._guard(read())


def build_metered_server(
    metered: BalanceMetered,
    socket_path: str | Path,
    *,
    caller_roles: Iterable[Role],
) -> RpcServer:
    """A unix-socket server for the four metered verbs, reachable only from
    the explicitly named internal caller role(s), with the same rules as the
    read, transfer and purchase servers. Nothing starts this server."""
    uids = check_caller_roles(metered.config, caller_roles, interface="metered")
    handlers = {
        "metered_submit": metered.metered_submit,
        "metered_status": metered.metered_status,
        "metered_cancel": metered.metered_cancel,
        "metered_receipt": metered.metered_receipt,
    }
    policy = UidPolicy(verb_uids={verb: set(uids) for verb in METERED_VERBS})
    return RpcServer(socket_path, handlers=handlers, policy=policy)
