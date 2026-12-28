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
* Account & Authority: identity, permission and invocation limits. A `balance_metered`
  token names the account and execution; a metered grant for this asset and
  service must be active. Read, transfer and purchase tokens or grants never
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
2. Auth `metered_reserve`: reserve an invocation bound to the quote, before any hold.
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
7. Auth `metered_settle`: record the exact charge determined by Balance.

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
durable cursor). `review_evidence(dispatch_id)` audits one named settled
receipt on operator demand. Nothing reviews settled receipts automatically
(owner decision, issue 63): later evidence stays durable and visible at its
source until a named audit records it. Neither changes money or the
original receipt.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import inspect
import logging
import os
import re
import sqlite3
from collections.abc import Callable, Iterable, Mapping, Iterator
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from common.clients import AuthClient
from services.evidence_changes import named_audit
from services.synthetic_service.metering import SyntheticMeteringService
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

from .auth_reply import matches_reply
from .account_reads import check_caller_roles
from .payer import available_in, verify_payer
from .amounts import check_amount
from .errors import (
    SchemaError,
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
from .metered_schema import (
    METERED_TERMINAL_STATES, UNRESOLVED_SQL, UNSENT_SQL, dispatch_matches, settled_before_dispatch,
)
from .store import (
    CAP_CORRECT,
    CAP_SETUP,
    CAP_SYSTEM,
    ID_RE,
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
    recorded dispatch carries its `dispatch_id` and `dispatch_digest`.

    A source with a local usage store may provide `guard_usage_evidence`.
    The context manager yields the original final statement and any later
    evidence, or None if the final cannot be confirmed. It holds that
    snapshot stable until the Balance settlement transaction ends.
    `guard_not_dispatched` likewise holds a durable refusal stable while
    Balance voids a hold in response to that refusal."""

    service_id: str

    async def dispatch(self, d: dict[str, Any]) -> dict[str, Any]: ...

    async def status(self, d: dict[str, Any]) -> dict[str, Any]: ...

    # Required: `recovery_owner() -> str`, local and synchronous: the stable
    # identity of the ONE durable store that holds the instance's records (a
    # Gateway database, a metering store). An instance that names none, or
    # whose identity cannot be read, is refused at construction and never
    # served. Store identity is separate from request binding and provider
    # capability (the optional hooks below).
    #
    # Identity is fixed metadata, not an operation (owner decision, issue
    # 60). A supported local source returns the identity it read once from
    # its own durable identity record when it opened that store
    # (`metering_store_identity`, `inference_store_identity`: created with
    # the store, never changed, removed or replaced), held as its `store_id`
    # beside the opened store connection `db`. `recovery_owner()` is called
    # only at registration, where the actual source's `store_id` must equal
    # it and the durable claim, and its `db` is bound. The actual source is
    # the instance itself, or, for a forwarding instance, the source it
    # names as `bound_source` (a local object reference, not a discovery
    # hook). At EVERY protected use the coordinator reads the forwarder's
    # `bound_source` and the source's own `store_id` and `db` as instance
    # metadata (`_local_identity`: no hook, discovery, I/O or health check,
    # never cached across a use, an attempt or a recovery cycle) and
    # requires the registered source, owner, the durable claim, the
    # recorded dispatcher and the very connection bound at registration.
    # A binding or identity that names another source or store, or a
    # replaced connection, is refused at once. A read that yields nothing
    # verifiable (unreadable, absent, malformed) is reported and read again,
    # fresh, at most `IDENTITY_READS` times within that one use; if none
    # verifies, the use is refused and reported as an identity failure,
    # never as unavailability, with every record and hold kept for a retry.
    # No use relies on an earlier read. Operational availability
    # (`dispatch`, `status`) never affects it. Real operational failures
    # belong to the fallible operations and are retried there. A trusted
    # instance is connected to its actual durable store for its lifetime.
    # It may not redirect dispatch or status to another store afterward.
    # Replace configuration through a newly validated coordinator, not by
    # retargeting a live instance.
    #
    # Per Balance store, each metered service id is bound to exactly one
    # store for new work, whatever kind of instance serves it: the first
    # coordinator that registers an instance claims the id for its store
    # (`metered_service_owners`, never reassigned). A coordinator whose
    # instance names another store is refused at construction and, should
    # one exist anyway, never records, reserves, claims, dispatches or polls
    # for that id. Reopening the same store after a restart is the same
    # owner. Concurrent setups serialize on the write lock: one claims.
    #
    # A claim is refused, before anything is claimed or changed, while the
    # Balance store holds history of the id that the instance's store cannot
    # be verified to own (an incompatible historical configuration, e.g.
    # two stores that served the id before ownership was recorded): any
    # record dispatched to another store, to an unidentified one (NULL), or
    # with no dispatcher recorded at all (it may have run anywhere), settled
    # or not; and any unresolved record not yet dispatched that the instance
    # does not bind (`binds_dispatch`; an instance without it binds none).
    # A record settled at zero by a closed gate before any dispatch was sent
    # nowhere and is no conflict, shown only by the provenance the database
    # records IN the UPDATE that makes that `claimed -> settled` transition
    # (`metered_requests.predispatch_settled`; refused on insert, before and
    # after the transition, and never changed), never by its reason alone.
    # Claiming would leave that work, and evidence about it arriving later,
    # without a verifiable path to settlement or review. Nothing is
    # assigned, migrated or recovered automatically: an owner decision.
    # The same holds for a registration (a restart included) of an id
    # already claimed, by this store, while any SETTLED record of it was
    # dispatched to another store, to an unidentified one, or with no
    # dispatcher recorded: its later evidence could never be reviewed. It
    # is refused before anything changes, and no coordinator serves the id
    # while such history exists (`_registered`, from durable state at every
    # use, never cached: a coordinator already running stops serving it as
    # soon as such a record appears, e.g. settled by another process). The
    # database records such history itself, in the transaction that creates
    # it, whichever build or process writes it (`metered_review_blocks`;
    # backfilled from existing history on the open that first installs the
    # indicator or any changed guard, so history an earlier candidate wrote
    # without these guards is caught too), so this check is one indexed
    # lookup, never a scan of settled history. No settlement escapes it: a
    # record is created only in `reserving`, and a dispatcher is recorded
    # only for a record that is `dispatching` (never after settlement,
    # whether or not the id is claimed yet: a late attribution never
    # establishes review authority). Whether a dispatcher row existed when
    # its record settled is shown only by `dispatcher_settled`, written in
    # (and required by) the UPDATE that makes `dispatching -> settled`,
    # never by timestamps: a settled record's dispatcher row without it
    # (written after settlement without that guard, or settled by a build
    # that did not record it) is unverifiable history, for a claim and for
    # the indicator alike (metered_schema._unattributable). Evidence review reports
    # such a service as `blocked` (never as a clean, empty review).
    # Unresolved such records do not refuse a restart: they are kept for
    # an owner decision (below) while attributable work proceeds. This
    # build never settles one into that state: persisted evidence settles a
    # dispatch only if its recorded store owns the id, and only on a
    # coordinator that serves that store (`_commit_settlement`).
    # An id that is not claimed is served by no instance, on any
    # coordinator (`_registered`).
    #
    # Supported boundary (an owner decision, issue 49): later evidence of
    # settled work is reviewed, after settlement and across restarts, only
    # from the store recorded as its dispatcher, and only while that store
    # owns the id. History whose dispatcher is absent or unknown (NULL), or
    # another store, e.g. a hookless runner of an earlier build under a
    # recovery-restricted id, is not supported: it is never reviewed,
    # migrated, reassigned or replayed here; the id is refused at
    # registration with an owner-action error and reported `blocked` by
    # review, with every record, hold and piece of evidence kept.
    #
    # Every dispatch durably names the store it was sent to
    # (`metered_dispatch_owners`, in the transaction of `claimed ->
    # dispatching`), and only an instance of that store is asked about it,
    # by any coordinator, before or after settlement, and only while that
    # store owns the id (an id no store owns serves nothing); only its
    # answers may release funds as "not dispatched" or settle them on
    # usage, and only
    # its later evidence is reviewed. Execution ownership is established by
    # that record alone: never by request binding, the current owner of the
    # id or a record's age. A dispatched record whose dispatcher is absent
    # (an earlier build recorded none) or unknown (NULL) is never asked
    # about, released, captured, dispatched again or reviewed: its hold and
    # every piece of evidence stay as they are for an owner decision (logged
    # critically whenever a drive reaches it, and at every construction of
    # a coordinator serving its id). So is an unresolved dispatch recorded
    # to another store than the one owning the id, even with verified
    # overrun evidence already persisted: that store can never serve the
    # id, so settling it would leave its later evidence unreviewable.
    #
    # Required: every registration's actual source (itself, or its
    # `bound_source`) holds a verifiable local identity of its opened store,
    # equal to its declared owner and the durable claim; otherwise the
    # coordinator is refused at construction (ConfigError), before anything
    # is claimed or changed. No change notification interface is required:
    # automatic settled-evidence review is retired (owner decision, issue
    # 63). Later evidence stays in the source's store (with its durable
    # notice, services/evidence_changes.py) for a named `review_evidence`.
    # A registration replaced after construction (an earlier build) is not
    # served: every protected use refuses it.
    #
    # Optional: `binds_dispatch(d) -> bool`, local and synchronous: whether
    # the instance's store binds `d` as the dispatch of one of its requests.
    # An instance with it is only ever asked about dispatches it binds. Any
    # drive (recovery, a submission or a retry) reserves, holds, claims and
    # dispatches only records it answers True for, and recovery SELECTS
    # only such records (before the batch limit), from the instance's own
    # cursor.
    #
    # Optional with it: `executes_dispatch(d) -> bool` (whether the instance
    # would run `d` now, e.g. its provider still executes the quote `d` is
    # bound under). Any drive (submission, retry or recovery) takes
    # authority, funds or the dispatch for a record only if it answers True,
    # asked again before each such step; otherwise the record stays pending.
    #
    # admission_key(d) supplies an opaque compatibility key for verified
    # Gateway work. An empty key denotes no constraint (including unbound
    # requests). No external caller supplies a key.
    #
    # Records only awaiting Auth finalization (settled, not finalized) need
    # no provider call. Local request binding is still mandatory when registered.
    # Finalization reports a settlement already committed
    # in Balance; it moves no funds. A record of a CLAIMED id is reported
    # only by a coordinator on which the store owning that id is registered
    # (a coordinator configured for other services never reaches Auth for
    # it, whichever recovery group reads it). It is reported only for an attributable settlement
    # (`_finalizable_in`, the database's own definition): settled history
    # of another, an unknown or no recorded dispatcher stays unfinalized,
    # Auth's authorization and grant untouched, for an owner decision,
    # whichever entry point reaches it; so does any dispatched settlement
    # of an unclaimed id whose history refuses its dispatcher's claim
    # (`_unclaimed_conflict_in`, the rules of `_claim_owners`), and any
    # pre-dispatch settlement of an unclaimed id whose history refuses
    # every claim (`_unclaimed_refuses_every_claim_in`).


#: Recovery takes authority, funds or the dispatch for a record only in
#: these states (see MeteringService.binds_dispatch).
_RECOVERY_GUARDED = ("reserving", "reserved", "held", "claimed")
#: Owner-scoped recovery reads at most this many records per record it may
#: drive (`limit`), so other owners' records bound its work too.
_OWNED_SCAN_FACTOR = 4


class _RecoveryTurnUnavailable(Exception):
    """This coordinator cannot drive the guarded work at its cursor."""


class _TransientSelection(Exception):
    """The selection read failed without a definitive binding decision."""

#: Exactly the partial indexes' clause (metered_schema), so they are used.
_UNRESOLVED = UNRESOLVED_SQL
#: Owner-scoped recovery reads its records through these partial indexes
#: (metered_schema), each holding only what it selects, in rowid order.
_OWNED_BY_SERVICE = ("ix_metered_requests_unresolved_service",
                     f"{_UNRESOLVED} AND service_id = ?")
_FINALIZING_ANY = ("ix_metered_requests_finalizing", "state = 'settled' AND auth_finalized = 0")
#: The history `BalanceMetered._review_blocked_in` reports.
_BLOCKED_HISTORY = ("settled work of it dispatched to another store, to an unidentified one, "
                    "or with no dispatcher recorded")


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


#: Outcomes of one read of a registration's fixed binding and identity.
_VERIFIED, _CHANGED, _UNREADABLE = "verified", "changed", "unreadable"


class BalanceMetered:
    """The metered activity coordinator. Build only through explicit
    configuration, on a WRITABLE store, with the trusted metering services
    registered explicitly."""

    MAX_STEPS = 16
    RECOVERY_INTERVAL = 10.0
    RECOVERY_ITEM_TIMEOUT = 5.0
    #: Fresh reads of a registration's binding and identity allowed within
    #: ONE protected use when a read yields nothing verifiable (see
    #: `_owner_of`). A read naming another source or store refuses at once.
    IDENTITY_READS = 3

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
                or self._verify_fresh(service_id, "service id",
                                      lambda: self._service_id_verdict(service, service_id)) != _VERIFIED
            ):
                raise ConfigError(f"metering service {service_id!r} is misregistered")
            checked[service_id] = service
        self.config = config
        self.store = store
        self.services = checked
        self._service_ids = {id(service): sid for sid, service in checked.items()}
        #: Anything with AuthClient.introspect and AuthClient.metered_call.
        self.authority = authority or AuthClient(config.paths.auth_socket)
        #: Dispatch ids this coordinator is dispatching right now. Within
        #: this process, a concurrent drive does not ask `status` meanwhile
        #: (which would tombstone an id whose dispatch is still in flight).
        #: Across processes the service's tombstone keeps this safe anyway.
        self._inflight: set[str] = set()
        self._recovery: asyncio.Task[None] | None = None
        # A local scan can move past an unavailable item without consuming
        # the shared turn of a peer that is able to drive it.
        # Each value is (shared revision, scan position, round end, deferred rowid).
        self._local_recovery_progress: dict[str, tuple[int, int, int, int]] = {}
        self._server_lock = asyncio.Lock()
        # Fixed, trusted registration: (service instance, durable owner, its
        # actual source, the opened store connection that source held),
        # verified at construction (`_claim_owners`). An instance may not be
        # redirected to another store; replace it by constructing a newly
        # validated coordinator. Every protected use rereads and checks it.
        self._registrations: dict[str, tuple[Any, str, Any, Any]] = {}
        # Last: nothing above touches the store. Refused here, the
        # coordinator never exists, so it accepts, claims, drives and
        # settles nothing.
        # Discover dynamic hooks only once the actual source is known.
        self._binding_required: set[int] = set()
        self._gateway_sources: dict[int, Any] = {}
        self._execution_required: set[int] = set()
        self._usage_guarded: set[str] = set()
        self._claim_owners()

    def _requires_binding(self, service: Any) -> bool:
        # A registered capability remains mandatory even if its descriptor
        # later raises AttributeError or the hook disappears entirely.
        return (id(service) in self._binding_required
                or inspect.getattr_static(service, "binds_dispatch", None) is not None
                or getattr(service, "binds_dispatch", None) is not None)

    # -- service ownership -------------------------------------------------------

    @staticmethod
    def _read_owner(service: Any) -> str | None:
        """Read an actual store's local, fixed identity at this use; never
        infer or cache it. None (refused by every caller) if it is absent,
        raises or is malformed: an identity failure, not unavailability."""
        try:
            read = getattr(service, "recovery_owner", None)
            owner = read() if callable(read) else None
        except (AttributeError, RpcError, sqlite3.Error, OSError, ValueError, TypeError):
            return None
        return owner if isinstance(owner, str) and ID_RE.fullmatch(owner) else None

    @staticmethod
    def _local_identity(source: Any) -> tuple[str, Any] | None:
        """The actual source's existing local store identity and the store
        connection it is bound to: the `store_id` it loaded from its durable
        identity record when it opened that store, and that store's `db`.
        Read as the instance's own fixed metadata, never through a method,
        property or other hook, so nothing is discovered or executed. None
        (refused by every caller) if either is absent, unreadable or
        malformed. No query of the source's database."""
        try:
            fixed = vars(source)
            store_id, db = fixed.get("store_id"), fixed.get("db")
        except (TypeError, AttributeError, RpcError, sqlite3.Error, OSError, ValueError):
            return None
        if type(store_id) is not str or not ID_RE.fullmatch(store_id) or db is None:
            return None
        return store_id, db

    def _owner_of(self, service: Any) -> str | None:
        """The registered owner, only if `service`'s fixed registration is
        verified at THIS use against its actual source; None (refused by
        every caller) otherwise. Never rediscovers a forwarding connection
        and never relies on an earlier read.

        Each part is read afresh: the declared service id, the forwarder's
        `bound_source`, and the source's local identity and connection. A read naming another source
        or store, or a replaced connection, refuses at once. A read yielding
        nothing verifiable (unreadable, absent, malformed) is reported and
        that part is read again, at most `IDENTITY_READS` times in this use,
        with no await in between (`_verify_fresh`). So an intermittent read
        cannot refuse every protected use of a step merely because the step
        verifies more than once (before and after an await, and inside its
        transaction), while an identity that stays unverifiable is refused
        every time."""
        sid = self._service_ids.get(id(service))
        registered = self._registrations.get(sid)
        if registered is None or registered[0] is not service or self.services.get(sid) is not service:
            return None
        if self._verify_fresh(
                sid, "service id", lambda: self._service_id_verdict(service, sid)) != _VERIFIED:
            return None
        _, owner, source, db = registered
        if service is not source and self._verify_fresh(
                sid, "binding", lambda: self._binding_verdict(service, source)) != _VERIFIED:
            return None
        if self._verify_fresh(
                sid, "store identity",
                lambda: self._identity_verdict(source, owner, db)) != _VERIFIED:
            return None
        # Forwarded Gateway operations must still use the same checks as
        # the source verified above, including admission of new requests.
        if service is not source and self._needs_pin(source):
            for name in ("admission_key", "binds_dispatch", "executes_dispatch"):
                if self._verify_fresh(sid, name, lambda: self._gateway_hook_verdict(
                        service, source, name)) != _VERIFIED:
                    return None
        return owner

    @staticmethod
    def _read_gateway_hook(service: Any, source: Any, name: str):
        try:
            expected = getattr(source, name, None)
            actual = expected if service is source else getattr(service, name, None)
            if actual is None or expected is None:
                return _UNREADABLE, None
            if callable(expected) and (actual is expected or actual == expected):
                return _VERIFIED, expected
            return _CHANGED, None
        except (AttributeError, RpcError, sqlite3.Error, OSError, ValueError, TypeError, ConfigError):
            return _UNREADABLE, None

    @staticmethod
    def _gateway_hook_verdict(service: Any, source: Any, name: str) -> str:
        return BalanceMetered._read_gateway_hook(service, source, name)[0]

    def _hook(self, service: Any, name: str):
        """Use the verified callable itself. Never fetch it again after validation."""
        source = self._gateway_sources.get(id(service))
        if source is None:
            return getattr(service, name, None)
        for _ in range(self.IDENTITY_READS):
            verdict, hook = self._read_gateway_hook(service, source, name)
            if verdict == _VERIFIED:
                return hook
            if verdict == _CHANGED:
                raise RpcError("service_unavailable", "different Gateway capability")
            log.warning("metered: Gateway %s unreadable at point of use", name)
        raise RpcError("service_unavailable", "unverifiable Gateway capability")

    def _verify_fresh(self, sid: str, part: str, read: Callable[[], str]) -> str:
        for attempt in range(1, self.IDENTITY_READS + 1):
            verdict = read()
            if verdict == _VERIFIED:
                return verdict
            if verdict == _CHANGED:
                log.critical("metered: service %s: its %s names another source or store; "
                             "refused", sid, part)
                return verdict
            log.warning("metered: service %s: %s unverifiable at this use (read %d of %d)",
                        sid, part, attempt, self.IDENTITY_READS)
        return _UNREADABLE

    @staticmethod
    def _service_id_verdict(service: Any, sid: str) -> str:
        try:
            actual = getattr(service, "service_id", None)
        except (AttributeError, RpcError, sqlite3.Error, OSError, ValueError, TypeError, ConfigError):
            return _UNREADABLE
        if not isinstance(actual, str) or not SERVICE_ID_RE.fullmatch(actual):
            return _UNREADABLE
        return _VERIFIED if actual == sid else _CHANGED

    @staticmethod
    def _pin_verdict(service: Any, pin: str) -> str:
        try:
            actual = getattr(service, "balance_pin", None)
        except (AttributeError, RpcError, sqlite3.Error, OSError, ValueError, TypeError):
            return _UNREADABLE
        if not actual:
            return _UNREADABLE
        return _VERIFIED if actual == pin else _CHANGED

    @staticmethod
    def _binding_verdict(service: Any, source: Any) -> str:
        """One fresh read of a forwarder's binding: its actual backing source
        exposed as local metadata, not a discovery hook.

        Only a registration bound to a distinct source is checked here, so
        an absent reference (attribute missing or None) names no source at
        all: it is nothing verifiable at this read (`_UNREADABLE`, read
        again and refused if it stays absent), never evidence of another
        binding. Only a present reference to another object is `_CHANGED`
        and refused at once."""
        try:
            bound = getattr(service, "bound_source", None)
        except (RpcError, sqlite3.Error, OSError, ValueError, TypeError):
            return _UNREADABLE
        if bound is None:
            return _UNREADABLE
        return _VERIFIED if bound is source else _CHANGED

    def _identity_verdict(self, source: Any, owner: str, db: Any) -> str:
        """One fresh read of the actual source's local identity."""
        local = self._local_identity(source)
        if local is None:
            return _UNREADABLE
        store_id, held = local
        return _VERIFIED if store_id == owner and held is db else _CHANGED

    @staticmethod
    def _actual_source(service: Any) -> Any | None:
        """At registration only: the source holding the instance's store, the
        instance itself or the one it names as `bound_source`. None if that
        reference cannot be read."""
        try:
            bound = getattr(service, "bound_source", None)
        except (RpcError, sqlite3.Error, OSError, ValueError, TypeError):
            return None
        if bound is None and inspect.getattr_static(service, "bound_source", None) is not None:
            return None
        return service if bound is None else bound

    def _claim_owners(self) -> None:
        """Establish, in ONE write transaction (all or nothing; concurrent
        setups serialize on the write lock), that every registered service
        is served from the one store bound to its id: every instance names
        its durable store (`recovery_owner`) and claims its service id for
        that store if unclaimed, or must name the store that claimed it.
        ConfigError otherwise, with nothing written. The rule is the same
        for every kind of instance.

        An unclaimed id is claimed only if every record of it that the
        Balance store already holds is verifiably the instance's store's
        (`_history_conflict_in`): otherwise (an incompatible historical
        configuration, e.g. two stores that served the id before ownership
        was recorded) the coordinator is refused with an owner-action error
        BEFORE anything is claimed, accepted or changed: records, evidence,
        receipts and holds stay exactly as they are. Nothing is assigned to
        whichever store opens first, nothing is migrated, and no store is
        served for recovery of part of the id's work. Reopening the store
        that claimed the id (a restart) is the same owner, but is refused
        the same way, before anything changes, while SETTLED work of the id
        has no verifiable path to review of its later evidence
        (`_review_blocked_in`; e.g. an earlier build claimed the id but
        another, or an unidentified, instance dispatched under it).
        Unresolved work without a verifiable dispatcher does not refuse a
        restart: it is kept as it is (hold and evidence) for an owner
        decision. Check attribution when handling each pending row, without
        counting the entire backlog during registration.

        Refused the same way, with nothing written: a registration whose
        actual source (itself, or its `bound_source`) holds no verifiable
        local identity of its opened store, or one other than its declared
        and claimed owner. No change notification interface is required
        (automatic settled-evidence review is retired, issue 63)."""
        pending_services = []
        owners: dict[str, str] = {}
        checked_sources = {}
        with transaction(self.store.db) as conn:
            for service_id, service in sorted(self.services.items()):
                def read_owner():
                    nonlocal owner
                    owner = self._read_owner(service)
                    return _VERIFIED if owner is not None else _UNREADABLE

                owner = None
                self._verify_fresh(service_id, "declared recovery owner", read_owner)
                if owner is None:
                    raise ConfigError(
                        f"metering service {service_id} names no durable store "
                        "(recovery_owner), or its identity cannot be read")
                owners[service_id] = owner
                source = self._actual_source(service)
                for _ in range(self.IDENTITY_READS - 1):
                    if source is not None:
                        break
                    log.warning("metered %s: registration source unavailable, retrying", service_id)
                    source = self._actual_source(service)
                checked_sources[service_id] = source
                needs_pin = self._needs_pin(source) or self._needs_pin(service)
                if self.config.is_production:
                    if needs_pin:
                        raise ConfigError("Gateway inference cannot register in production")
                    if isinstance(source, SyntheticMeteringService) or isinstance(service, SyntheticMeteringService):
                        raise ConfigError("Synthetic metering cannot register in production")
                if needs_pin:
                    # A single verified sample per capability suffices here.
                    # Never require two consecutive successful accessor reads.
                    for name in ("admission_key", "binds_dispatch", "executes_dispatch"):
                        if self._verify_fresh(service_id, name, lambda: self._gateway_hook_verdict(
                                service, source, name)) != _VERIFIED:
                            raise ConfigError("incomplete Gateway admission capabilities "
                                              "or forwarder must expose the bound Gateway checks")
                    self._binding_required.add(id(service))
                    self._gateway_sources[id(service)] = source
                    self._execution_required.add(id(service))
                    try:
                        pin = self.store.gateway_ledger_pin()
                    except (OSError, sqlite3.Error, SchemaError) as exc:
                        raise ConfigError("cannot verify Balance ledger") from exc
                    if pin != getattr(source, "balance_pin", None) or self._verify_fresh(
                            service_id, "Balance ledger pin",
                            lambda: self._pin_verdict(service, pin)) != _VERIFIED:
                        raise ConfigError("Gateway belongs to another Balance ledger")
                else:
                    try:
                        if self._requires_binding(service):
                            self._binding_required.add(id(service))
                            if (inspect.getattr_static(service, "executes_dispatch", None) is not None
                                    or getattr(service, "executes_dispatch", None) is not None):
                                self._execution_required.add(id(service))
                    except (OSError, sqlite3.Error, RpcError, TypeError, ValueError) as exc:
                        raise ConfigError("cannot determine metering service capabilities") from exc
                claimed = self._claimed_in(conn, service_id)
                if claimed is not None:
                    if owner != claimed:
                        raise ConfigError(
                            f"service {service_id} is served by another Gateway store or "
                            "metering store on this Balance store; only one may serve it")
                    if self._review_blocked_in(conn, service_id, owner):
                        raise ConfigError(self._owner_decision(service_id, _BLOCKED_HISTORY))
                    # Outstanding dispatches are verified individually before
                    # recovery. Avoid joining every pending row under a write lock.
                    if conn.execute(
                        "SELECT 1 FROM metered_requests INDEXED BY ix_metered_requests_unresolved_service "
                        f"WHERE {_UNRESOLVED} AND service_id = ? LIMIT 1", (service_id,)
                    ).fetchone():
                        pending_services.append(service_id)
                        if self._unclaimed_conflict_in(conn, service_id, owner):
                            log.critical("metered: pending work for %s has missing, unknown or "
                                         "contradictory dispatcher evidence; owner decision required",
                                         service_id)
                    continue
                conflict = self._history_conflict_in(conn, service_id, service, owner)
                if conflict is not None:
                    raise ConfigError(self._owner_decision(service_id, conflict))
                conn.execute(
                    "INSERT INTO metered_service_owners (service_id, owner_id, created_at) "
                    "VALUES (?, ?, ?)", (service_id, owner, utc_now()),
                )
            # Bind each registration to its actual source and the local store
            # identity that source holds for its opened store, before any
            # ownership claim commits: it must equal the declared owner and
            # the durable claim (checked again at every use by `_owner_of`).
            registrations: dict[str, tuple[Any, str, Any, Any]] = {}
            for sid, service in sorted(self.services.items()):
                owner = owners[sid]
                # Use the same verified source for registration and pin checks.
                source = checked_sources[sid]
                local = None

                def read_local():
                    nonlocal local
                    local = self._local_identity(source) if source is not None else None
                    if local is None:
                        return _UNREADABLE
                    return _VERIFIED if local[0] == owner else _CHANGED

                if (self._verify_fresh(sid, "registration store identity", read_local) != _VERIFIED
                        or self._claimed_in(conn, sid) != owner):
                    raise ConfigError(
                        f"metering service {sid}: its actual source (itself or its "
                        "bound_source) holds no verifiable local store identity of its "
                        "opened store, or it names another store than the one registered "
                        "and claimed")
                registrations[sid] = (service, owner, source, local[1])
                if (id(service) in self._gateway_sources
                        or inspect.getattr_static(source, "guard_usage_evidence", None) is not None):
                    self._usage_guarded.add(sid)
            self._registrations = registrations
            # Trusted registration only. No schema work during recovery.
            self._shared_exclusions = sorted(self.services)
            self._shared_range = self._prepare_shared_range(conn, [
                sid for sid in self._shared_exclusions
                if self._requires_binding(self.services[sid])])
        for sid in pending_services:
            log.info("metered: pending work for %s; dispatcher attribution checked at each use", sid)

    @staticmethod
    def _prepare_shared_range(conn: sqlite3.Connection, owned: list[str]) -> tuple[str, str, tuple]:
        """SQLite stores equal index keys in rowid order. Index only pending
        work outside the configured owning stores, so the shared cursor
        never has to scan their backlog. Reuse across coordinators and
        restarts with the same exclusions, independent of arrivals."""
        where = f"{_UNRESOLVED} = 1"
        index = "ix_metered_shared_pending"
        if owned:
            # SQLite index DDL has no bind parameters. Only literal service
            # IDs from trusted setup (no quotes, escapes or delimiters).
            if any(type(s) is not str or not SERVICE_ID_RE.fullmatch(s) for s in owned):
                raise ConfigError("invalid recovery service id")
            ids = ",".join(f"'{s}'" for s in owned)
            index += "_" + hashlib.sha256(ids.encode()).hexdigest()
            where += f" AND service_id NOT IN ({ids})"
        conn.execute(f"CREATE INDEX IF NOT EXISTS {index} ON metered_requests({_UNRESOLVED}) "
                     f"WHERE {where}")
        return index, where, ()

    #: Not yet dispatched (no dispatcher can exist yet).
    _PRE_DISPATCH = ("reserving", "reserved", "held", "claimed", "cancelling")

    @staticmethod
    def _owner_decision(service_id: str, conflict: str) -> str:
        """The local owner-action error of an incompatible history."""
        return (
            f"service {service_id} cannot be served from this store: this Balance "
            f"store holds {conflict}. Serving it would leave that work and its "
            "later evidence without a verifiable path to settlement or review. "
            "Nothing was claimed or changed; records, evidence and holds are kept. "
            "Only one store may serve a service, and this historical "
            "configuration needs an owner decision")

    @staticmethod
    def _review_blocked_in(conn: sqlite3.Connection, service_id: str, owner: str) -> bool:
        """Whether SETTLED work of `service_id` has no verifiable path to
        review of its later evidence from the store `owner`: a settled
        record whose recorded dispatcher is another store, unknown (NULL),
        or absent (or was recorded only after settlement). Only its
        dispatcher could show later evidence about it, and review asks no
        one else (`review_evidence`). The one exception is a record settled
        at zero before any dispatch, shown only by the provenance recorded
        in its transition (`predispatch_settled`, and no dispatcher row).

        One indexed lookup of the durable indicator the database maintains
        in the transaction of every settlement, claim and dispatcher record
        (`metered_review_blocks`, metered_schema.py): bounded whatever the
        settled history, and seen at once by every coordinator."""
        return conn.execute(
            "SELECT 1 FROM metered_review_blocks WHERE service_id = ? AND owner_id = ? "
            "LIMIT 1", (service_id, owner),
        ).fetchone() is not None

    def _history_conflict_in(self, conn: sqlite3.Connection, service_id: str,
                             service: Any, owner: str) -> str | None:
        """Why the store `owner` (named by `service`) cannot claim the
        unclaimed `service_id`, or None. Any record of the id that may have
        run, unless its recorded dispatcher is `owner`: one dispatched to
        another store or to an unidentified one (NULL), or with no
        dispatcher recorded (an earlier build's; dispatching or settled),
        whether settled or not, since only its dispatcher could answer for
        it or show later evidence about it. Any unresolved record not yet
        dispatched that the instance does not bind in its own store (an
        instance without `binds_dispatch` binds none).
        Cancelled and denied records never ran and are no conflict; nor
        does a record settled at zero before any dispatch (a closed gate at
        `claimed`), but only with the provenance recorded in that very
        transition (`predispatch_settled`): its settlement reason alone
        proves nothing, since a store may answer "not dispatched" with any
        reason.

        The one full read of the id's history, once, when the id is first
        claimed; afterwards the database keeps the settled part current
        (`_review_blocked_in`)."""
        binding = self._requires_binding(service)
        for record in conn.execute(
            "SELECT r.*, o.request_id IS NOT NULL AS dispatch_recorded, "
            f"{settled_before_dispatch('r')} AS unsent_receipt, "
            f"CASE WHEN {dispatch_matches('r','o')} THEN o.owner_id END AS dispatcher "
            "FROM metered_requests r "
            "LEFT JOIN metered_dispatch_owners o "
            "ON o.account_id = r.account_id AND o.request_id = r.request_id "
            "WHERE r.service_id = ? AND r.state NOT IN ('cancelled', 'denied')",
            (service_id,),
        ):
            if record["dispatch_recorded"]:
                if record["dispatcher"] != owner:
                    return "work of it dispatched to another store or to an unidentified one"
                if record["predispatch_settled"] == 1 or (
                        record["state"] == "settled" and record["dispatcher_settled"] != 1):
                    # Settled before any dispatch, or settled without the
                    # provenance that its dispatcher was recorded by then
                    # (e.g. recorded after the settlement by a writer
                    # without the database's guard, before the id was
                    # claimed, whatever its timestamp): that attribution
                    # verifies nothing and never establishes review
                    # authority (the same definition as the database's,
                    # metered_schema._unattributable).
                    return ("work of it whose dispatcher is not shown to be recorded "
                            "before its settlement")
                continue
            if record["unsent_receipt"]:
                continue                     # never sent to any store
            if record["state"] not in self._PRE_DISPATCH:
                return "work of it dispatched with no dispatcher recorded"
            if not (binding and self._binds(service, record)):
                return "unresolved work of it that this store does not bind"
        return None

    @staticmethod
    def _claimed_in(conn: sqlite3.Connection, service_id: str) -> str | None:
        row = conn.execute(
            "SELECT owner_id FROM metered_service_owners WHERE service_id = ?", (service_id,),
        ).fetchone()
        return None if row is None else row["owner_id"]

    def _registered(self, conn: sqlite3.Connection, service_id: str) -> MeteringService | None:
        """The instance registered here for `service_id`, only if the id is
        claimed and its fixed source still names the store that claimed it.
        Checked at every use, from durable state, so a coordinator built before the
        claim (of an earlier build: every coordinator of this one claims its
        ids at construction, or is refused), or with an instance of another
        store, never records, reserves, claims, dispatches or polls for it.
        An unclaimed id is served by no instance, whatever its hooks: its
        history may not be verifiably any store's (see `_claim_owners`).

        The settled-history boundary of a registration is re-checked here
        too, at every use and for every instance, including those verified
        at construction: settled work of the id that has no verifiable path
        to review (e.g. settled meanwhile by another process of an earlier
        build) stops this coordinator serving the id at once, exactly as it
        would refuse its next restart. One indexed lookup
        (`_review_blocked_in`), never a scan of settled history."""
        service = self.services.get(service_id)
        if service is None:
            return None
        owner = self._owner_of(service)
        if owner is None:
            log.critical("metered: service %s names no verifiable store; not served here",
                         service_id)
            return None
        claimed = self._claimed_in(conn, service_id)
        if claimed is None or owner != claimed:
            log.critical("metered: service %s is not owned by this store; not served here",
                         service_id)
            return None
        if self._review_blocked_in(conn, service_id, owner):
            # The same boundary as a registration, from durable state, at
            # every use: never cached, since history can change after
            # construction.
            log.critical("metered: service %s has settled work without a verifiable "
                         "review path; not served here, owner decision needed", service_id)
            return None
        return service

    # -- identity --------------------------------------------------------------

    def _require_enabled(self) -> None:
        if not balance_account_metered_enabled(self.config):
            raise RpcError("denied")

    async def verify(self, token: object, source_ip: object) -> VerifiedPayer:
        self._require_enabled()
        ids = await verify_payer(self.authority, BALANCE_METERED_CAPABILITY, token, source_ip)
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
            if expected in ("reserving", "reserved", "held") and not self._verified_step(conn, row):
                return False
            if "cancelling" in (expected, new) and not self._may_cancel(conn, self._current(conn, row)):
                return False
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
            service = self._registered(conn, quote["service_id"])
            if service is None:
                # This store does not own the service (another one does, or
                # none does): nothing is recorded here.
                raise RpcError("service_unavailable")
            if not _gate_open_in(conn, quote["service_id"]):
                # New risky metered work stays blocked until an owner
                # resolves the service's open incident(s).
                raise RpcError("service_gated")
            admission_key = self._admission_key_in(conn, service, intent)
            available = available_in(conn, intent)
            if intent["max_amount"] > available:
                raise RpcError("insufficient_funds")
            now = utc_now()
            conn.execute(
                "INSERT INTO metered_requests (account_id, request_id, intent_digest, "
                "execution_id, token_id, payer_account_id, service_id, quote_id, "
                "request_ref, asset_code, max_amount, beneficiary_account_id, dispatch_id, "
                "state, created_at, updated_at, admission_key) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,'reserving',?,?,?)",
                (
                    intent["account_id"], intent["request_id"], digest,
                    intent["execution_id"], payer.token_id, intent["payer_account_id"],
                    intent["service_id"], intent["quote_id"], intent["request_ref"],
                    intent["asset_code"], intent["max_amount"],
                    intent["beneficiary_account_id"], dispatch_id(intent), now, now, admission_key,
                ),
            )
            return conn.execute(
                "SELECT * FROM metered_requests WHERE account_id = ? AND request_id = ?",
                (intent["account_id"], intent["request_id"]),
            ).fetchone()

    @staticmethod
    def _needs_pin(service: Any) -> bool:
        return bool(getattr(service, "requires_ledger_pin", False) or hasattr(type(service), "balance_pin"))

    def _admission_key_in(self, conn: sqlite3.Connection, service: Any,
                          intent: dict[str, Any]) -> str:
        """Two index ranges, serialized with insertion. A missing historical
        key is incompatible. An explicitly unbound request constrains nothing."""
        hook = self._hook(service, "admission_key")
        if hook is None:
            if BalanceMetered._needs_pin(service):
                raise RpcError("service_unavailable", "missing_admission_check")
            return ""
        d = {"dispatch_id": dispatch_id(intent),
             **{k: intent[k] for k in ("service_id", "quote_id", "request_ref", "asset_code",
                                       "max_amount", "beneficiary_account_id")}}
        key = hook(d)
        if key == "":
            return ""
        if not isinstance(key, str) or not re.fullmatch("[a-f0-9]{64}", key):
            raise RpcError("service_unavailable", "invalid_admission_key")
        for op in ("<", ">"):
            if conn.execute(
                "SELECT 1 FROM metered_requests INDEXED BY ix_metered_unsent_terms "
                f"WHERE service_id = ? AND {UNSENT_SQL} AND admission_key <> '' "
                f"AND admission_key {op} ? LIMIT 1", (intent["service_id"], key)
            ).fetchone():
                raise RpcError("service_unavailable", "incompatible_pending_work")
        return key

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
            if statement["kind"] == "final":
                # Earlier settlement attempts may have recorded the same
                # final as a whole-answer conflict without a statement digest.
                ref_digest = answer_digest({"unverified_final": statement})
                legacy_key = f"conflicting_evidence:{row['account_id']}:{row['request_id']}:{ref_digest}"
                if conn.execute(
                    "SELECT 1 FROM metered_incidents WHERE dedupe_key = ?", (legacy_key,),
                ).fetchone() is not None:
                    known.add(digest)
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
            current = self._current(conn, row)
            if not self._reviewable_dispatch_in(conn, current):
                return
            self._answer_incident_in(conn, current, kind, answer)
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
        if not matches_reply(result, AUTH_OUTCOMES, row["reservation_id"], extra,
                             flow="metered", intent_digest=row["intent_digest"]):
            log.error("metered %s: malformed or mismatched %s reply; state kept",
                      row["request_id"], verb)
            return None
        if result["outcome"] in ("conflict", "unknown"):
            log.critical("metered %s: Auth answered %s to %s; state kept for review",
                         row["request_id"], result["outcome"], verb)
            return None
        return result

    def _verified_step(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        current = self._current(conn, row)
        if current is None or dict(current) != dict(row):
            return False
        # Recording Auth's completed action needs the same owner and request.
        # Provider readiness is checked separately before taking the next step.
        service = self._registered(conn, current["service_id"])
        return service is not None and (not self._requires_binding(service)
                                        or self._binds(service, current))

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
                current = self._current(conn, row)
                if current is None or (current["state"] == "reserving"
                                       and not self._verified_step(conn, row)):
                    return False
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
                if not self._verified_step(conn, row):
                    return False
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

    def _may_cancel(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        sid = row["service_id"]
        owner = self._claimed_in(conn, sid)
        if (owner is None or self._review_blocked_in(conn, sid, owner)
                or self._dispatched_by_in(conn, row)[0]):
            log.critical("metered: cancellation held for owner review: %s", sid)
            return False
        return True

    async def _cancel(self, row: sqlite3.Row) -> bool:
        with transaction(self.store.db, immediate=False) as conn:
            current = self._current(conn, row)
            if current["state"] != "cancelling":
                return True
            if not self._may_cancel(conn, current):
                return False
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
            if expected == "held" and not self._verified_step(conn, row):
                return False
            if not self._may_cancel(conn, current):
                return False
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
        the caller's transaction. From `claimed` (a closed gate, before any
        dispatch) the pre-dispatch provenance is part of the very UPDATE
        that makes the transition (`predispatch_settled`): the database
        accepts it nowhere else, so it commits, or rolls back, with it."""
        void_id = self._void_in(conn, current, refs={
            "metered_request": current["request_id"], "quote": current["quote_id"],
            "dispatch": current["dispatch_id"],
        })
        proof = ({"predispatch_settled": 1} if expected == "claimed"
                 else self._dispatcher_proof_in(conn, current))
        if not self._transition_in(
            conn, current, expected, "settled", settlement_basis="not_dispatched",
            actual_cost=0, charged_amount=0, reason=reason, void_operation_id=void_id,
            **proof,
        ):
            raise LedgerInvariantError("metered request changed while settling")

    def _dispatcher_proof_in(self, conn: sqlite3.Connection,
                             current: sqlite3.Row) -> dict[str, Any]:
        """For the UPDATE that makes `current`'s `dispatching -> settled`
        transition, in the caller's transaction: the provenance that its
        dispatcher row exists at the settlement (`dispatcher_settled`), if
        one is recorded. The database accepts it only in that UPDATE and
        requires it there (metered_schema), so it commits or rolls back
        with the settlement; review authority never depends on clocks."""
        recorded, _ = self._dispatched_by_in(conn, current)
        if not recorded:
            return {}
        return {"dispatcher_settled": 1,
                "settled_by": self._owner_of(self.services.get(current["service_id"]))}

    # -- dispatch and evidence -----------------------------------------------------

    @staticmethod
    def _dispatched_by_in(conn: sqlite3.Connection,
                          row: sqlite3.Row) -> tuple[bool, str | None]:
        """(whether the record's dispatch has a recorded dispatcher, that
        dispatcher): the store named by the instance it was sent to, or None
        if an earlier build sent it to an instance that named no store
        (`metered_dispatch_owners`)."""
        found = conn.execute(
            "SELECT owner_id, dispatch_id FROM metered_dispatch_owners WHERE account_id = ? "
            "AND request_id = ?", (row["account_id"], row["request_id"]),
        ).fetchone()
        if found is None:
            return (row["dispatched_to"] is not None, None)
        if found["dispatch_id"] != row["dispatch_id"] or row["dispatched_to"] not in (
                None, found["owner_id"]):
            return True, None
        return True, found["owner_id"]

    def _attributed_in(self, conn: sqlite3.Connection, row: sqlite3.Row,
                       service: Any) -> bool:
        """Whether `service` (an instance `_service` returned for the record)
        is shown to be the one its dispatch was sent to, so that its
        negative answer ("never received", "not dispatched") is definitive
        evidence about that dispatch: only if a dispatcher is recorded and
        the instance names that store. Without one (an earlier build's
        dispatch, absent or NULL), nothing establishes who ran it: not the
        instance's request binding, the current owner of the id, nor the
        record's age."""
        recorded, dispatcher = self._dispatched_by_in(conn, row)
        return recorded and dispatcher is not None and self._owner_of(service) == dispatcher

    def _reviewable_dispatch_in(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        """A recorded dispatcher alone never authorizes a capture. Require
        the registered owner and its dispatch binding in this transaction."""
        return self._service(row, conn) is not None

    def _unverified_dispatch_in(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        """Whether the record was (or may have been) dispatched but its
        dispatcher is not established: none recorded past `claimed`, or
        recorded as unknown (NULL). Such a record is never asked about,
        released, captured, dispatched again or reviewed; it is kept, hold
        and evidence intact, for an owner decision."""
        recorded, dispatcher = self._dispatched_by_in(conn, row)
        if recorded:
            return dispatcher is None
        return row["state"] not in self._PRE_DISPATCH

    def _service(self, row: sqlite3.Row, conn: sqlite3.Connection | None = None,
                 *, require_read: bool = False) -> MeteringService | None:
        """The instance that may be asked about (or run) the record's
        dispatch, or None (not asked; the record is kept as it is).

        Always an instance served here for the id (`_registered`: its
        store claimed the id). Once dispatched, the record names the store
        responsible for its outcome (`metered_dispatch_owners`, committed
        with `claimed -> dispatching`): only an instance naming that store
        is asked, whichever coordinator asks, before or after settlement
        (its later evidence is reviewed the same way). A dispatched record
        whose dispatcher is absent (an earlier build recorded none) or
        unknown (NULL) has no established dispatcher: no instance is asked
        about it (see `_unverified_dispatch_in`). An instance that binds
        its dispatches must also bind this one."""
        db = self.store.db if conn is None else conn
        if self._unverified_dispatch_in(db, row):
            log.critical("metered %s: dispatched with no verifiable dispatcher (none "
                         "recorded, or unknown); nothing is asked, released or charged; "
                         "hold and evidence kept for an owner decision", row["request_id"])
            return None
        service = self._registered(db, row["service_id"])
        if service is None:
            log.error("metered %s: service %s not served here; held for review",
                      row["request_id"], row["service_id"])
            return None
        recorded, dispatcher = self._dispatched_by_in(db, row)
        if recorded and self._owner_of(service) != dispatcher:
            log.critical("metered %s: dispatched to another store; not asked here, "
                         "state kept", row["request_id"])
            return None
        if (self._requires_binding(service)
                and not self._binds(service, row, require_read=require_read)):
            log.critical("metered %s: the registered service does not bind this dispatch; "
                         "not asked, state kept", row["request_id"])
            return None
        return service

    def _metering_operation(self, service: Any, name: str):
        """Resolve a delegated operation without retrying its execution."""
        if id(service) in self._gateway_sources:
            for _ in range(self.IDENTITY_READS):
                try:
                    operation = getattr(service, name, None)
                except (AttributeError, sqlite3.Error, OSError, RpcError, ConfigError, TypeError, ValueError):
                    continue
                if callable(operation):
                    return operation
            raise RpcError("service_unavailable", "unreadable Gateway operation")
        return getattr(service, name)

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
            if self._service(current, conn) is not service:
                # Re-checked with the transition (one write transaction): a
                # store that claimed the id meanwhile is seen here, and
                # nothing is dispatched through this one.
                return False
            if not _gate_open_in(conn, row["service_id"]):
                self._settle_zero_in(conn, current, "claimed", "service_gated")
                return True
            dispatcher = self._owner_of(service)
            if dispatcher is None:
                log.critical("metered %s: the service names no verifiable store now; "
                             "nothing dispatched, state kept", row["request_id"])
                return False
            # The transition names the store this dispatch is sent to, and
            # the database records it as the one responsible for its outcome
            # (`metered_dispatch_owners`, see `_service`) in that same
            # statement; it refuses a transition that names none.
            if not self._transition_in(conn, current, "claimed", "dispatching",
                                       dispatched_to=dispatcher):
                raise LedgerInvariantError("metered request changed while dispatching")
        self._inflight.add(d["dispatch_id"])
        try:
            # A copy: what the service does with it cannot change what the
            # answer is checked against.
            answer = await self._metering_operation(service, "dispatch")(dict(d))
        except (RpcError, sqlite3.OperationalError, OSError, AttributeError, ConfigError) as exc:
            reason = exc.code if isinstance(exc, RpcError) else type(exc).__name__
            log.warning("metered %s: dispatch outcome unknown (%s); hold kept",
                        row["request_id"], reason)
            return False
        finally:
            self._inflight.discard(d["dispatch_id"])
        return self._apply(row, answer, d["dispatch_id"], digest, dispatched=True)

    async def _poll(self, row: sqlite3.Row) -> bool:
        """From `dispatching`: ask `status` only. Never dispatches again.

        If verified overrun evidence is already persisted (an earlier
        settlement attempt failed after committing it), settlement is retried
        from that evidence, without asking the service: it is bound to it.
        Never for a dispatch without a verifiable dispatcher (absent or
        unknown), nor for one recorded to a store that does not own the id
        (see `_commit_settlement`): nothing is captured, released or asked;
        kept as it is."""
        if row["dispatch_id"] in self._inflight:
            return False
        if self._unverified_dispatch_in(self.store.db, row):
            log.critical("metered %s: dispatched with no verifiable dispatcher (none "
                         "recorded, or unknown); nothing is asked, released or charged; "
                         "hold and evidence kept for an owner decision", row["request_id"])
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
            answer = await self._metering_operation(service, "status")(dict(d))
        except (RpcError, sqlite3.OperationalError, OSError, AttributeError, ConfigError) as exc:
            reason = exc.code if isinstance(exc, RpcError) else type(exc).__name__
            log.warning("metered %s: status unknown (%s); hold kept",
                        row["request_id"], reason)
            return False
        return self._apply(row, answer, d["dispatch_id"], digest)

    @staticmethod
    def _is_about(answer: Any, ref: str, digest: str) -> bool:
        return (
            isinstance(answer, dict)
            and answer.get("dispatch_id") == ref
            and answer.get("dispatch_digest") == digest
        )

    def _apply(self, row: sqlite3.Row, answer: Any, ref: str, digest: str, *,
               dispatched: bool = False) -> bool:
        """Apply a correlated, well-formed answer; anything else changes no
        funds. A correlated but malformed answer is recorded as ambiguous
        evidence (an incident); an uncorrelated one cannot be attributed and
        is only logged. `dispatched`: the answer of the one dispatch call
        itself (from the instance the dispatch was sent to)."""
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
            # Keep the source evidence locked through the Balance commit.
            with ExitStack() as evidence_guards, transaction(self.store.db) as conn:
                current = self._current(conn, row)
                if current["state"] != "dispatching":
                    if (current["state"] == "settled" and current["dispatch_id"] == ref
                            and current["settlement_basis"] != "not_dispatched"
                            and self._reviewable_dispatch_in(conn, current)):
                        # A refusal that raced a concurrent usage settlement
                        # contradicts it: recorded, never applied; receipt unchanged.
                        self._answer_incident_in(conn, current, "conflicting_evidence", answer)
                    return True
                service = self._service(current, conn)
                if service is None or (
                        not dispatched
                        and not self._attributed_in(conn, current, service)):
                    # A negative answer voids the hold: applied only if the
                    # instance that gave it is shown to be the one the
                    # dispatch was sent to (its recorded store), checked
                    # with the void (one transaction). Otherwise it stays
                    # pending until attributable evidence or an owner
                    # decision.
                    log.critical("metered %s: negative answer not attributable to the "
                                 "dispatcher; not applied, hold kept", row["request_id"])
                    return False
                if self._pending_overrun_in(conn, current) is not None:
                    # Verified overrun evidence is already persisted: this
                    # answer contradicts it. Recorded, never applied.
                    self._answer_incident_in(conn, current, "conflicting_evidence", answer)
                    return False
                _, _, source, _ = self._registrations[current["service_id"]]
                try:
                    guard = getattr(source, "guard_not_dispatched", None)
                    confirmed = evidence_guards.enter_context(guard(ref, digest, reason)) if callable(guard) else None
                except (AttributeError, OSError, RpcError, sqlite3.Error):
                    confirmed = None
                if confirmed is False:
                    self._answer_incident_in(conn, current, "conflicting_evidence", answer)
                if confirmed is not True:
                    log.warning("metered %s: durable refusal not confirmed; hold kept", current["request_id"])
                    return False
                self._settle_zero_in(conn, current, "dispatching", reason)
            return True
        try:
            statements = check_statements(answer["statements"])
        except InvalidMeteredIntent:
            self._flag(row, "ambiguous_evidence", answer)
            return False
        return self._settle_usage(row, ref, statements)

    def _stored_dispatch(self, guards: ExitStack, row: sqlite3.Row, ref: str,
                         digest: str) -> dict[str, Any] | None:
        _, _, source, _ = self._registrations[row["service_id"]]
        try:
            guard = getattr(source, "guard_stored_dispatch", None)
            answer = guards.enter_context(guard(ref, digest)) if callable(guard) else None
        except (AttributeError, sqlite3.Error, RpcError, OSError):
            return None
        return answer if self._is_about(answer, ref, digest) else None

    def _settle_usage(self, row: sqlite3.Row, ref: str,
                      statements: list[dict[str, Any]]) -> bool:
        """Settle on verified usage evidence, in two steps.

        (a) Confirm the reported final against the registered evidence store
        when the service supports a durable snapshot. Evidence first,
        committed on its own: an overrun incident (the
        verified cost, the PROPOSED charge = the held maximum, the full
        unfunded difference) and every additional or conflicting statement,
        with their outbox events. From here the service's gate is closed,
        whatever happens to the money. If overrun evidence of this activity
        was already persisted by an earlier attempt, the settlement stays
        bound to it and this answer's differing statements are recorded as
        conflicting evidence.

        (b) The money: see _commit_settlement."""
        with ExitStack() as evidence_guards, transaction(self.store.db) as conn:
            current = self._current(conn, row)
            if current["state"] != "dispatching":
                if (current["state"] == "settled" and current["dispatch_id"] == ref
                        and self._reviewable_dispatch_in(conn, current)):
                    # A reply that raced a concurrent settlement: keep any
                    # contradictory content durable; the receipt is unchanged.
                    self._record_statements_in(
                        conn, current, ref, statements, bound_id=current["evidence_id"],
                        bound_digest=current["evidence_digest"],
                    )
                return True
            if not self._reviewable_dispatch_in(conn, current):
                return False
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
                overrun = final["actual_cost"] > maximum
                if overrun or current["service_id"] in self._usage_guarded:
                    bound = self._bound_dispatch(current)
                    if bound is None:
                        return False
                    stored = self._stored_dispatch(evidence_guards, current, ref, bound[1])
                    if stored is None:
                        return False
                    try:
                        stored_final = (check_statements(stored.get("statements"))[0]
                                        if stored.get("outcome") == "final" else None)
                    except InvalidMeteredIntent:
                        stored_final = None
                    if stored_final is None:
                        # Keep the unverified final in the existing answer
                        # namespace, so a later verified overrun may still
                        # bind to the same statement. Do not duplicate a
                        # final already recorded as statement evidence.
                        if conn.execute(
                            "SELECT 1 FROM metered_incidents WHERE account_id = ? "
                            "AND request_id = ? AND evidence_digest = ?",
                            (current["account_id"], current["request_id"],
                             evidence_digest(ref, final)),
                        ).fetchone() is None:
                            self._answer_incident_in(
                                conn, current, "conflicting_evidence", {"unverified_final": final},
                            )
                        # A whole-list answer can exceed the detail limit
                        # and repeat statements across overlapping replies.
                        # Retain each distinct amendment under its own digest,
                        # with no verified final bound to these observations.
                        self._record_statements_in(
                            conn, current, ref, statements[1:], bound_id=None, bound_digest=None,
                        )
                        return False
                    if stored_final != final:
                        # Keep the contradictory content and its audit event
                        # without binding recovery to the forwarded final.
                        self._record_statements_in(
                            conn, current, ref, statements, bound_id=stored_final["statement_id"],
                            bound_digest=evidence_digest(ref, stored_final),
                        )
                        return False
                if overrun:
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
        and reconcile() retries from the persisted evidence.

        Live and persisted evidence require the same dispatch and service
        checks inside the transaction that changes the balance."""
        actual = final["actual_cost"]
        try:
            # Order the locks Balance then the evidence store, as in request binding.
            # Release the evidence lock only after the Balance transaction.
            with ExitStack() as evidence_guards, transaction(self.store.db) as conn:
                current = self._current(conn, row)
                if current["state"] != "dispatching":
                    return True
                if not self._reviewable_dispatch_in(conn, current):
                    log.critical("metered %s: persisted evidence of a dispatch whose store "
                                 "does not own the service; not settled, hold, evidence and "
                                 "incident kept for an owner decision", row["request_id"])
                    return False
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
                retain_evidence = False
                service_id = current["service_id"]
                if service_id in self._usage_guarded:
                    _, _, source, _ = self._registrations[service_id]
                    try:
                        guard = getattr(source, "guard_usage_evidence", None)
                        snapshot = evidence_guards.enter_context(guard(ref, final)) if callable(guard) else None
                    except (AttributeError, sqlite3.Error, RpcError, OSError):
                        snapshot = None
                    if snapshot is None:
                        log.critical("metered %s: usage evidence disputed or "
                                     "unavailable; hold and evidence kept", row["request_id"])
                        return False
                    if len(snapshot) > 1:
                        self._record_statements_in(
                            conn, current, ref, snapshot, bound_id=final["statement_id"],
                            bound_digest=digest,
                        )
                        # Keep observations and audit events durable even if
                        # the known capture/void transaction fails again.
                        conn.execute("SAVEPOINT usage_money")
                        retain_evidence = True
                settlement_error = None
                try:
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
                    cols.update(self._dispatcher_proof_in(conn, current))
                    if not self._transition_in(conn, current, "dispatching", "settled", **cols):
                        raise LedgerInvariantError("metered request changed while settling")
                except (BalanceError, sqlite3.IntegrityError, sqlite3.OperationalError) as exc:
                    if not retain_evidence:
                        raise
                    conn.execute("ROLLBACK TO usage_money")
                    settlement_error = exc
                if retain_evidence:
                    conn.execute("RELEASE usage_money")
            if settlement_error is not None:
                raise settlement_error
            return True
        except BalanceError:
            log.critical("metered %s: verified cost not settleable yet; evidence, incident "
                         "and hold kept, gate closed; retried by reconcile()",
                         row["request_id"], exc_info=True)
            return False

    def _finalizable_in(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        """Whether the settled record's settlement is attributable, so that
        Auth may be told of it: settled before any dispatch with the
        provenance of that very transition (`predispatch_settled`) and no
        dispatcher row; or settled from `dispatching` with its dispatcher
        row shown to exist then (`dispatcher_settled`), naming a store
        that is the one owning the id, or, while the id is unclaimed, the
        one store whose claim of it the id's history would allow
        (`_unclaimed_conflict_in`); and in either case no review block
        recorded for the record. The database's definition
        (metered_schema._unattributable), with the ownership policy of
        `_claim_owners` applied to an unclaimed id: an id whose history
        refuses every claim (e.g. two stores dispatched under it) is served
        for no part of its work, finalization included. Anything else is
        incompatible history: Auth's authorization, the grant's capacity
        and the record are kept as they are for an owner decision.

        Every indicator is read from ONE snapshot (the caller's transaction,
        or a read transaction opened here): a concurrent writer's commit can
        move a conflict from one indicator to another (e.g. recording an
        unattributed dispatch's dispatcher turns it into a history mark), so
        separate autocommit reads could see each indicator clean although
        the history was incompatible throughout."""
        if not conn.in_transaction:
            with transaction(conn, immediate=False):
                return self._finalizable_in(conn, row)
        claimed = self._claimed_in(conn, row["service_id"])
        if claimed is not None:
            # A claimed id is finalized only from a coordinator serving the
            # store that owns it: a coordinator configured for other
            # services (e.g. a separate Gateway database's) never reaches
            # Auth for its records, whichever recovery group reads them.
            service = self._registered(conn, row["service_id"])
            if service is None or (self._requires_binding(service) and not self._binds(service, row)):
                return False
        recorded, dispatcher = self._dispatched_by_in(conn, row)
        if row["predispatch_settled"] == 1:
            # An unclaimed id whose history refuses every claim is served
            # for no part of its work, a pre-dispatch settlement included.
            attributable = not recorded and (
                claimed is not None
                or not self._unclaimed_refuses_every_claim_in(conn, row["service_id"]))
        elif row["dispatcher_settled"] == 1 and recorded and dispatcher is not None:
            attributable = claimed == dispatcher or (
                claimed is None
                and not self._unclaimed_conflict_in(conn, row["service_id"], dispatcher))
        else:
            attributable = False
        if not attributable:
            return False
        return conn.execute(
            "SELECT 1 FROM metered_review_blocks WHERE account_id = ? AND request_id = ? "
            "LIMIT 1", (row["account_id"], row["request_id"]),
        ).fetchone() is None

    def _unclaimed_conflict_in(self, conn: sqlite3.Connection, service_id: str,
                               dispatcher: str) -> bool:
        """Whether the UNCLAIMED `service_id` holds history that refuses its
        claim by the store `dispatcher` as work that may have run
        (`_history_conflict_in`, the same rules): a record, settled or not, that
        was dispatched to another store or an unidentified one (NULL), was
        dispatched with no dispatcher recorded, or has a dispatcher row
        without the provenance that it existed at settlement (or together
        with pre-dispatch provenance). Cancelled and denied records, and
        records settled at zero before any dispatch with their provenance,
        never ran and are no conflict. Nor is unresolved work not yet
        dispatched: it never ran, so it says nothing about who ran settled
        work (whether an instance binds it matters only to a claim).

        Bounded whatever the id's history: never a scan of its records.
        The database keeps the conflict indicator in the transaction of
        every dispatch, dispatcher record and settlement, by any writer,
        and backfills it on upgrade (metered_schema: `metered_history_marks`,
        one row per store a record of the id was dispatched to, plus one
        UNVERIFIABLE_MARK for unverifiable history; and
        `metered_unattributed_dispatches`, the records dispatching with no
        dispatcher row). Each read below is one primary-key or index seek
        that skips at most the single row naming `dispatcher` itself. A
        dispatcher that is not a store id fails closed. Only meaningful in
        one snapshot of all of them (`_finalizable_in` reads it in one
        transaction): a commit between two reads can move a conflict from
        the unattributed dispatches to the marks."""
        if not isinstance(dispatcher, str) or not ID_RE.fullmatch(dispatcher):
            return True
        if conn.execute(
            "SELECT 1 FROM metered_history_marks WHERE service_id = ? AND mark != ? LIMIT 1",
            (service_id, dispatcher),
        ).fetchone() is not None:
            return True
        return conn.execute(
            "SELECT 1 FROM metered_unattributed_dispatches WHERE service_id = ? LIMIT 1",
            (service_id,),
        ).fetchone() is not None

    @staticmethod
    def _unclaimed_refuses_every_claim_in(conn: sqlite3.Connection, service_id: str) -> bool:
        """Whether the UNCLAIMED `service_id`'s history refuses a claim by
        ANY store (`_unclaimed_conflict_in` for every possible dispatcher):
        an unverifiable mark, marks of two stores, or an unattributed
        dispatch. Bounded: at most two mark rows and one index seek. Read in
        the caller's snapshot (`_finalizable_in`)."""
        marks = [r[0] for r in conn.execute(
            "SELECT mark FROM metered_history_marks WHERE service_id = ? LIMIT 2",
            (service_id,),
        )]
        if len(marks) > 1 or any(
                not isinstance(m, str) or not ID_RE.fullmatch(m) for m in marks):
            return True
        return conn.execute(
            "SELECT 1 FROM metered_unattributed_dispatches WHERE service_id = ? LIMIT 1",
            (service_id,),
        ).fetchone() is not None

    async def _finalize(self, row: sqlite3.Row) -> bool:
        """Report a settlement already committed in Balance to Auth, once
        (idempotent across lost replies, retries and restarts). Only for an
        attributable settlement (`_finalizable_in`), checked from durable
        state before Auth is asked, whichever entry point drives it
        (submission, retry, cancellation, any recovery group, a direct
        drive): incompatible history stays visibly pending, unfinalized,
        with nothing asked or changed on either side. The record and every
        conflict indicator are read in one read transaction (one snapshot),
        so no concurrent writer's commit can fall between them."""
        with transaction(self.store.db, immediate=False) as conn:
            current = self._current(conn, row)
            pending = (current is not None and current["state"] == "settled"
                       and not current["auth_finalized"])
            finalizable = pending and self._finalizable_in(conn, current)
        if not pending:
            return False
        if not finalizable:
            log.critical("metered %s: settlement not attributable to the store owning the "
                         "service; Auth not finalized, record and authorization kept for an "
                         "owner decision", row["request_id"])
            return False
        row = current
        operation_id = row["capture_operation_id"] or row["void_operation_id"]
        result = await self._ask("metered_settle", row, operation_id=operation_id,
                                 charged_amount=row["charged_amount"])
        if result is None:
            return False
        if (result["outcome"] != "settled" or type(result.get("charged_amount")) is not int
                or not operation_id or result.get("operation_id") != operation_id
                or not row["reservation_id"] or result.get("reservation_id") != row["reservation_id"]
                or result.get("charged_amount") != row["charged_amount"]):
            log.critical("metered %s: Auth answered %s to settlement; kept for review",
                         row["request_id"], result["outcome"])
            return False
        with transaction(self.store.db) as conn:
            current = self._current(conn, row)
            if (current is None or current["state"] != "settled" or current["auth_finalized"]
                    or dict(current) != dict(row)
                    or (current["capture_operation_id"] or current["void_operation_id"]) != operation_id
                    or not self._finalizable_in(conn, current)):
                log.warning("metered: settlement changed during Auth call; kept for recheck")
                return False
            conn.execute(
                "UPDATE metered_requests SET auth_finalized = 1, updated_at = ? "
                "WHERE account_id = ? AND request_id = ? AND state = 'settled' "
                "AND auth_finalized = 0",
                (utc_now(), row["account_id"], row["request_id"]),
            )
        return True

    def _recoverable(self, row: sqlite3.Row, *, report_unavailable: bool = False) -> bool:
        """Before every step of any drive that takes authority, funds or the
        dispatch: whether a service instance is registered here for this
        record's service at all, whether it binds the record's dispatch (see
        MeteringService.binds_dispatch), and whether it would execute it now
        (`executes_dispatch`, if defined). Registered services without the
        hook: True. Fails closed: the record is kept as it is for its owner.

        A record whose service is not registered with THIS coordinator (e.g.
        another coordinator on the same store serves it) could be reserved,
        held and claimed here, but never dispatched: it is not driven
        through those steps here. Steps that need no service (a requested
        cancellation and Auth finalization) are not guarded here. Persisted
        evidence can settle only on a coordinator where the service's store is
        served (`_commit_settlement`). The same holds for a service
        registered here but served from a store that does not own it."""
        service = self._registered(self.store.db, row["service_id"])
        if service is None:
            log.critical("metered %s: service %s not served by this coordinator; "
                         "nothing reserved, held or claimed, state kept",
                         row["request_id"], row["service_id"])
            if report_unavailable:
                raise _RecoveryTurnUnavailable
            return False
        if not self._requires_binding(service):
            return True
        if not self._binds(service, row):
            log.critical("metered %s: the registered service does not bind this dispatch; "
                         "not recovered here, state kept", row["request_id"])
            if report_unavailable:
                raise _RecoveryTurnUnavailable
            return False
        runs = None
        for _ in range(self.IDENTITY_READS):
            try:
                check = self._hook(service, "executes_dispatch")
            except (AttributeError, sqlite3.OperationalError, OSError):
                continue
            except (RpcError, sqlite3.Error, ConfigError, TypeError, ValueError):
                break
            if check is None and id(service) not in self._execution_required:
                return True
            if not callable(check):
                continue
            try:
                answer = check(self._dispatch(row))
                runs = answer if type(answer) is bool else None
                break
            except (sqlite3.OperationalError, OSError, RpcError) as exc:
                log.warning("metered: execution binding unavailable (%s)", type(exc).__name__)
                if isinstance(exc, RpcError) and exc.code not in (
                        "timeout", "unavailable", "service_unavailable"):
                    break
            except (sqlite3.Error, ConfigError, TypeError, ValueError, AttributeError):
                break
        if not runs:
            log.critical("metered %s: the registered service cannot execute this dispatch "
                         "now; nothing reserved or claimed, state kept", row["request_id"])
            if report_unavailable:
                source = self._gateway_sources.get(id(service))
                try:
                    incompatible = (runs is False and source is not None
                                    and source.recovery_incompatible(self._dispatch(row)))
                except (AttributeError, ConfigError, RpcError, OSError, sqlite3.Error, TypeError, ValueError):
                    incompatible = False
                # Only a mismatch verified from the durable quote applies
                # throughout this recovery scope. Other refusals leave this
                # position available to an equivalent healthy peer.
                if incompatible is not True:
                    raise _RecoveryTurnUnavailable
        return runs is True

    def dispatcher_service(self, account_id: str, request_id: str) -> MeteringService | None:
        """The instance served here that is shown to be the one the
        record's dispatch was sent to, or None. The ownership decision
        Balance applies before it asks any instance about a dispatch
        (`_service`, `_attributed_in`), for an instance that wants to ask
        its own provider about the dispatch (e.g. to recover a lost reply,
        even after settlement): only a record that was dispatched
        (`dispatching` or `settled`), whose recorded dispatcher names the
        instance, under an id that store owns and serves here, and that the
        instance binds. A record not yet dispatched, or dispatched with an
        absent, unknown (NULL) or other dispatcher, gets None: nothing may
        be asked about it. Read in one snapshot."""
        with transaction(self.store.db, immediate=False) as conn:
            row = conn.execute(
                "SELECT * FROM metered_requests WHERE account_id = ? AND request_id = ?",
                (account_id, request_id),
            ).fetchone()
            if row is None or row["state"] not in ("dispatching", "settled"):
                return None
            service = self._service(row, conn)
            if service is None or not self._attributed_in(conn, row, service):
                return None
            return service

    def _binds(self, service: Any, row: sqlite3.Row, *, require_read: bool = False,
               selecting: bool = False) -> bool:
        # Selection retries are charged by _rotate. Execution may retry a
        # transient read locally. A definite refusal always ends this use.
        # A named audit allows at most two probes of an unavailable
        # binding. This is separate from verifying the source identity.
        attempts = 1 if selecting else (2 if require_read else self.IDENTITY_READS)
        for attempt in range(attempts):
            try:
                dispatch = self._dispatch(row)
                try:
                    try:
                        hook = self._hook(service, "binds_dispatch")
                    except RpcError as exc:
                        # Gateway accessor verification already used its own
                        # budget. Never retry a substituted method.
                        if require_read:
                            raise RpcError("binding_unverified", "binding check refused") from exc
                        return False
                    if not callable(hook):
                        raise RpcError("unavailable", "registered dispatch binding unavailable")
                    return hook(dispatch) is True
                except (ConfigError, TypeError, ValueError) as exc:
                    raise RpcError("unavailable", "dispatch binding check failed") from exc
            except (sqlite3.OperationalError, OSError, RpcError, AttributeError) as exc:
                log.warning("metered: request binding unavailable (%s)", type(exc).__name__)
                if isinstance(exc, RpcError) and exc.code not in (
                        "timeout", "unavailable", "service_unavailable"):
                    if require_read:
                        raise
                    return False
                if selecting:
                    raise _TransientSelection from exc
                if attempt + 1 == attempts and require_read:
                    raise
            except sqlite3.Error:
                if require_read:
                    raise
                return False
        return False

    async def _drive(self, account_id: str, request_id: str, *,
                     recovery: bool = False, report_unavailable: bool = False) -> sqlite3.Row:
        """Advance one record as far as it can go now. Every drive (a first
        submission, a retry, a cancellation or recovery; `recovery` only
        names the caller) re-checks, before EACH step that takes authority,
        funds or the dispatch, that the registered service binds and would
        execute the record (`_recoverable`). The check is repeated after
        every awaited step, so a service reconfigured while a step was
        awaited (token verification, the reservation, the claim) is seen
        before the next one: the record then stays pending as it is,
        instead of being claimed and refused at dispatch."""
        for _ in range(self.MAX_STEPS):
            row = self._row(account_id, request_id)
            state = row["state"]
            if state in _RECOVERY_GUARDED and not self._recoverable(row, report_unavailable=report_unavailable):
                break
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
                current = self._current(conn, row)
                if current["state"] != row["state"]:
                    continue
                if not self._may_cancel(conn, current):
                    return self._view(current)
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

    def start_recovery(self) -> asyncio.Task[None]:
        """One owner per coordinator. In-process hosts start after adapter setup."""
        self._require_enabled()
        if self._recovery is not None:
            raise RuntimeError("metered recovery already started")
        self._recovery = asyncio.get_running_loop().create_task(self._run_recovery())
        return self._recovery

    async def _run_recovery(self) -> None:
        """Pending settlement recovery only: one bounded `reconcile()` pass at
        start and every RECOVERY_INTERVAL. Settled receipts are never
        reviewed here (owner decision, issue 63): an operator audits one by
        dispatch id with `review_evidence`."""
        while True:
            try:
                await self.reconcile(limit=100)
            except Exception as exc:
                log.error("metered reconcile failed (%s), will retry", type(exc).__name__)
            await asyncio.sleep(self.RECOVERY_INTERVAL)

    async def stop_recovery(self) -> None:
        task = self._recovery
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            if self._recovery is task:
                self._recovery = None

    async def reconcile(self, *, limit: int = 100) -> dict[str, int]:
        """One queue per registered service and execution scope. The last
        group inspects other pending work, including pending finalizations.
        One total budget. Each productive turn moves to the back."""
        self._require_enabled()
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("limit must be an integer from 1 to 10000")
        groups = {}
        for sid in self._shared_exclusions:
            service = self.services.get(sid)
            if service is None:
                continue
            check = None
            try:
                if self._requires_binding(service):
                    check = self._owned_filter(lambda row, svc=service: self._binds(svc, row, selecting=True))
                # An unverifiable coordinator must not advance the healthy
                # coordinator's shared cursor. Each step still checks again.
                if self._owner_of(service) is None:
                    log.error("metered: recovery registration unverifiable for %s", sid)
                    continue
                queue = self._queue(service, durable=True)
            except (ConfigError, RpcError, sqlite3.Error, OSError, ValueError,
                    TypeError, AttributeError) as exc:
                # This service's work waits for its own store; the others
                # proceed. Its records stay outside the shared turn.
                log.error("metered: recovery of service %s unavailable (%s), will retry",
                          sid, type(exc).__name__)
                continue
            groups[queue] = ((*_OWNED_BY_SERVICE, (sid,)), check)
        # Eligibility changes with registration. The insertion-order cursor
        # and the turn for work outside the registry belong to this Balance
        # store: neither depends on which record currently leads it.
        extra = "|other"
        index, where, args = self._shared_range
        def outside(row):
            return row["service_id"] not in self._shared_exclusions
        sample = self.store.db.execute(
            f"SELECT rowid, service_id FROM metered_requests INDEXED BY {index} "
            f"WHERE {where} ORDER BY rowid LIMIT ?", (*args, _OWNED_SCAN_FACTOR)).fetchall()
        head = next((r[0] for r in sample if outside(r)), None)
        if head is not None or len(sample) == _OWNED_SCAN_FACTOR:
            groups[extra] = (self._shared_range, outside)
        turns = {k: k for k in groups}
        ordered = self._order(turns)
        self._freeze_rounds(groups, outside_head=head)
        summary = {"examined": 0, "resolved": 0, "unresolved": 0}
        remaining = limit
        deferred: list[str] = []
        for i, key in enumerate(ordered):
            budget = -(-remaining // (len(ordered) - i))
            selection, check = groups[key]
            part = await self._rotate(key, selection, budget, check, turns=turns,
                                      deferred=deferred)
            for name in summary:
                summary[name] += part[name]
            remaining -= part["examined"]
            if remaining == 0:
                return summary
        # A turn whose frozen round emptied elsewhere yielded first. Its next
        # round starts only with budget the other turns left unused.
        for i, key in enumerate(deferred):
            budget = -(-remaining // (len(deferred) - i))
            selection, check = groups[key]
            part = await self._rotate(key, selection, budget, check, turns=turns)
            for name in summary:
                summary[name] += part[name]
            remaining -= part["examined"]
            if remaining == 0:
                break
        return summary

    def _freeze_rounds(
        self, groups: dict[str, tuple[tuple[str, str, tuple], Callable[[sqlite3.Row], bool] | None]],
        *, outside_head: int | None = None,
    ) -> None:
        """Freeze only index bounds. The turn itself checks each candidate's
        binding within its scan budget. Never cache permission to drive it."""
        db = self.store.db
        rounds = []
        for k, ((index, where, args), _) in groups.items():
            if db.execute("SELECT 1 FROM metered_recovery_progress WHERE owner_id = ?",
                          (k,)).fetchone() is not None:
                continue
            last = db.execute(f"SELECT rowid FROM metered_requests INDEXED BY {index} "
                              f"WHERE {where} ORDER BY rowid DESC LIMIT 1", args).fetchone()
            if not last:
                continue
            # Reuse the shared sample. Other groups have a service-specific index.
            # Only the index bound: no record is read outside the turn's own
            # scan budget, which reads (and checks) its first record itself.
            first = outside_head
            if k != "|other":
                row = db.execute(
                    f"SELECT rowid FROM metered_requests INDEXED BY {index} "
                    f"WHERE {where} ORDER BY rowid LIMIT 1", args).fetchone()
                if row is None:
                    # Another coordinator finished the group between the two reads.
                    continue
                first = row[0]
            # A zero position is not persisted. Such a turn starts at its first seek.
            if first is not None and 1 < first <= last[0]:
                rounds.append((k, first - 1, last[0]))
        if not rounds:
            return
        now = utc_now()
        with transaction(db) as conn:
            conn.executemany(
                "INSERT INTO metered_recovery_progress "
                "(owner_id, position, end_position, revision, updated_at) VALUES (?, ?, ?, 1, ?) "
                "ON CONFLICT(owner_id) DO NOTHING", [(k, p, e, now) for k, p, e in rounds])

    @staticmethod
    def _idle_in(conn: sqlite3.Connection, service_id: str) -> bool:
        """Whether the service has no pending work at all: one `LIMIT 1`
        seek of the same partial index its recovery turn reads."""
        index, where = _OWNED_BY_SERVICE
        return conn.execute(
            f"SELECT 1 FROM metered_requests INDEXED BY {index} WHERE {where} LIMIT 1",
            (service_id,)).fetchone() is None

    def _queue(self, service: Any, *, idle: bool = False, durable: bool = False) -> str:
        """Name the turn from durable ownership without rediscovering a
        connection; actual protected use always revalidates ownership."""
        sid = self._service_ids.get(id(service))
        if sid is None:
            sid = service.service_id
        owner = (self._claimed_in(self.store.db, sid)
                 if idle or durable else None)
        if owner is None:
            # A turn name can also be inspected for a service registered on
            # another coordinator. This read only names a cursor; it never
            # makes an unregistered instance eligible for protected work.
            owner = (self._owner_of(service) if self.services.get(sid) is service
                     else self._read_owner(service))
        if owner is None:
            raise ConfigError("missing recovery owner")
        # Forwarders delegate execution to the source fixed at registration.
        # Its catalog determines which work can progress, even if the proxy
        # omits the optional scope method. No new binding is trusted here.
        registered = self._registrations.get(sid)
        source = registered[2] if registered and registered[0] is service else service
        scope = getattr(source, "recovery_scope", None)
        if scope is None and source is not service and not self._needs_pin(source):
            scope = getattr(service, "recovery_scope", None)
        return f"pending|{sid}@{owner}|" + (scope() if scope else "")

    def _order(self, turns: dict[str, str]) -> list[str]:
        """A new group joins the tail. A known group keeps its position."""
        def stamp(k):
            row = self.store.db.execute(
                "SELECT rowid, turn FROM metered_reconcile_turn WHERE groups = ?", (k,)).fetchone()
            return row[0] if row and row[1] == turns[k] else float("inf")
        return sorted(turns, key=stamp)

    @staticmethod
    def _move_last(conn: sqlite3.Connection, key: str, turns: dict[str, str]) -> None:
        now = utc_now()
        # Register participants once, atomically with the first saved position.
        if turns:
            conn.executemany("INSERT INTO metered_reconcile_turn (groups, turn, updated_at) "
                             "VALUES (?, ?, ?) ON CONFLICT(groups) DO UPDATE SET "
                             "turn=excluded.turn, rowid=excluded.rowid WHERE turn<>excluded.turn",
                             [(k, v, now) for k, v in turns.items()])
            turns.clear()
        conn.execute("UPDATE metered_reconcile_turn SET rowid = "
                     "(SELECT MAX(rowid)+1 FROM metered_reconcile_turn), updated_at=? "
                     "WHERE groups=?", (now, key))

    async def _recover_one(self, key: sqlite3.Row, summary: dict[str, int]) -> None:
        try:
            async with asyncio.timeout(self.RECOVERY_ITEM_TIMEOUT):
                row = await self._drive(key["account_id"], key["request_id"], recovery=True,
                                        report_unavailable=True)
        except TimeoutError:
            # No inference about dispatch or cost. Resume from durable state.
            summary["unresolved"] += 1
            return
        except (BalanceError, sqlite3.Error):
            log.exception("metered %s: reconciliation failed; state kept", key["request_id"])
            summary["unresolved"] += 1
            return
        done = row["state"] in METERED_TERMINAL_STATES and (
            row["state"] != "settled" or row["auth_finalized"]
        )
        summary["resolved" if done else "unresolved"] += 1

    @staticmethod
    def _owned_filter(owns: Callable[[sqlite3.Row], bool]) -> Callable[[sqlite3.Row], bool]:
        # Both entry points share this service's cursor. A cancellation already
        # accepted by Balance needs Auth and _may_cancel, not a provider binding.
        return lambda row: row["state"] == "cancelling" or owns(row)

    async def _reconcile_owned(
        self, service: Any, service_ids: list[str], limit: int, *,
        owns: Callable[[sqlite3.Row], bool], finalizing: tuple[()] | None = (),
    ) -> dict[str, int]:
        if not service_ids and finalizing is None:
            return await self._rotate("|finalize", (*_FINALIZING_ANY, ()), limit, owns)
        if service_ids != [service.service_id] or finalizing != ():
            raise ConfigError("unexpected recovery service")
        return await self._rotate(self._queue(service), (*_OWNED_BY_SERVICE, (service.service_id,)),
                                  limit, self._owned_filter(owns))

    async def _rotate(self, owner: str, selection: tuple[str, str, tuple], limit: int,
                      check: Callable[[sqlite3.Row], bool] | None, *, turns: dict[str, str] | None = None,
                      deferred: list[str] | None = None) -> dict[str, int]:
        """Process in insertion order. Freeze the end, wrap at most once.
        Persist before each drive. A stale pass stops on a revision change.
        With `deferred`, a round whose remaining records all resolved
        elsewhere ends without starting the next one: the turn yields."""
        summary = {"examined": 0, "resolved": 0, "unresolved": 0}
        budget = _OWNED_SCAN_FACTOR * limit if check else limit
        db = self.store.db
        state = db.execute(
            "SELECT position, end_position, revision FROM metered_recovery_progress "
            "WHERE owner_id = ?", (owner,)).fetchone()
        position, end, revision = state if state else (0, 0, 0)
        anchor_position, anchor_end = position, end
        local = self._local_recovery_progress.get(owner)
        if local is not None and local[0] != revision:
            # A peer advanced the shared scan. Follow its new checkpoint.
            del self._local_recovery_progress[owner]
            local = None
        if local is not None:
            _, position, end, deferred_rowid = local
        unfinished = position < end
        first = None
        for wrap in (False, True):
            if wrap:
                if local is None and deferred is not None and unfinished and first is None:
                    if self._advance_rotation(owner, end, end, revision, turns):
                        deferred.append(owner)
                    return summary
                index, where, args = selection
                last = db.execute(f"SELECT rowid FROM metered_requests INDEXED BY {index} "
                                  f"WHERE {where} ORDER BY rowid DESC LIMIT 1", args).fetchone()
                if not last:
                    self._local_recovery_progress.pop(owner, None)
                    break
                position, end = 0, last[0]
            while position < end:
                key = self._owned_seek(db, *selection, position, end, first if wrap else None)
                if key is None:
                    break
                previous_position = position
                position = key["pos"]
                if not wrap and first is None:
                    first = position
                # Retry a transient read on this same row, never a definitive
                # refusal. Charge every probe to the existing scan budget.
                # If only one slot remained, leave this row for a fresh turn.
                for probe in range(2):
                    budget -= 1
                    try:
                        eligible = check is None or check(key)
                        break
                    except (_TransientSelection, sqlite3.OperationalError, OSError) as exc:
                        log.warning("metered: selection unavailable (%s)", type(exc).__name__)
                        eligible = False
                        if not budget and probe == 0:
                            return summary
                else:
                    if owner.startswith("pending|"):
                        # Unreadable here does not make the request ineligible
                        # for a peer. Only this instance skips past it.
                        deferred_rowid = local[3] if local is not None else position
                        local = (revision, position, end, deferred_rowid)
                        self._local_recovery_progress[owner] = local
                        if not budget:
                            return summary
                        continue
                saved_position, saved_end = position, end
                if local is not None:
                    # A new shared cursor has no stored position. The end
                    # marks a completed round so a peer can start at its head.
                    saved_position, saved_end = (
                        (anchor_position, anchor_end) if anchor_position else (end, end))
                if not self._advance_rotation(owner, saved_position, saved_end, revision, turns):
                    return summary
                revision += 1
                if local is not None:
                    self._local_recovery_progress[owner] = (revision, position, end, deferred_rowid)
                if eligible:
                    summary["examined"] += 1
                    try:
                        await self._recover_one(key, summary)
                    except _RecoveryTurnUnavailable:
                        summary["unresolved"] += 1
                        if local is None and owner.startswith("pending|"):
                            # Keep this item at the head for a capable peer.
                            # Only this coordinator continues scanning beyond
                            # it, even when it is the last item in the round.
                            if self._advance_rotation(
                                    owner, previous_position or end, end, revision, None):
                                self._local_recovery_progress[owner] = (revision + 1, position, end, position)
                            return summary
                    else:
                        if local is not None and position == deferred_rowid:
                            # The deferred item could now be driven here.
                            # Rejoin the shared scan on the next pass.
                            if self._local_recovery_progress.get(owner) == (revision, position, end, deferred_rowid):
                                del self._local_recovery_progress[owner]
                            return summary
                if not budget or summary["examined"] == limit:
                    return summary
        return summary

    @staticmethod
    def _owned_seek(db: sqlite3.Connection, index: str, where: str, params: tuple[Any, ...],
                    after: int, end: int, before: int | None) -> sqlite3.Row | None:
        """The first record of one index range with rowid in (after, end]
        (and below `before`): one `LIMIT 1` seek."""
        bound, extra = ("AND rowid < ? ", (before,)) if before is not None else ("", ())
        return db.execute(
            f"SELECT rowid AS pos, * FROM metered_requests INDEXED BY {index} "
            f"WHERE {where} AND rowid > ? AND rowid <= ? {bound}ORDER BY rowid LIMIT 1",
            (*params, after, end, *extra),
        ).fetchone()

    def _advance_rotation(self, owner: str, position: int, end: int, revision: int,
                          turns: dict[str, str] | None) -> bool:
        with transaction(self.store.db) as conn:
            advanced = conn.execute(
                "INSERT INTO metered_recovery_progress "
                "(owner_id, position, end_position, revision, updated_at) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(owner_id) DO UPDATE SET position = excluded.position, "
                "end_position = excluded.end_position, revision = excluded.revision, "
                "updated_at = excluded.updated_at WHERE revision = ?",
                (owner, position, end, revision + 1, utc_now(), revision),
            ).rowcount == 1

            if advanced and turns is not None:
                self._move_last(conn, owner, turns)
            return advanced

    async def review_evidence(self, dispatch_id: str) -> dict[str, int]:
        """Operator-directed local audit of one named settled dispatch: the
        only review of settled evidence (automatic review is retired, owner
        decision issue 63). Records any differing evidence as an incident
        (once per distinct content), never changes money or the receipt,
        and consumes no durable notice at the source."""
        self._require_enabled()
        if not isinstance(dispatch_id, str) or not dispatch_id:
            raise ValueError("a dispatch ID is required")
        db = self.store.db
        row = db.execute("SELECT * FROM metered_requests WHERE dispatch_id=? "
                         "AND state='settled'", (dispatch_id,)).fetchone()
        if row is None:
            raise RpcError("not_found")
        sid = row["service_id"]
        if row["predispatch_settled"]:
            # Only valid pre-dispatch provenance (no dispatcher row, no block
            # of its own) means nothing was sent. Contradictory history of
            # this very receipt needs the owner decision: report it blocked.
            if not self._receipt_blocked_in(db, row):
                raise RpcError("not_found")
            log.critical("metered: evidence review of %s is blocked (pre-dispatch receipt "
                         "with contradictory dispatch history)", row["request_id"])
            return dict(examined=0, consistent=0, flagged=0, unavailable=0, blocked=1)
        adapter = self._registered(db, sid)
        if adapter is None:
            log.critical("metered: evidence review of service %s is blocked", sid)
            outcome = "blocked"
        else:
            outcome = "unavailable"
            try:
                if self._service(row, require_read=True) is adapter:
                    outcome = await self._review_one(row, adapter)
            except (RpcError, sqlite3.Error, OSError):
                log.warning("metered: evidence unavailable for %s", sid)
        result = dict(examined=int(outcome != "blocked"), consistent=0, flagged=0,
                      unavailable=0, blocked=0)
        result[outcome] = 1
        return result

    @staticmethod
    def _receipt_blocked_in(conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        """Whether this receipt's own history refuses review: a block
        recorded for it, or a dispatcher row (which contradicts pre-dispatch
        provenance, metered_schema._unattributable). Two indexed lookups."""
        if (row["dispatched_to"] is not None or row["dispatcher_settled"] != 0
                or row["settlement_basis"] != "not_dispatched" or row["charged_amount"] != 0):
            return True
        key = (row["account_id"], row["request_id"])
        return any(conn.execute(
            f"SELECT 1 FROM {table} WHERE account_id = ? AND request_id = ? LIMIT 1", key,
        ).fetchone() is not None for table in ("metered_review_blocks", "metered_dispatch_owners"))

    async def _review_one(self, row: sqlite3.Row, service: Any) -> str:
        bound = self._bound_dispatch(row)
        if bound is None:
            return "unavailable"
        d, digest = bound
        try:
            async with asyncio.timeout(self.RECOVERY_ITEM_TIMEOUT):
                token = named_audit.set(True)
                try:
                    answer = await self._metering_operation(service, "status")(dict(d))
                finally:
                    named_audit.reset(token)
        except (RpcError, TimeoutError, sqlite3.OperationalError, OSError, AttributeError, ConfigError):
            log.warning("metered %s: evidence status unavailable", row["request_id"])
            return "unavailable"
        if not self._is_about(answer, d["dispatch_id"], digest):
            log.critical("metered %s: review answer about another dispatch", row["request_id"])
            return "unavailable"
        kind, reported_statements = self._review_finding(row, answer)
        if self._registered(self.store.db, row["service_id"]) is not service:
            return "blocked"
        if (self._service(row, require_read=True) is not service
                or not self._attributed_in(self.store.db, row, service)):
            # Defense in depth (`_service` asks only the recorded
            # dispatcher): an answer not shown to come from the store that
            # ran the dispatch is about nothing this store is shown to have
            # done, and is never recorded.
            log.warning("metered %s: review answer not attributable to the dispatcher; "
                        "nothing recorded", row["request_id"])
            return "unavailable"
        with ExitStack() as evidence_guards, transaction(self.store.db) as conn:
            durable_kind = None
            durable_statements = None
            statements = reported_statements
            if row["service_id"] in self._usage_guarded:
                token = named_audit.set(True)
                try:
                    stored = self._stored_dispatch(evidence_guards, row, d["dispatch_id"], digest)
                finally:
                    named_audit.reset(token)
                if stored is None:
                    return "unavailable"
                durable_kind, durable_statements = self._review_finding(row, stored)
                if durable_statements is not None:
                    statements = durable_statements + (statements or [])
            if kind is None and durable_kind is None and (statements is None or (
                    row["evidence_digest"] is not None
                    and all(evidence_digest(d["dispatch_id"], s) == row["evidence_digest"]
                            for s in statements))):
                # The receipt is immutable. A clean comparison against the
                # locked source snapshot needs no second Balance row read.
                return "consistent"

            current = self._current(conn, row)
            if (current is None or current["state"] != "settled"
                    or current["dispatch_id"] != row["dispatch_id"]
                    or self._registered(conn, current["service_id"]) is not service):
                return "blocked"
            if (self._service(current, conn, require_read=True) is not service
                    or not self._attributed_in(conn, current, service)):
                return "unavailable"
            differing = 0
            if durable_kind is not None:
                incident = stored if durable_statements is None else {
                    k: v for k, v in stored.items() if k != "statements"}
                self._answer_incident_in(conn, current, durable_kind, incident)
                differing += 1
            if kind is not None:
                # Only a validated list can be recorded statement by
                # statement. Keep the original contents of a malformed
                # answer, even when the durable snapshot has valid evidence.
                incident = answer if reported_statements is None else {
                    k: v for k, v in answer.items() if k != "statements"}
                self._answer_incident_in(conn, current, kind, incident)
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
        if outcome == "generation_conflict" and set(answer) == {
                "outcome", "dispatch_id", "dispatch_digest", "statements"}:
            try:
                return "conflicting_evidence", check_statements(answer["statements"])
            except InvalidMeteredIntent:
                return "ambiguous_evidence", None
        keys = _ANSWER_KEYS.get(outcome) if isinstance(outcome, str) else None
        if keys is None or set(answer) != keys:
            return "ambiguous_evidence", None
        if outcome == "not_dispatched":
            # The same validation as settlement (`_apply`): a malformed reason
            # is ambiguous evidence, never a clean check.
            reason = answer["reason"]
            if not isinstance(reason, str) or not _REASON_RE.fullmatch(reason):
                return "ambiguous_evidence", None
            if row["settlement_basis"] == "not_dispatched":
                return None, None
            return "conflicting_evidence", None
        if outcome != "final":
            return "conflicting_evidence", None
        try:
            return None, check_statements(answer["statements"])
        except InvalidMeteredIntent:
            return "ambiguous_evidence", None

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

    def for_service(self, service: MeteringService) -> MeteredServicePort:
        return MeteredServicePort(self, service)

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


class MeteredServicePort:
    """Internal, bound to one registered adapter. No new RPCs or ledger authority."""

    def __init__(self, meter: BalanceMetered, service: MeteringService) -> None:
        if meter.services.get(service.service_id) is not service:
            raise ConfigError("the inference adapter is not Balance's registered service")
        self._meter = meter
        self._service = service
        self.metered_submit = meter.metered_submit
        self.metered_status = meter.metered_status
        self.metered_receipt = meter.metered_receipt

    @contextmanager
    def guard_binding(self, quote_id: str, service_id: str, asset: str,
                      maximum: int, beneficiary: str) -> Iterator[None]:
        """Serialize first binding with Balance ownership and history changes.

        Take Balance's writer lock before the Gateway write transaction.
        Hold it through the Gateway commit, without awaiting or calling Auth.
        Balance writes nothing here. Submission still validates independently.
        """
        with transaction(self._meter.store.db):
            self.check_quote(quote_id, service_id, asset, maximum, beneficiary)
            yield

    def check_quote(self, quote_id: str, service_id: str, asset: str,
                    maximum: int, beneficiary: str) -> None:
        """Check the financial terms before the application records a binding.
        Actual submission still rechecks the quote and grant in Balance."""
        db = self._meter.store.db
        if self._meter._registered(db, service_id) is not self._service:
            raise RpcError("service_unavailable")
        row = db.execute(
            "SELECT service_id, asset_code, max_cost, beneficiary_account_id "
            "FROM metered_quotes WHERE quote_id = ?", (quote_id,),
        ).fetchone()
        if row is None:
            raise RpcError("not_found")
        if service_id != self._service.service_id or tuple(row) != (service_id, asset, maximum, beneficiary):
            log.critical("metered: quote %s disagrees with the service terms", quote_id)
            raise RpcError("service_unavailable", "unsupported_quote")

    def submission_checks(self, account: str, execution: str, request: str,
                          ref: str, quote: str) -> tuple[bool, bool]:
        """Advisory only. Never return another activity's state.
        Submission checks the full intent and eligibility in the original transaction."""
        row = self._meter._row(account, request)
        if row is None:
            return True, True
        if (row["execution_id"], row["service_id"], row["request_ref"], row["quote_id"]) != (
                execution, self._service.service_id, ref, quote):
            raise RpcError("conflict")
        return False, row["state"] in _RECOVERY_GUARDED

    def check_pending(self, check: Callable[[dict[str, str], bool, bool], None], *,
                      startup: bool) -> None:
        """One immutable service per Gateway. Admission enforces one set
        of executable terms for its unsent work. Inspect one representative
        and check for conflicting terms by index, never by walking requests.
        Already sent work uses its recorded dispatcher and provider scope."""
        meter, service = self._meter, self._service
        sid = service.service_id
        if meter.services.get(sid) is not service:
            raise ConfigError("unregistered metering service")
        pending = ("FROM metered_requests INDEXED BY ix_metered_unsent_terms "
                   f"WHERE service_id = ? AND {UNSENT_SQL} AND admission_key <> '' ")
        fields = ("account_id", "request_id", "request_ref", "dispatch_id")
        with transaction(meter.store.db, immediate=False) as conn:
            row = conn.execute(
                "SELECT account_id, request_id, request_ref, dispatch_id, admission_key "
                + pending + "ORDER BY admission_key LIMIT 1", (sid,)).fetchone()
            if row is None:
                return
            if startup and (row["admission_key"] == "?" or conn.execute(
                    "SELECT 1 " + pending + "AND admission_key > ? LIMIT 1",
                    (sid, row["admission_key"])).fetchone()):
                raise ConfigError("incompatible pending execution terms require an owner decision")
        check({k: row[k] for k in fields}, True, True)

    def can_retrieve(self, account: str, request: str) -> bool:
        return self._meter.dispatcher_service(account, request) is self._service

    async def reconcile(self, limit: int, owns: Callable[[dict[str, str]], bool]) -> dict[str, int]:
        self._meter._require_enabled()
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("limit must be an integer from 1 to 10000")
        service = self._service
        if self._meter.services.get(service.service_id) is not service:
            raise ConfigError("unregistered metering service")
        fields = ("account_id", "request_id", "request_ref", "dispatch_id")
        return await self._meter._reconcile_owned(
            service, [service.service_id], limit, owns=lambda row: owns({k: row[k] for k in fields}))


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

    class MeteredServer(RpcServer):
        _owned: asyncio.Task[None] | None = None

        async def start(self) -> None:
            async with metered._server_lock:
                if self._server is not None or metered._recovery is not None:
                    raise RuntimeError("metered service already started")
                metered._require_enabled()
                try:
                    await super().start()
                    self._owned = metered.start_recovery()
                except BaseException:
                    if self._server is not None:
                        await super().stop()
                    raise

        async def stop(self) -> None:
            async with metered._server_lock:
                if self._owned is None:
                    return
                try:
                    await super().stop()
                finally:
                    if metered._recovery is self._owned:
                        await metered.stop_recovery()
                    self._owned = None

        async def serve_forever(self) -> None:
            try:
                await super().serve_forever()
            finally:
                await self.stop()

    return MeteredServer(socket_path, handlers=handlers, policy=policy)
