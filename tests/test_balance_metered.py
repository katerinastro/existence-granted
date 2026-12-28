"""Metered activity settlement: Auth authorization + Balance funds + a synthetic
trusted metering service.

Everything is synthetic: generated Auth account ids, a fictional asset code,
invented wallet, quote and service ids, synthetic uids, loopback IPs and a
synthetic metering service with an in-memory catalog of deterministic costs.
No real funds, provider, price table, external API, deployment or
configuration activation.

Harness, as in tests/test_balance_purchases.py: Auth's handlers are called
in-process with a kernel-shaped CallContext and Auth's own uid policy applied
first (DirectAuth), with fault injection ("down": never reaches Auth; "lost":
Auth commits, the reply is lost). The synthetic metering service has its own
durable store and its own fault injection (services/synthetic_service).
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import re
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from common.clients import Introspection
from common.config import (
    BALANCE_METERED_CAPABILITY,
    BALANCE_PURCHASE_CAPABILITY,
    BALANCE_READ_CAPABILITY,
    BALANCE_TRANSFER_CAPABILITY,
    ConfigError,
    Mode,
    Role,
    balance_account_metered_enabled,
)
from common.dbutil import transaction, utc_now
from common.metered_incident_events import (
    INCIDENT_EVENT_TYPES,
    INCIDENT_KINDS,
    INCIDENT_OPENED,
    INCIDENT_RESOLVED,
    InvalidIncidentEvent,
    check_incident_event,
)
from common.metered_intent import (
    DISPATCH_FIELDS,
    InvalidMeteredIntent,
    check_statements,
    dispatch_digest,
    dispatch_id,
    evidence_digest,
    metered_digest,
)
from common.purchase_intent import purchase_digest
from common.redact import PLACEHOLDER, default_redactor
from common.sockrpc import CallContext, RpcClient, RpcError
from services.auth_service.accounts import create_account, create_execution
from services.auth_service.service import AuthService
from services.balance_service import outbox as balance_outbox
from services.balance_service.delivery import (
    REJECT_MALFORMED,
    BalanceLogDelivery,
    prepare_check,
)
from services.balance_service.errors import (
    HoldNotOpen,
    InvalidRequest,
    NotAuthorized,
    SchemaError,
    SetupConflict,
)
from services.balance_service.metered_events import opened_event_id, resolved_event_id
from services.balance_service.metered import (
    METERED_VERBS,
    BalanceMetered,
    build_metered_server,
    check_account_metered_config,
    define_quote,
    gate_open,
    list_incidents,
    resolve_incident,
    retire_quote,
)
from services.balance_service.metered_schema import (
    INCIDENT_KINDS as SCHEMA_INCIDENT_KINDS,
    apply_metered_additions,
)
from services.balance_service.purchases import BalancePurchases
from services.balance_service.store import (
    CAP_CORRECT,
    CAP_ISSUE,
    CAP_SETUP,
    CAP_SYSTEM,
    SCHEMA_VERSION,
    BalanceStore,
    TrustedCaller,
)
from services.balance_service.transfers import BalanceTransfers
from services.log_service.service import BALANCE_EVENT_TYPES, LogService
from services.synthetic_service.metering import SyntheticMeteringService

ROOT = Path(__file__).resolve().parent.parent
RESOURCE_ID = "synthetic-host-1"
ASSET = "SYNTH"
OTHER_ASSET = "SYNTHB"
UNIT = 10**9
MAX = 2 * UNIT                 # the authorized maximum of quote-basic
PARTIAL = UNIT + 3
FAIL_COST = 7
OVER = MAX + 5
IP = "127.0.0.1"
SVC = "synthetic-meter"
OTHER_SVC = "other-meter"

#: request_ref -> (action outcome, verified cost); None: telemetry arrives later.
CATALOG = {
    "q-partial": ("succeeded", PARTIAL),
    "q-full": ("succeeded", MAX),
    "q-zero": ("succeeded", 0),
    "q-fail-cost": ("failed", FAIL_COST),
    "q-fail-zero": ("failed", 0),
    "q-over": ("succeeded", OVER),
    "q-late": None,
}

ADMIN = TrustedCaller("synthetic-owner", capabilities=frozenset({CAP_SETUP}))
FUNDER = TrustedCaller(
    "synthetic-funding-system", actor="synthetic-owner", capabilities=frozenset({CAP_ISSUE}),
)
SYSTEM = TrustedCaller("synthetic-auditor", capabilities=frozenset({CAP_SYSTEM}))
CORRECTOR = TrustedCaller("synthetic-reconciler", actor="synthetic-owner",
                          capabilities=frozenset({CAP_CORRECT}))

AUTH_METERED_VERBS = ("metered_reserve", "metered_claim", "metered_cancel", "metered_settle")
FORBIDDEN_KEYS = frozenset({
    "account_id", "execution_id", "token", "token_id", "reservation_id", "intent_digest",
    "owner_ref", "initiator", "grant_id", "dispatch_id", "evidence_digest", "detail",
})


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def distinct_uids() -> dict[Role, int]:
    return {role: 24_000 + i for i, role in enumerate(Role)}


def enable(cfg, **balance):
    raw = dict(cfg.raw)
    raw["resources"] = {RESOURCE_ID: {"type": "agent_host"}}
    raw["balance"] = {"account_metered": True, **balance}
    return dataclasses.replace(cfg, raw=raw)


def ctx(cfg, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


class DirectAuth:
    """Auth's handlers as the given uid, Auth's uid policy first; behaves
    like AuthClient. `faults[verb]`: "down" or "lost", one per call."""

    def __init__(self, service: AuthService, caller: CallContext) -> None:
        self.service = service
        self.caller = caller
        self.calls: list[str] = []
        self.faults: dict[str, list[str]] = {}

    def _allows(self, verb: str) -> bool:
        return self.service.build_server().policy.allows(verb, self.caller.uid)

    async def introspect(self, token, *, capability, source_ip):
        if not self._allows("introspect"):
            return Introspection(valid=False, reason="auth_unavailable")
        result = await self.service.introspect(
            self.caller, {"token": token, "capability": capability, "source_ip": source_ip},
        )
        return Introspection(**result)

    async def _call(self, verb, args):
        self.calls.append(verb)
        pending = self.faults.get(verb) or []
        mode = pending.pop(0) if pending else None
        if mode == "down":
            raise RpcError("unavailable", "synthetic outage")
        if not self._allows(verb):
            raise RpcError("denied")
        result = await getattr(self.service, verb)(self.caller, json.loads(json.dumps(args)))
        result = json.loads(json.dumps(result))
        if mode == "lost":
            raise RpcError("timeout", "synthetic lost reply")
        return result

    async def metered_call(self, verb, **args):
        return await self._call(verb, args)

    async def purchase_call(self, verb, **args):
        return await self._call(verb, args)

    async def transfer_call(self, verb, **args):
        return await self._call(verb, args)


class GatedService:
    """Wraps the synthetic service; the next `dispatch` can be held at the
    door (before reaching the service) for deterministic interleaving."""

    def __init__(self, inner: SyntheticMeteringService) -> None:
        self.inner = inner
        self.service_id = inner.service_id
        self.gates: list[tuple[asyncio.Event, asyncio.Event]] = []
        self.calls: list[str] = []

    def gate(self):
        pair = (asyncio.Event(), asyncio.Event())
        self.gates.append(pair)
        return pair

    def recovery_owner(self):
        return self.inner.recovery_owner()          # the same store

    @property
    def bound_source(self):
        return self.inner                           # its store's actual source

    async def dispatch(self, d):
        self.calls.append("dispatch")
        if self.gates:
            reached, release = self.gates.pop(0)
            reached.set()
            await release.wait()
        return await self.inner.dispatch(d)

    async def status(self, d):
        self.calls.append("status")
        return await self.inner.status(d)


class TamperingService:
    """Wraps the synthetic service, which still runs for real; each queued
    rewrite replaces the next genuine answer of that verb (deterministic)."""

    def __init__(self, inner: SyntheticMeteringService) -> None:
        self.inner = inner
        self.service_id = inner.service_id
        self.rewrites: dict[str, list] = {"dispatch": [], "status": []}

    def recovery_owner(self):
        return self.inner.recovery_owner()          # the same store

    @property
    def bound_source(self):
        return self.inner                           # its store's actual source

    async def _call(self, name, d):
        answer = await getattr(self.inner, name)(d)
        pending = self.rewrites[name]
        return pending.pop(0)(answer) if pending else answer

    async def dispatch(self, d):
        return await self._call("dispatch", d)

    async def status(self, d):
        return await self._call("status", d)


def _without(key):
    return lambda a: {k: v for k, v in a.items() if k != key}


def _with(**values):
    return lambda a: {**a, **values}


def _first_statement(**values):
    return lambda a: {**a, "statements": [{**a["statements"][0], **values},
                                          *a["statements"][1:]]}


#: Answers that cannot be attributed to this dispatch: never applied, and
#: (being about nothing provable) only logged.
UNCORRELATED = {
    "no_dispatch_id": _without("dispatch_id"),
    "no_dispatch_digest": _without("dispatch_digest"),
    "other_dispatch_id": _with(dispatch_id="dsp_" + "0" * 40),
    "other_dispatch_digest": _with(dispatch_digest="0" * 64),
    "not_an_object": lambda a: [a],
    "nothing": lambda a: None,
}
#: Answers about THIS dispatch whose evidence is malformed or ambiguous:
#: never applied, and recorded as an incident for review.
AMBIGUOUS = {
    "extra_field": _with(amount=1),
    "unknown_outcome": _with(outcome="done"),
    "outcome_not_text": _with(outcome=["final"]),
    "no_statements": _with(statements=[]),
    "cost_float": _first_statement(actual_cost=float(PARTIAL)),
    "cost_negative": _first_statement(actual_cost=-1),
    "cost_bool": _first_statement(actual_cost=True),
    "bad_action_outcome": _first_statement(action_outcome="maybe"),
    "first_not_final": _first_statement(kind="amendment"),
    "two_finals": lambda a: {**a, "statements": [a["statements"][0], {
        **a["statements"][0], "statement_id": "use_other"}]},
    "statement_extra_key": _first_statement(currency="USD"),
}


@dataclass
class Payer:
    account_id: str
    execution_id: str
    token: str
    wallet: str


async def issue(auth: AuthService, cfg, account_id, execution_id, capability) -> str:
    issued = await auth.issue_token(ctx(cfg, Role.DASH), {
        "capability": capability, "account_id": account_id,
        "execution_id": execution_id, "bound_ip": IP,
    })
    return issued["token"]


async def new_payer(auth: AuthService, cfg, wallet: str) -> Payer:
    with transaction(auth.store.db) as conn:
        account_id = create_account(conn, created_by="OWNER")
        execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
    token = await issue(auth, cfg, account_id, execution_id, BALANCE_METERED_CAPABILITY)
    return Payer(account_id, execution_id, token, wallet)


async def metered_grant(w, who: Payer, *, service=SVC, **extra) -> dict:
    return await w.auth.create_grant(ctx(w.cfg, Role.DASH), {
        "capability": BALANCE_METERED_CAPABILITY, "account_id": who.account_id,
        "asset_code": ASSET, "service_id": service, **extra,
    })


def snapshot_balance(store: BalanceStore) -> dict[str, list[tuple]]:
    tables = ("accounts", "balances", "operations", "postings", "posting_lines", "holds",
              "audit_outbox", "metered_quotes", "metered_requests", "metered_incidents")
    return {
        t: [tuple(r) for r in store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in tables
    }


def snapshot_auth(auth: AuthService) -> dict[str, list[tuple]]:
    return {
        t: [tuple(r) for r in auth.store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in ("grants", "metered_authorizations", "wallet_permissions")
    }


def snapshot_service(svc: SyntheticMeteringService) -> dict[str, list[tuple]]:
    return {
        t: [tuple(r) for r in svc.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in ("dispatches", "statements")
    }


def bal(w, wallet: str) -> tuple[int, int, int]:
    b = w.store.get_balance(SYSTEM, wallet)
    return b["posted"], b["held"], b["available"]


def auth_row(w, who: Payer, request_id: str):
    return w.auth.store.db.execute(
        "SELECT * FROM metered_authorizations WHERE account_id = ? AND request_id = ?",
        (who.account_id, request_id),
    ).fetchone()


def count(store: BalanceStore, table: str) -> int:
    return store.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def ops(w, *types) -> int:
    marks = ",".join("?" for _ in types)
    return w.store.db.execute(
        f"SELECT COUNT(*) FROM operations WHERE op_type IN ({marks})", types,
    ).fetchone()[0]


def committed(w, grant=None) -> int:
    return check_totals(w.auth.store, (grant or w.grant)["grant_id"])["committed_subunits"]


async def run(w, who, request_id, *, quote="quote-basic", ref="q-partial", source=None,
              token=None, **extra):
    return await w.metered.metered_submit(ctx(w.cfg, Role.DASH), {
        "token": token if token is not None else who.token, "source_ip": IP,
        "request_id": request_id, "from_account_id": source or who.wallet,
        "quote_id": quote, "request_ref": ref, **extra,
    })


async def run_error(w, *args, **kwargs) -> RpcError:
    with pytest.raises(RpcError) as excinfo:
        await run(w, *args, **kwargs)
    return excinfo.value


async def verb(w, name, who, request_id, token=None):
    return await getattr(w.metered, name)(ctx(w.cfg, Role.DASH), {
        "token": token if token is not None else who.token, "source_ip": IP,
        "request_id": request_id,
    })


async def verb_error(w, name, who, request_id, token=None) -> RpcError:
    with pytest.raises(RpcError) as excinfo:
        await verb(w, name, who, request_id, token=token)
    return excinfo.value


def row_of(w, who, request_id):
    return w.metered._row(who.account_id, request_id)


def assert_consistent(w) -> None:
    result = w.store.verify()
    assert result["ok"], result["problems"]
    checked = w.metered.verify_metered()
    assert checked["ok"], checked["problems"]
    # Conservation: agent and system balances add up to the issued supply.
    # No overrun, incident or settlement creates or destroys money.
    total = sum(
        row["posted"] for row in w.store.db.execute(
            "SELECT b.posted FROM balances b JOIN accounts a USING (account_id) "
            "WHERE a.kind IN ('agent', 'system')"
        )
    )
    assert total == w.supply
    for row in w.store.db.execute("SELECT kind, posted, held FROM balances"):
        if row["kind"] != "issuance":
            assert 0 <= row["held"] <= row["posted"]
    # Auth records the same charge Balance settled.
    for row in w.store.db.execute(
        "SELECT * FROM metered_requests WHERE state = 'settled' AND auth_finalized = 1"
    ):
        a = w.auth.store.db.execute(
            "SELECT * FROM metered_authorizations WHERE account_id = ? AND request_id = ?",
            (row["account_id"], row["request_id"]),
        ).fetchone()
        assert (a["state"], a["charged_amount"]) == ("settled", row["charged_amount"])
        assert a["operation_id"] in (row["capture_operation_id"], row["void_operation_id"])


def open_world(w) -> None:
    w.store = BalanceStore(w.db_path)
    w.service = SyntheticMeteringService(
        w.svc_path, service_id=SVC,
        quotes={"quote-basic": (ASSET, MAX, "svc-revenue"),
                # Balance registered MAX; the service itself quotes MAX + 1.
                "quote-mismatch": (ASSET, MAX + 1, "svc-revenue")},
        catalog=CATALOG,
    )
    w.other_service = SyntheticMeteringService(
        w.other_svc_path, service_id=OTHER_SVC,
        quotes={"quote-other": (ASSET, UNIT, "other-revenue")},
        catalog={"q-partial": ("succeeded", 5)},
    )
    w.authority = DirectAuth(w.auth, ctx(w.cfg, Role.BALANCE))
    use_services(w, w.service)


def use_services(w, service) -> None:
    w.metered = BalanceMetered(
        w.store, w.cfg, authority=w.authority,
        services={SVC: service, OTHER_SVC: w.other_service},
    )


def close_world(w) -> None:
    w.store.close()
    w.service.close()
    w.other_service.close()


@pytest.fixture
async def world(config, tmp_path):
    cfg = enable(dataclasses.replace(config, service_uids=distinct_uids()),
                 account_transfers=True, account_purchases=True, account_reads=True)
    auth = AuthService(cfg)
    alice = await new_payer(auth, cfg, "wallet-a")
    bob = await new_payer(auth, cfg, "wallet-b")
    w = SimpleNamespace(
        cfg=cfg, auth=auth, alice=alice, bob=bob,
        db_path=tmp_path / "balance" / "balance.db",
        svc_path=tmp_path / "svc" / "meter.db",
        other_svc_path=tmp_path / "svc" / "other.db",
    )
    open_world(w)
    store = w.store
    store.define_asset(ADMIN, ASSET)
    store.define_asset(ADMIN, OTHER_ASSET)
    store.open_account(ADMIN, "wallet-a", asset_code=ASSET, owner_ref=alice.account_id)
    store.open_account(ADMIN, "wallet-b", asset_code=ASSET, owner_ref=bob.account_id)
    store.open_account(ADMIN, "wallet-a-other", asset_code=OTHER_ASSET,
                       owner_ref=alice.account_id)
    store.open_account(ADMIN, "svc-revenue", asset_code=ASSET, owner_ref=SVC, kind="system")
    store.open_account(ADMIN, "other-revenue", asset_code=ASSET, owner_ref=OTHER_SVC,
                       kind="system")
    store.open_account(ADMIN, "orphan-revenue", asset_code=ASSET, owner_ref="orphan-meter",
                       kind="system")
    define_quote(store, ADMIN, "quote-basic", service_id=SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="svc-revenue")
    define_quote(store, ADMIN, "quote-mismatch", service_id=SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="svc-revenue")
    define_quote(store, ADMIN, "quote-other", service_id=OTHER_SVC, asset_code=ASSET,
                 max_cost=UNIT, beneficiary_account_id="other-revenue")
    define_quote(store, ADMIN, "quote-orphan", service_id="orphan-meter", asset_code=ASSET,
                 max_cost=UNIT, beneficiary_account_id="orphan-revenue")
    store.issue(FUNDER, "fund-a", asset_code=ASSET, amount=10 * UNIT,
                to_account_id="wallet-a", funding_ref="funding-a")
    store.issue(FUNDER, "fund-b", asset_code=ASSET, amount=3 * UNIT,
                to_account_id="wallet-b", funding_ref="funding-b")
    w.supply = 13 * UNIT
    w.grant = await metered_grant(w, alice)
    yield w
    close_world(w)
    w.auth.store.db.close()


# --------------------------------------------------------------------------
# Off by default; enabling adds exactly the metered surface
# --------------------------------------------------------------------------


async def test_shipped_config_does_not_enable_metered_settlement(config, tmp_path):
    raw = yaml.safe_load((ROOT / "control-plane/policy/control_plane.yaml").read_text())
    assert "balance" not in raw
    assert not balance_account_metered_enabled(config)
    with pytest.raises(ConfigError):
        check_account_metered_config(config)
    store = BalanceStore(tmp_path / "b.db")
    try:
        with pytest.raises(ConfigError):
            BalanceMetered(store, config, services={})
    finally:
        store.close()

    cfg = dataclasses.replace(config, service_uids=distinct_uids())
    cfg = dataclasses.replace(cfg, raw={**cfg.raw, "resources": {RESOURCE_ID: {"type": "agent_host"}}})
    auth = AuthService(cfg)
    try:
        assert auth.balance_metered_enabled is False
        policy = auth.build_server().policy
        for name in AUTH_METERED_VERBS:
            assert not policy.known_verb(name)
        with transaction(auth.store.db) as conn:
            account_id = create_account(conn, created_by="OWNER")
            execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
        for name, args in (
            ("issue_token", {"capability": BALANCE_METERED_CAPABILITY, "account_id": account_id,
                             "execution_id": execution_id, "bound_ip": IP}),
            ("create_grant", {"capability": BALANCE_METERED_CAPABILITY, "account_id": account_id,
                              "asset_code": ASSET, "service_id": SVC}),
        ):
            with pytest.raises(RpcError) as excinfo:
                await getattr(auth, name)(ctx(cfg, Role.DASH), args)
            assert excinfo.value.code == "bad_request"
        for name in AUTH_METERED_VERBS:
            with pytest.raises(RpcError) as excinfo:
                await getattr(auth, name)(ctx(cfg, Role.BALANCE), {})
            assert excinfo.value.code == "denied"
        # No token or grant is ever issued by default.
        for table, column in (("grants", "capability"), ("tokens", "capability")):
            assert auth.store.db.execute(
                f"SELECT COUNT(*) FROM {table} WHERE {column} = ?",
                (BALANCE_METERED_CAPABILITY,),
            ).fetchone()[0] == 0
    finally:
        auth.store.db.close()


async def test_enabling_adds_only_the_metered_surface(config):
    uids = distinct_uids()
    base = dataclasses.replace(config, service_uids=uids)
    base = dataclasses.replace(base, raw={**base.raw, "resources": {RESOURCE_ID: {"type": "agent_host"}}})
    disabled = AuthService(base)
    try:
        before = dict(disabled.build_server().policy.verb_uids)
    finally:
        disabled.store.db.close()

    cfg = enable(base)
    enabled = AuthService(cfg)
    try:
        assert enabled.optional_token_capabilities == frozenset({BALANCE_METERED_CAPABILITY})
        assert (enabled.balance_transfers_enabled, enabled.balance_purchases_enabled) == (
            False, False,
        )
        policy = enabled.build_server().policy
        assert set(policy.verb_uids) == set(before) | set(AUTH_METERED_VERBS)
        for name, allowed in policy.verb_uids.items():
            if name in AUTH_METERED_VERBS:
                assert allowed == {uids[Role.BALANCE]}
            elif name == "introspect":
                assert allowed == before[name] | {uids[Role.BALANCE]}
            else:
                assert allowed == before[name], name
        payer = await new_payer(enabled, cfg, "unused")
        assert payer.token.startswith("cpbmt_")
        assert default_redactor.scrub_text(payer.token) == PLACEHOLDER
        for capability in (BALANCE_READ_CAPABILITY, BALANCE_TRANSFER_CAPABILITY,
                           BALANCE_PURCHASE_CAPABILITY, "infer", None):
            result = await enabled.introspect(ctx(cfg, Role.BALANCE), {
                "token": payer.token, "capability": capability, "source_ip": IP,
            })
            assert result["valid"] is False
    finally:
        enabled.store.db.close()


@pytest.mark.parametrize("value", ["true", 1, None, False, [True]])
def test_enablement_requires_the_boolean_true(config, value):
    cfg = dataclasses.replace(config, raw={**config.raw, "balance": {"account_metered": value}})
    assert not balance_account_metered_enabled(cfg)
    with pytest.raises(ConfigError):
        check_account_metered_config(cfg)
    auth = AuthService(cfg)
    try:
        assert auth.balance_metered_enabled is False
        assert BALANCE_METERED_CAPABILITY not in auth.optional_token_capabilities
    finally:
        auth.store.db.close()


def test_production_requires_an_exclusive_balance_uid(config):
    uids = distinct_uids()
    prod = enable(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    assert check_account_metered_config(prod, process_uid=uids[Role.BALANCE]) == uids[Role.BALANCE]
    with pytest.raises(ConfigError):
        check_account_metered_config(prod, process_uid=uids[Role.CAP])
    shared = dict(uids)
    shared[Role.BALANCE] = uids[Role.DASH]
    shared_cfg = dataclasses.replace(prod, service_uids=shared)
    with pytest.raises(ConfigError):
        check_account_metered_config(shared_cfg, process_uid=uids[Role.DASH])
    auth = AuthService(shared_cfg)
    try:
        assert auth.balance_metered_enabled is False
        assert not auth.build_server().policy.known_verb("metered_reserve")
    finally:
        auth.store.db.close()


@pytest.mark.parametrize("forwarded", [False, True])
def test_synthetic_registration_is_refused_in_production(world, forwarded):
    uids = distinct_uids()
    prod = dataclasses.replace(world.cfg, mode=Mode.PRODUCTION, service_uids=uids)
    service = GatedService(world.service) if forwarded else world.service
    before = snapshot_balance(world.store), service_owners(world)
    with pytest.raises(ConfigError, match="Synthetic metering cannot register in production"):
        BalanceMetered(world.store, prod, authority=world.authority, services={SVC: service},
                       process_uid=uids[Role.BALANCE])
    assert (snapshot_balance(world.store), service_owners(world)) == before


async def test_metered_tokens_are_never_minted_by_refresh(world):
    store = world.auth.store
    cred = store.issue_refresh_credential(
        agent_id=world.alice.account_id, label="supervisor",
        account_id=world.alice.account_id, execution_id=world.alice.execution_id,
    )
    with pytest.raises(ValueError):
        store.refresh_access_tokens(
            credential=cred["credential"], capabilities=[BALANCE_METERED_CAPABILITY],
            bound_ip=IP,
        )


# --------------------------------------------------------------------------
# The contract: charge the verified incurred cost, up to the maximum
# --------------------------------------------------------------------------


async def test_partial_cost_is_charged_exactly_and_the_rest_released(world):
    store, alice = world.store, world.alice
    n_ops, n_events = count(store, "operations"), count(store, "audit_outbox")
    view = await run(world, alice, "m-1", ref="q-partial")

    assert (view["state"], view["final"], view["settlement_basis"]) == (
        "settled", True, "usage_evidence",
    )
    assert (view["max_amount"], view["actual_cost"], view["charged_amount"],
            view["released_amount"], view["uncharged_cost"]) == (
        MAX, PARTIAL, PARTIAL, MAX - PARTIAL, 0,
    )
    assert all(type(view[k]) is int for k in ("max_amount", "actual_cost", "charged_amount"))
    assert (view["action_outcome"], view["under_review"], view["precision"]) == (
        "succeeded", False, 9,
    )
    assert not FORBIDDEN_KEYS & set(view)
    assert alice.token not in json.dumps(view)

    assert bal(world, "wallet-a") == (10 * UNIT - PARTIAL, 0, 10 * UNIT - PARTIAL)
    assert bal(world, "svc-revenue") == (PARTIAL, 0, PARTIAL)
    assert count(store, "operations") == n_ops + 2        # one hold, one partial capture
    assert count(store, "audit_outbox") == n_events + 2
    capture = store.get_operation(SYSTEM, view["operation_id"])
    assert (capture["op_type"], capture["category"], capture["amount"],
            capture["hold_amount"], capture["released_amount"]) == (
        "capture", "metered", PARTIAL, MAX, MAX - PARTIAL,
    )
    row = row_of(world, alice, "m-1")
    assert capture["refs"] == {
        "dispatch": row["dispatch_id"], "evidence": row["evidence_id"],
        "metered_request": "m-1", "quote": "quote-basic",
    }
    assert row["dispatch_id"] == dispatch_id(world.metered._intent(row))
    assert world.service.work_runs == [row["dispatch_id"]]

    arow = auth_row(world, alice, "m-1")
    assert (arow["state"], arow["operation_id"], arow["charged_amount"], arow["grant_id"]) == (
        "settled", view["operation_id"], PARTIAL, world.grant["grant_id"],
    )
    limits = check_totals(world.auth.store, world.grant["grant_id"])
    assert (limits["committed_subunits"], limits["invocations_used"]) == (PARTIAL, 1)
    assert_consistent(world)

    # Replay, status and receipts: free, repeatable, nothing new anywhere.
    calls = list(world.authority.calls)
    before = (snapshot_balance(store), snapshot_auth(world.auth),
              snapshot_service(world.service))
    assert await run(world, alice, "m-1", ref="q-partial") == view
    assert await verb(world, "metered_status", alice, "m-1") == view
    receipts = [await verb(world, "metered_receipt", alice, "m-1") for _ in range(2)]
    assert receipts[0] == receipts[1]
    assert {k: receipts[0][k] for k in view} == view
    assert receipts[0]["evidence_id"] == row["evidence_id"]
    assert receipts[0]["operation"] == {k: capture.get(k) for k in receipts[0]["operation"]}
    assert not {"initiator", "actor"} & set(receipts[0]["operation"])
    assert (snapshot_balance(store), snapshot_auth(world.auth),
            snapshot_service(world.service)) == before
    assert world.authority.calls == calls


@pytest.mark.parametrize("ref,outcome,cost", [
    ("q-zero", "succeeded", 0),
    ("q-full", "succeeded", MAX),
    ("q-fail-cost", "failed", FAIL_COST),   # a failed action that consumed resources
    ("q-fail-zero", "failed", 0),
])
async def test_charge_follows_verified_cost_not_action_outcome(world, ref, outcome, cost):
    view = await run(world, world.alice, "m-1", ref=ref)
    assert (view["state"], view["settlement_basis"], view["action_outcome"],
            view["actual_cost"], view["charged_amount"], view["released_amount"]) == (
        "settled", "usage_evidence", outcome, cost, cost, MAX - cost,
    )
    assert bal(world, "wallet-a") == (10 * UNIT - cost, 0, 10 * UNIT - cost)
    assert bal(world, "svc-revenue") == (cost, 0, cost)
    hold = world.store.get_hold(SYSTEM, view["hold_id"])
    if cost == 0:
        # Zero is a valid verified cost: the hold is voided, nothing posted.
        assert (hold["status"], view["operation_id"]) == ("voided", None)
        void = world.store.get_operation(SYSTEM, view["void_operation_id"])
        assert (void["op_type"], void["category"]) == ("void", "metered")
        assert ops(world, "capture") == 0
    else:
        assert (hold["status"], hold["captured_amount"], hold["released_amount"]) == (
            "captured", cost, MAX - cost,
        )
    assert auth_row(world, world.alice, "m-1")["charged_amount"] == cost
    assert committed(world) == cost
    assert_consistent(world)


async def test_quote_the_service_does_not_honour_is_not_dispatched_and_costs_nothing(world):
    view = await run(world, world.alice, "m-1", quote="quote-mismatch")
    assert (view["state"], view["settlement_basis"], view["reason"]) == (
        "settled", "not_dispatched", "unsupported_quote",
    )
    assert (view["actual_cost"], view["charged_amount"], view["action_outcome"]) == (0, 0, None)
    assert world.service.work_runs == []
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    arow = auth_row(world, world.alice, "m-1")
    assert (arow["state"], arow["charged_amount"], arow["operation_id"]) == (
        "settled", 0, view["void_operation_id"],
    )
    limits = check_totals(world.auth.store, world.grant["grant_id"])
    assert (limits["committed_subunits"], limits["invocations_used"]) == (0, 1)
    assert_consistent(world)


async def test_quote_values_come_from_the_quote_only(world):
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    for extra in ({"amount": 1}, {"max_amount": 1}, {"actual_cost": 0}, {"cost": 0},
                  {"beneficiary_account_id": "wallet-b"}, {"asset_code": ASSET},
                  {"service_id": SVC}, {"account_id": world.bob.account_id},
                  {"statement_id": "use_x"}):
        assert (await run_error(world, world.alice, "m-1", **extra)).code == "bad_request"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    assert world.authority.calls == []


async def test_quotes_are_setup_only_bound_to_the_service_and_immutable(world):
    store = world.store
    payer = TrustedCaller(world.alice.account_id)
    with pytest.raises(NotAuthorized):
        define_quote(store, payer, "quote-x", service_id=SVC, asset_code=ASSET,
                     max_cost=1, beneficiary_account_id="svc-revenue")
    for beneficiary in ("wallet-b", "other-revenue"):
        with pytest.raises(InvalidRequest):
            define_quote(store, ADMIN, "quote-x", service_id=SVC, asset_code=ASSET,
                         max_cost=1, beneficiary_account_id=beneficiary)
    for bad in (0, -1, 1.0, True, "1"):
        with pytest.raises(InvalidRequest):
            define_quote(store, ADMIN, "quote-x", service_id=SVC, asset_code=ASSET,
                         max_cost=bad, beneficiary_account_id="svc-revenue")
    assert define_quote(store, ADMIN, "quote-basic", service_id=SVC, asset_code=ASSET,
                        max_cost=MAX, beneficiary_account_id="svc-revenue")["created"] is False
    with pytest.raises(SetupConflict):
        define_quote(store, ADMIN, "quote-basic", service_id=SVC, asset_code=ASSET,
                     max_cost=MAX - 1, beneficiary_account_id="svc-revenue")
    for sql in ("UPDATE metered_quotes SET max_cost = 1",
                "UPDATE metered_quotes SET beneficiary_account_id = 'wallet-b'",
                "DELETE FROM metered_quotes"):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(store.db) as conn:
                conn.execute(sql)
    for quote in ("quote-none", "quote-orphan"):
        assert (await run_error(world, world.alice, "m-x", quote=quote)).code == "not_found"
    world.authority.faults["metered_claim"] = ["down"]
    assert (await run(world, world.alice, "m-1"))["state"] == "held"
    assert retire_quote(store, ADMIN, "quote-basic") is True
    assert retire_quote(store, ADMIN, "quote-basic") is False
    assert (await run_error(world, world.alice, "m-2")).code == "not_found"
    assert (await run(world, world.alice, "m-1"))["state"] == "settled"
    assert_consistent(world)


# --------------------------------------------------------------------------
# Unknown outcome, delayed evidence, lost replies and restart
# --------------------------------------------------------------------------


async def test_unknown_cost_keeps_the_hold_until_verified_evidence(world):
    alice = world.alice
    view = await run(world, alice, "m-1", ref="q-late")
    assert (view["state"], view["final"], view["charged_amount"]) == (
        "dispatching", False, None,
    )
    assert bal(world, "wallet-a") == (10 * UNIT, MAX, 10 * UNIT - MAX)
    assert (await verb_error(world, "metered_receipt", alice, "m-1")).code == "not_settled"
    # After the claim a cancellation changes nothing: only evidence settles.
    assert (await verb(world, "metered_cancel", alice, "m-1"))["state"] == "dispatching"
    for _ in range(2):
        assert (await world.metered.reconcile())["unresolved"] == 1
    assert bal(world, "wallet-a") == (10 * UNIT, MAX, 10 * UNIT - MAX)
    assert ops(world, "capture", "void") == 0
    rid = row_of(world, alice, "m-1")["dispatch_id"]
    assert world.service.work_runs == [rid]

    # Telemetry arrives late: a failed action that did consume resources.
    world.service.report_usage(rid, PARTIAL, "failed")
    assert await world.metered.reconcile() == {"examined": 1, "resolved": 1, "unresolved": 0}
    view = await verb(world, "metered_status", alice, "m-1")
    assert (view["state"], view["charged_amount"], view["action_outcome"]) == (
        "settled", PARTIAL, "failed",
    )
    assert world.service.work_runs == [rid]                 # never dispatched again
    assert_consistent(world)


async def test_lost_dispatch_reply_is_recovered_by_status_never_redispatched(world):
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    assert len(world.service.work_runs) == 1                 # it ran; the reply was lost
    assert bal(world, "wallet-a")[1] == MAX                  # neither charged nor released
    assert (await world.metered.reconcile())["resolved"] == 1
    view = await verb(world, "metered_status", world.alice, "m-1")
    assert (view["state"], view["charged_amount"]) == ("settled", PARTIAL)
    assert len(world.service.work_runs) == 1
    assert_consistent(world)


async def test_dispatch_that_never_arrived_is_definitively_not_dispatched(world):
    world.service.faults["dispatch"] = ["down"]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    assert bal(world, "wallet-a")[1] == MAX
    # Asking the service records a durable tombstone, so the answer is final.
    assert (await world.metered.reconcile())["resolved"] == 1
    row = row_of(world, world.alice, "m-1")
    assert (row["state"], row["settlement_basis"], row["reason"], row["charged_amount"]) == (
        "settled", "not_dispatched", "never_received", 0,
    )
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    # A delayed copy of the dispatch request arriving now is refused, not run.
    late = await world.service.dispatch(world.metered._dispatch(row))
    assert (late["outcome"], late["reason"]) == ("not_dispatched", "never_received")
    assert world.service.work_runs == []
    assert_consistent(world)


def service_owners(w) -> dict[str, str]:
    return {r["service_id"]: r["owner_id"] for r in w.store.db.execute(
        "SELECT service_id, owner_id FROM metered_service_owners")}


def dispatcher_of(w, who, request_id):
    """(recorded, store) of a record's dispatch (`metered_dispatch_owners`)."""
    found = w.store.db.execute(
        "SELECT owner_id FROM metered_dispatch_owners WHERE account_id = ? "
        "AND request_id = ?", (who.account_id, request_id)).fetchone()
    return (False, None) if found is None else (True, found["owner_id"])


def forget_dispatchers(w, *, unidentified: tuple = (), reopen: bool = True) -> None:
    """Turn the (closed) Balance store into one whose dispatches were made by
    an earlier build: none recorded a dispatcher, except the records in
    `unidentified`, which the previous build recorded as sent to an
    instance that named no store (NULL). Reopens the world if `reopen`
    (the immutability triggers are created again on open). Such a build
    kept no review-block indicator either: the table is removed, and the
    next open rebuilds it from the history as it now is."""
    raw = sqlite3.connect(w.db_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            conn.execute("DROP TRIGGER metered_dispatch_owners_no_update")
            conn.execute("DROP TRIGGER metered_dispatch_owners_no_delete")
            # That build had no guard on when a dispatcher is recorded
            # either (it recorded them in its own transition); recreated on
            # the next open.
            conn.execute("DROP TRIGGER IF EXISTS metered_dispatch_owners_only_while_dispatching")
            # Nor did it name the store in the transition itself.
            conn.execute("DROP TRIGGER IF EXISTS "
                         "metered_requests_dispatched_to_only_in_transition")
            conn.execute("UPDATE metered_requests SET dispatched_to = NULL "
                         "WHERE dispatched_to IS NOT NULL")
            conn.execute("DELETE FROM metered_dispatch_owners")
            for who, request_id in unidentified:
                conn.execute(
                    "INSERT INTO metered_dispatch_owners (account_id, request_id, "
                    "dispatch_id, owner_id, created_at) SELECT account_id, request_id, "
                    "dispatch_id, NULL, ? FROM metered_requests WHERE account_id = ? "
                    "AND request_id = ?", (utc_now(), who.account_id, request_id))
            drop_review_blocks(conn)
    finally:
        raw.close()
    if reopen:
        open_world(w)


def as_forgotten(w, snapshot: dict[str, list[tuple]]) -> dict[str, list[tuple]]:
    """`snapshot` (snapshot_balance of the open store) as forget_dispatchers
    leaves it: no dispatch names its store (`dispatched_to` NULL, as an
    earlier build's records read); every other value exactly as it was."""
    columns = [r[1] for r in w.store.db.execute("PRAGMA table_info(metered_requests)")]
    i = columns.index("dispatched_to")
    return {**snapshot, "metered_requests": [
        r[:i] + (None,) + r[i + 1:] for r in snapshot["metered_requests"]]}


#: The guards an earlier build's store did not have: a dispatch must name
#: its store in its own transition, a dispatcher is recorded only by that
#: transition, and a dispatch without a recorded dispatcher never settles.
#: Every writer of this build's store is refused such history
#: (test_an_earlier_writer_can_no_longer_leave_or_settle_an_unattributed_dispatch);
#: tests that need history an earlier build left drop them first. The next
#: writable open installs them again (and checks the history once).
EARLIER_BUILD_GUARDS = (
    "metered_requests_settling_store",
    "metered_requests_dispatch_names_its_store",
    "metered_dispatch_owners_only_while_dispatching",
    "metered_requests_settles_attributed_dispatch",
    "metered_requests_settles_claimed_dispatch",
    "metered_requests_settles_reviewable_unclaimed",
)


def as_earlier_build(conn) -> None:
    """In the caller's transaction: the store as an earlier build kept it
    (without EARLIER_BUILD_GUARDS), to write the history it could leave."""
    for name in EARLIER_BUILD_GUARDS:
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")


def drop_review_blocks(conn) -> None:
    """Remove the review-block indicator, as a build without it left the
    store (in the caller's transaction): with the triggers that write it
    (such a build has none; one may already be gone with its table)."""
    for name in ("metered_requests_review_block_on_settle",
                 "metered_service_owners_review_blocks",
                 "metered_dispatch_owners_review_blocks"):
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")
    conn.execute("DROP TRIGGER metered_review_blocks_no_update")
    conn.execute("DROP TRIGGER metered_review_blocks_no_delete")
    conn.execute("DROP TABLE metered_review_blocks")


def review_blocks(w) -> list[tuple[str, str, str, str]]:
    """The durable review-block indicator, per settled record and store."""
    return [tuple(r) for r in w.store.db.execute(
        "SELECT account_id, request_id, service_id, owner_id FROM metered_review_blocks "
        "ORDER BY account_id, request_id, owner_id")]


@pytest.mark.parametrize("created", ["this_build", "no_dispatcher_recorded",
                                     "unidentified_dispatcher"])
async def test_never_received_after_a_restart_is_applied_only_when_attributable(world, created):
    """The dispatch never arrived; the coordinator restarts before asking.
    The dispatch records the store it was sent to, with `claimed ->
    dispatching`: that store, reopened, answers for it, and its "never
    received" is definitive (the hold is voided, at zero). A dispatch made
    by an earlier build has no established dispatcher, whether none was
    recorded or it was recorded as an instance that named no store: the
    store that owns the id now is never asked (its registration, request
    binding or the record's age establish nothing; another store may have
    run it). The hold stays, nothing is resent or posted, and it stays so
    on every later pass and restart."""
    world.service.faults["dispatch"] = ["down"]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    assert dispatcher_of(world, world.alice, "m-1") == (True, world.service.recovery_owner())
    n_ops = count(world.store, "operations")
    close_world(world)
    if created == "this_build":
        open_world(world)
    else:
        forget_dispatchers(world, unidentified=(
            ((world.alice, "m-1"),) if created == "unidentified_dispatcher" else ()))
    row = row_of(world, world.alice, "m-1")
    if created == "this_build":
        assert (await world.metered.reconcile())["resolved"] == 1
        row = row_of(world, world.alice, "m-1")
        assert (row["state"], row["settlement_basis"], row["reason"],
                row["charged_amount"]) == ("settled", "not_dispatched", "never_received", 0)
        assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
        assert ops(world, "void") == 1
    else:
        for _ in range(2):
            assert (await world.metered.reconcile())["unresolved"] == 1
            close_world(world)
            open_world(world)
        assert world.service._row(row["dispatch_id"]) is None          # never asked
        assert tuple(row_of(world, world.alice, "m-1")) == tuple(row)
        assert bal(world, "wallet-a")[1] == MAX
        assert count(world.store, "operations") == n_ops
    assert world.service.work_runs == []
    assert_consistent(world)


@pytest.mark.parametrize("identity", ["absent", "unknown"])
@pytest.mark.parametrize("evidence", ["usage", "persisted_overrun", "never_received"])
async def test_a_dispatch_without_a_verifiable_dispatcher_is_kept_for_human_review(
        world, identity, evidence):
    """An earlier build dispatched the request but recorded no dispatcher
    (`absent`) or an unknown one (`unknown`). The store that owns the
    service id now holds usage evidence for it (`usage`), or verified
    overrun evidence was already persisted in Balance before its capture
    failed (`persisted_overrun`), or the store never received it and would
    answer "never received" (`never_received`). Neither the store's
    registration nor the record's age establishes who ran it. Recovery,
    retries of the same request, cancellation, status, receipt and review,
    repeated across restarts, never ask the store, never void, capture or
    resend, and record nothing: the hold and every piece of evidence stay
    exactly as they are for an owner decision."""
    alice = world.alice
    ref = "q-over" if evidence == "persisted_overrun" else "q-partial"
    if evidence == "persisted_overrun":
        fail_captures(world, "store_refusal")
    else:
        world.service.faults["dispatch"] = [
            "telemetry_delayed" if evidence == "usage" else "down"]
    assert (await run(world, alice, "m-1", ref=ref))["state"] == "dispatching"
    row = row_of(world, alice, "m-1")
    close_world(world)
    forget_dispatchers(world, unidentified=(
        ((alice, "m-1"),) if identity == "unknown" else ()))
    assert dispatcher_of(world, alice, "m-1") == (
        (True, None) if identity == "unknown" else (False, None))
    if evidence == "usage":
        world.service.report_usage(row["dispatch_id"], PARTIAL, "succeeded")
    pending = tuple(row_of(world, alice, "m-1"))
    ledger = snapshot_balance(world.store)
    evidence_at_store = snapshot_service(world.service)

    for _ in range(2):
        assert await world.metered.reconcile() == {
            "examined": 1, "resolved": 0, "unresolved": 1}
        assert (await run(world, alice, "m-1", ref=ref))["state"] == "dispatching"
        assert (await verb(world, "metered_cancel", alice, "m-1"))["state"] == "dispatching"
        assert (await verb(world, "metered_status", alice, "m-1"))["state"] == "dispatching"
        assert (await verb_error(world, "metered_receipt", alice, "m-1")).code == "not_settled"
        with pytest.raises(RpcError) as missing:
            await world.metered.review_evidence(row["dispatch_id"])
        assert missing.value.code == "not_found"
        assert world.authority.calls == []                  # no authority taken or released
        close_world(world)
        open_world(world)

    assert tuple(row_of(world, alice, "m-1")) == pending
    assert snapshot_balance(world.store) == ledger          # hold, incidents, outbox kept
    assert snapshot_service(world.service) == evidence_at_store   # never asked, no tombstone
    hold = world.store.db.execute(
        "SELECT status FROM holds WHERE hold_id = ?", (row["hold_id"],)).fetchone()
    assert hold["status"] == "open" and bal(world, "wallet-a")[1] == MAX
    assert (ops(world, "capture"), ops(world, "void")) == (0, 0)
    assert_consistent(world)


async def test_crash_before_usage_evidence_keeps_the_hold_until_telemetry(world):
    world.service.faults["dispatch"] = ["crash_before_work"]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    for _ in range(2):
        assert (await world.metered.reconcile())["unresolved"] == 1
    assert bal(world, "wallet-a")[1] == MAX
    # The service's own evidence then says the crashed work consumed nothing.
    rid = row_of(world, world.alice, "m-1")["dispatch_id"]
    world.service.report_usage(rid, 0, "failed")
    assert (await world.metered.reconcile())["resolved"] == 1
    view = await verb(world, "metered_status", world.alice, "m-1")
    assert (view["settlement_basis"], view["actual_cost"], view["charged_amount"]) == (
        "usage_evidence", 0, 0,
    )
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert_consistent(world)


@pytest.mark.parametrize("ref", ["q-partial", "q-zero"])
async def test_lost_settlement_acknowledgement_moves_no_money_twice(world, ref):
    world.authority.faults["metered_settle"] = ["lost"]
    view = await run(world, world.alice, "m-1", ref=ref)
    assert view["state"] == "settled"
    assert row_of(world, world.alice, "m-1")["auth_finalized"] == 0
    assert auth_row(world, world.alice, "m-1")["state"] == "settled"   # committed; reply lost
    n_ops = count(world.store, "operations")
    assert (await world.metered.reconcile())["resolved"] == 1
    assert row_of(world, world.alice, "m-1")["auth_finalized"] == 1
    assert count(world.store, "operations") == n_ops
    assert (await world.metered.reconcile())["examined"] == 0
    # Auth down: the charge is already final in Balance; Auth catches up.
    world.authority.faults["metered_settle"] = ["down"]
    assert (await run(world, world.alice, "m-2", ref=ref))["state"] == "settled"
    assert auth_row(world, world.alice, "m-2")["state"] == "claimed"
    assert (await world.metered.reconcile())["resolved"] == 1
    assert auth_row(world, world.alice, "m-2")["state"] == "settled"
    assert_consistent(world)


async def test_recovery_after_restart(world):
    # Room for three open maxima at once (5 UNIT holds only two).
    await metered_grant(world, world.alice)
    world.authority.faults["metered_claim"] = ["lost"]       # claimed at Auth, reply lost
    assert (await run(world, world.alice, "m-1"))["state"] == "held"
    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, world.alice, "m-2", ref="q-zero"))["state"] == "reserving"
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "m-3", ref="q-fail-cost"))["state"] == "dispatching"
    close_world(world)
    world.auth.store.db.close()

    world.auth = AuthService(world.cfg)
    open_world(world)
    assert await world.metered.reconcile() == {"examined": 3, "resolved": 3, "unresolved": 0}
    charges = {rid: row_of(world, world.alice, rid)["charged_amount"]
               for rid in ("m-1", "m-2", "m-3")}
    assert charges == {"m-1": PARTIAL, "m-2": 0, "m-3": FAIL_COST}
    for rid in charges:
        assert auth_row(world, world.alice, rid)["state"] == "settled"
    # m-3 ran before the restart and was not run again.
    assert count(world.service, "dispatches") == 3
    assert len(world.service.work_runs) == 2
    assert bal(world, "svc-revenue")[0] == PARTIAL + FAIL_COST
    assert_consistent(world)


# --------------------------------------------------------------------------
# Overruns and the conservative gate
# --------------------------------------------------------------------------


async def test_overrun_charges_the_maximum_and_records_the_rest_as_an_incident(world):
    alice, store = world.alice, world.store
    view = await run(world, alice, "m-1", ref="q-over")
    assert (view["state"], view["actual_cost"], view["charged_amount"],
            view["uncharged_cost"], view["released_amount"], view["under_review"]) == (
        "settled", OVER, MAX, OVER - MAX, 0, True,
    )
    # The agent paid exactly the authorized, held maximum: no debt, no
    # overdraft, no extra posting of any kind.
    assert bal(world, "wallet-a") == (10 * UNIT - MAX, 0, 10 * UNIT - MAX)
    assert bal(world, "svc-revenue") == (MAX, 0, MAX)
    assert ops(world, "hold") == 1 and ops(world, "capture") == 1
    assert ops(world, "transfer", "issue", "compensate") == 2      # the two fundings only
    row = row_of(world, alice, "m-1")
    capture = store.get_operation(SYSTEM, view["operation_id"])
    assert capture["refs"]["incident"] == row["overrun_incident_id"]

    incidents = list_incidents(store, CORRECTOR)
    assert len(incidents) == 1
    inc = incidents[0]
    assert (inc["kind"], inc["incident_id"], inc["service_id"], inc["state"]) == (
        "overrun", row["overrun_incident_id"], SVC, "open",
    )
    # The verified cost is recorded in full, separately from the charge: the
    # proposed charge (with the evidence) and the committed one (with its
    # capture) are distinct columns.
    assert (inc["max_amount"], inc["actual_cost"], inc["proposed_charge"],
            inc["charged_amount"], inc["unfunded_amount"]) == (MAX, OVER, MAX, MAX, OVER - MAX)
    assert inc["charge_operation_id"] == view["operation_id"]
    assert (inc["statement_id"], inc["evidence_digest"]) == (
        row["evidence_id"], row["evidence_digest"],
    )
    assert (auth_row(world, alice, "m-1")["charged_amount"], committed(world)) == (MAX, MAX)
    assert_consistent(world)

    # Incidents are system-side: payers cannot read or resolve them.
    with pytest.raises(NotAuthorized):
        list_incidents(store, TrustedCaller(alice.account_id))
    for caller in (TrustedCaller(alice.account_id), ADMIN, SYSTEM):
        with pytest.raises(NotAuthorized):
            resolve_incident(store, caller, inc["incident_id"], resolution="owner_reviewed")
    for sql in ("UPDATE metered_incidents SET unfunded_amount = 1",
                "UPDATE metered_incidents SET actual_cost = 1",
                "UPDATE metered_incidents SET kind = 'additional_evidence'",
                "UPDATE metered_incidents SET proposed_charge = 1",
                "UPDATE metered_incidents SET charged_amount = 1",
                "UPDATE metered_incidents SET charge_operation_id = NULL, charged_amount = NULL",
                "UPDATE metered_incidents SET evidence_digest = 'x'",
                "UPDATE metered_incidents SET statement_id = 'use_x'",
                "DELETE FROM metered_incidents"):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(store.db) as conn:
                conn.execute(sql)

    # Every event Balance wrote is an approved type; the incident has its
    # opened event (the Trusted Log's allowlist now has the two incident types).
    types = {r[0] for r in store.db.execute("SELECT event_type FROM audit_outbox")}
    assert types <= BALANCE_EVENT_TYPES
    assert INCIDENT_OPENED in types
    # 10 types up to metered settlement, plus the 2 external receipt types.
    assert BALANCE_EVENT_TYPES >= INCIDENT_EVENT_TYPES and len(BALANCE_EVENT_TYPES) == 12


async def test_open_incident_blocks_new_risky_dispatch_until_resolved(world):
    alice, bob, store = world.alice, world.bob, world.store
    await metered_grant(world, bob)
    assert (await run(world, alice, "m-1", ref="q-over"))["state"] == "settled"
    assert not gate_open(store, SVC)
    before = snapshot_balance(store), snapshot_auth(world.auth)
    # Scope: the whole service, every account; nothing is recorded.
    for who, rid in ((alice, "m-2"), (bob, "b-1")):
        assert (await run_error(world, who, rid)).code == "service_gated"
    assert (snapshot_balance(store), snapshot_auth(world.auth)) == before
    # Another service is not affected.
    await metered_grant(world, alice, service=OTHER_SVC)
    assert (await run(world, alice, "o-1", quote="quote-other"))["charged_amount"] == 5

    inc = list_incidents(store, CORRECTOR, service_id=SVC)[0]
    assert resolve_incident(store, CORRECTOR, inc["incident_id"],
                            resolution="owner_reviewed") is True
    assert resolve_incident(store, CORRECTOR, inc["incident_id"],
                            resolution="owner_reviewed") is False
    resolved = list_incidents(store, CORRECTOR, state="resolved")[0]
    assert (resolved["state"], resolved["resolution"], resolved["resolved_by"],
            resolved["unfunded_amount"]) == ("resolved", "owner_reviewed", "synthetic-owner",
                                             OVER - MAX)
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(store.db) as conn:
            conn.execute("UPDATE metered_incidents SET state = 'open'")
    assert gate_open(store, SVC)
    assert (await run(world, alice, "m-2"))["charged_amount"] == PARTIAL
    # Resolution posted nothing: the original charge and record are unchanged.
    assert row_of(world, alice, "m-1")["charged_amount"] == MAX
    assert_consistent(world)


async def test_gate_stops_undispatched_work_and_lets_dispatched_work_settle(world):
    alice = world.alice
    big = await metered_grant(world, alice)
    world.authority.faults["metered_claim"] = ["down"]
    assert (await run(world, alice, "m-held"))["state"] == "held"
    world.authority.faults["metered_claim"] = ["lost"]       # claimed at Auth only
    assert (await run(world, alice, "m-claimed"))["state"] == "held"
    assert auth_row(world, alice, "m-claimed")["state"] == "claimed"
    assert (await run(world, alice, "m-running", ref="q-late"))["state"] == "dispatching"
    assert (await run(world, alice, "m-over", ref="q-over"))["state"] == "settled"
    assert not gate_open(world.store, SVC)

    await world.metered.reconcile()
    held = row_of(world, alice, "m-held")
    assert (held["state"], held["reason"]) == ("cancelled", "service_gated")
    assert auth_row(world, alice, "m-held")["state"] == "cancelled"
    # Already authorized but never dispatched: settled at zero, not sent.
    claimed = row_of(world, alice, "m-claimed")
    assert (claimed["state"], claimed["settlement_basis"], claimed["reason"],
            claimed["charged_amount"]) == ("settled", "not_dispatched", "service_gated", 0)
    assert (auth_row(world, alice, "m-claimed")["state"],
            auth_row(world, alice, "m-claimed")["charged_amount"]) == ("settled", 0)
    # Already dispatched work is reconciled on its evidence, gate or not.
    assert row_of(world, alice, "m-running")["state"] == "dispatching"
    world.service.report_usage(row_of(world, alice, "m-running")["dispatch_id"],
                               FAIL_COST, "succeeded")
    await world.metered.reconcile()
    assert row_of(world, alice, "m-running")["charged_amount"] == FAIL_COST
    ran = {row_of(world, alice, r)["dispatch_id"] for r in ("m-running", "m-over")}
    assert set(world.service.work_runs) == ran
    assert committed(world) + committed(world, big) == MAX + FAIL_COST
    assert bal(world, "wallet-a") == (10 * UNIT - MAX - FAIL_COST, 0,
                                      10 * UNIT - MAX - FAIL_COST)
    assert_consistent(world)


# --------------------------------------------------------------------------
# Malformed, uncorrelated, conflicting and late evidence
# --------------------------------------------------------------------------


@pytest.mark.parametrize("rewrite", sorted(UNCORRELATED))
async def test_uncorrelated_answers_are_never_applied(world, rewrite):
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["dispatch"] = [UNCORRELATED[rewrite]]
    service.rewrites["status"] = [UNCORRELATED[rewrite]]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    assert (await world.metered.reconcile())["unresolved"] == 1
    assert ops(world, "capture", "void") == 0
    assert bal(world, "wallet-a") == (10 * UNIT, MAX, 10 * UNIT - MAX)
    assert count(world.store, "metered_incidents") == 0     # cannot be attributed
    # The genuine, correlated answer is then applied once.
    assert (await world.metered.reconcile())["resolved"] == 1
    assert row_of(world, world.alice, "m-1")["charged_amount"] == PARTIAL
    assert len(world.service.work_runs) == 1
    assert_consistent(world)


@pytest.mark.parametrize("rewrite", sorted(AMBIGUOUS))
async def test_ambiguous_evidence_is_never_applied_and_stays_visible(world, rewrite):
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["dispatch"] = [AMBIGUOUS[rewrite]]
    service.rewrites["status"] = [AMBIGUOUS[rewrite]]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    assert (await world.metered.reconcile())["unresolved"] == 1
    assert ops(world, "capture", "void") == 0
    assert bal(world, "wallet-a") == (10 * UNIT, MAX, 10 * UNIT - MAX)
    incidents = list_incidents(world.store, CORRECTOR)
    # The same ambiguous answer twice is one incident; it closes the gate.
    assert [i["kind"] for i in incidents] == ["ambiguous_evidence"]
    assert not gate_open(world.store, SVC)
    assert (await verb(world, "metered_status", world.alice, "m-1"))["under_review"] is True
    # Dispatched work still settles on genuine evidence; the record stays.
    assert (await world.metered.reconcile())["resolved"] == 1
    row = row_of(world, world.alice, "m-1")
    assert (row["state"], row["charged_amount"]) == ("settled", PARTIAL)
    assert len(list_incidents(world.store, CORRECTOR)) == 1
    assert len(world.service.work_runs) == 1
    assert_consistent(world)


async def test_answers_about_another_activity_are_never_applied(world):
    alice = world.alice
    service = TamperingService(world.service)
    use_services(world, service)
    assert (await run(world, alice, "m-2", ref="q-full"))["state"] == "settled"
    other = row_of(world, alice, "m-2")
    foreign = world.service._answer(world.service._row(other["dispatch_id"]))
    service.rewrites["dispatch"] = [lambda _: dict(foreign)]
    service.rewrites["status"] = [lambda _: dict(foreign)]
    assert (await run(world, alice, "m-1", ref="q-zero"))["state"] == "dispatching"
    assert (await world.metered.reconcile())["unresolved"] == 1
    assert tuple(row_of(world, alice, "m-2")) == tuple(other)
    assert bal(world, "wallet-a") == (10 * UNIT - MAX, MAX, 10 * UNIT - 2 * MAX)
    assert (await world.metered.reconcile())["resolved"] == 1
    assert row_of(world, alice, "m-1")["charged_amount"] == 0
    assert_consistent(world)


async def test_late_and_conflicting_evidence_is_flagged_never_charged(world):
    alice, store = world.alice, world.store
    view = await run(world, alice, "m-1", ref="q-partial")
    row = row_of(world, alice, "m-1")
    receipt = await verb(world, "metered_receipt", alice, "m-1")
    assert await world.metered.review_evidence(row["dispatch_id"]) == {
        "examined": 1, "consistent": 1, "flagged": 0, "unavailable": 0, "blocked": 0,
    }
    ledger = snapshot_balance(store)

    # Genuine late telemetry: appended by the service after settlement.
    late = world.service.amend_usage(row["dispatch_id"], 11, "succeeded")
    for _ in range(2):
        assert (await world.metered.review_evidence(row["dispatch_id"]))["flagged"] == 1
    incidents = list_incidents(store, CORRECTOR)
    assert [(i["kind"], i["evidence_ref"], i["actual_cost"]) for i in incidents] == [
        ("additional_evidence", late, 11),
    ]

    # A different final statement than the one settled on (tampered answer).
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["status"] = [_first_statement(actual_cost=PARTIAL + 1)]
    assert (await world.metered.review_evidence(row["dispatch_id"]))["flagged"] == 1
    kinds = sorted(i["kind"] for i in list_incidents(store, CORRECTOR))
    assert kinds == ["additional_evidence", "conflicting_evidence"]

    # Nothing was charged again, and the original receipt is untouched. The
    # only new events are the incidents' own records.
    after = snapshot_balance(store)
    for table in ("balances", "operations", "holds", "postings", "posting_lines"):
        assert after[table] == ledger[table], table
    assert after["audit_outbox"][:len(ledger["audit_outbox"])] == ledger["audit_outbox"]
    new_types = [r[3] for r in after["audit_outbox"][len(ledger["audit_outbox"]):]]
    assert new_types == [INCIDENT_OPENED, INCIDENT_OPENED]
    assert tuple(row_of(world, alice, "m-1")) == tuple(row)
    again = await verb(world, "metered_receipt", alice, "m-1")
    assert {**again, "under_review": False} == receipt
    assert auth_row(world, alice, "m-1")["charged_amount"] == view["charged_amount"]
    assert_consistent(world)


async def test_additional_statements_present_at_settlement_are_flagged(world):
    world.service.faults["dispatch"] = ["telemetry_delayed"]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    rid = row_of(world, world.alice, "m-1")["dispatch_id"]
    world.service.report_usage(rid, PARTIAL, "succeeded")
    world.service.amend_usage(rid, 3, "succeeded")
    assert (await world.metered.reconcile())["resolved"] == 1
    row = row_of(world, world.alice, "m-1")
    assert row["charged_amount"] == PARTIAL                 # bound to the final statement
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR)] == [
        "additional_evidence",
    ]
    # The same amendment seen again by the review pass is the same evidence:
    # still flagged (it differs from the settlement), never recorded twice.
    assert (await world.metered.review_evidence(rid))["flagged"] == 1
    assert len(list_incidents(world.store, CORRECTOR)) == 1
    assert_consistent(world)


# --------------------------------------------------------------------------
# Duplicates, conflicts and concurrency
# --------------------------------------------------------------------------


async def test_conflicting_requests_are_refused_and_change_nothing(world):
    view = await run(world, world.alice, "m-1")
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    for kwargs in ({"ref": "q-zero"}, {"quote": "quote-mismatch"}):
        assert (await run_error(world, world.alice, "m-1", **kwargs)).code == "conflict"
    with transaction(world.auth.store.db) as conn:
        execution_id = create_execution(conn, account_id=world.alice.account_id,
                                        resource_id=RESOURCE_ID)
    other_exec = await issue(world.auth, world.cfg, world.alice.account_id, execution_id,
                             BALANCE_METERED_CAPABILITY)
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    assert (await run_error(world, world.alice, "m-1", token=other_exec)).code == "conflict"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    await metered_grant(world, world.bob)
    assert (await run(world, world.bob, "m-1"))["state"] == "settled"
    assert view == await verb(world, "metered_status", world.alice, "m-1")
    assert_consistent(world)


async def test_concurrent_duplicates_dispatch_and_charge_once(world):
    gated = GatedService(world.service)
    use_services(world, gated)
    reached, release = gated.gate()
    first = asyncio.create_task(run(world, world.alice, "m-1"))
    await reached.wait()                 # A has claimed and is dispatching
    view_b = await run(world, world.alice, "m-1")
    # B neither dispatches again nor asks status while A's dispatch is in flight.
    assert view_b["state"] == "dispatching"
    assert gated.calls == ["dispatch"]
    release.set()
    view_a = await first
    assert view_a["state"] == "settled"
    assert view_a == await verb(world, "metered_status", world.alice, "m-1")
    assert len(world.service.work_runs) == 1
    assert ops(world, "capture") == 1 and ops(world, "hold") == 1
    assert bal(world, "svc-revenue")[0] == PARTIAL
    assert_consistent(world)


async def test_concurrent_activity_respects_wallet_funds(world):
    views = await asyncio.gather(*(run(world, world.alice, f"m-{i}", ref="q-full")
                                   for i in range(4)))
    assert [v["state"] for v in views] == ["settled"] * 4
    assert committed(world) == 4 * MAX
    assert bal(world, "wallet-a")[0] == 10 * UNIT - 4 * MAX

    await metered_grant(world, world.bob)
    results = await asyncio.gather(
        *(run(world, world.bob, f"b-{i}", ref="q-full") for i in range(3)),
        return_exceptions=True,
    )
    settled = [r for r in results if isinstance(r, dict) and r["state"] == "settled"]
    assert len(settled) == 1                                 # 3 UNIT funds cover one maximum
    assert bal(world, "wallet-b")[0] == 3 * UNIT - MAX
    assert_consistent(world)


async def test_settlement_releases_unused_funds_and_invocations_bind(world):
    # Each partial charge frees the unspent part of the hold.
    for rid in ("m-1", "m-2", "m-3"):
        assert (await run(world, world.alice, rid))["charged_amount"] == PARTIAL
    assert committed(world) == 3 * PARTIAL
    assert (await run(world, world.alice, "m-4", ref="q-full"))["charged_amount"] == MAX
    remaining = 10 * UNIT - 3 * PARTIAL - MAX
    assert bal(world, "wallet-a") == (remaining, 0, remaining)
    assert world.auth.store.metered_limits(world.grant["grant_id"])["invocations_used"] == 4
    # One invocation per reservation, never returned, even at zero cost.
    await metered_grant(world, world.bob, max_invocations=1)
    assert (await run(world, world.bob, "b-1", ref="q-zero"))["charged_amount"] == 0
    view = await run(world, world.bob, "b-2")
    assert (view["state"], view["reason"]) == ("denied", "grant_exhausted")
    assert bal(world, "wallet-b") == (3 * UNIT, 0, 3 * UNIT)
    assert_consistent(world)


async def test_funds_are_checked_before_authority_and_at_the_hold(world):
    await metered_grant(world, world.bob)
    store = world.store
    store.hold(TrustedCaller(world.bob.account_id), "block", from_account_id="wallet-b",
               payee_account_id="svc-revenue", amount=2 * UNIT)
    before = snapshot_balance(store), snapshot_auth(world.auth)
    assert (await run_error(world, world.bob, "b-1")).code == "insufficient_funds"
    assert (snapshot_balance(store), snapshot_auth(world.auth)) == before

    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, world.alice, "m-1"))["state"] == "reserving"
    store.transfer(TrustedCaller(world.alice.account_id), "drain",
                   from_account_id="wallet-a", to_account_id="wallet-b", amount=9 * UNIT)
    view = await run(world, world.alice, "m-1")
    assert (view["state"], view["reason"], view["hold_id"]) == (
        "cancelled", "insufficient_funds", None,
    )
    assert auth_row(world, world.alice, "m-1")["state"] == "cancelled"
    assert world.service.work_runs == []
    assert_consistent(world)


# --------------------------------------------------------------------------
# Freeze, revocation and cancellation ordering
# --------------------------------------------------------------------------


async def test_freeze_before_the_claim_prevents_dispatch(world):
    world.authority.faults["metered_claim"] = ["down"]
    assert (await run(world, world.alice, "m-1"))["state"] == "held"
    world.auth.store.freeze("synthetic freeze", actor="OWNER")
    await world.metered.reconcile()
    row = row_of(world, world.alice, "m-1")
    assert (row["state"], row["reason"]) == ("denied", "frozen")
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert count(world.service, "dispatches") == 0
    assert (await run_error(world, world.alice, "m-2")).code == "unauthorized"
    assert committed(world) == 0
    assert_consistent(world)


async def test_work_claimed_before_a_freeze_is_settled_without_a_token(world):
    assert (await run(world, world.alice, "m-1", ref="q-late"))["state"] == "dispatching"
    world.authority.faults["metered_claim"] = ["lost"]
    assert (await run(world, world.alice, "m-2"))["state"] == "held"
    world.auth.store.freeze("synthetic freeze", actor="OWNER")       # revokes every token
    world.service.report_usage(row_of(world, world.alice, "m-1")["dispatch_id"],
                               PARTIAL, "succeeded")
    assert (await world.metered.reconcile())["resolved"] == 2
    for rid in ("m-1", "m-2"):
        assert row_of(world, world.alice, rid)["charged_amount"] == PARTIAL
        assert auth_row(world, world.alice, rid)["state"] == "settled"
    assert_consistent(world)


@pytest.mark.parametrize("revoke", ["grant", "execution", "tokens"])
async def test_revocation_before_the_claim_denies(world, revoke):
    world.authority.faults["metered_claim"] = ["down"]
    assert (await run(world, world.alice, "m-1"))["state"] == "held"
    store = world.auth.store
    if revoke == "grant":
        store.revoke_grant(world.grant["grant_id"], "synthetic")
        expected = "grant_inactive"
    elif revoke == "execution":
        store.revoke_execution_credentials(execution_id=world.alice.execution_id,
                                           reason="synthetic")
        expected = "invalid_credential"
    else:
        store.revoke_all_tokens("synthetic")
        expected = "invalid_credential"
    await world.metered.reconcile()
    row = row_of(world, world.alice, "m-1")
    assert (row["state"], row["reason"]) == ("denied", expected)
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert world.service.work_runs == []
    assert_consistent(world)


async def test_cancel_before_the_claim_releases_everything(world):
    world.authority.faults["metered_claim"] = ["down"]
    assert (await run(world, world.alice, "m-1"))["state"] == "held"
    view = await verb(world, "metered_cancel", world.alice, "m-1")
    assert (view["state"], view["reason"]) == ("cancelled", "cancelled_by_payer")
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert auth_row(world, world.alice, "m-1")["state"] == "cancelled"
    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, world.alice, "m-2"))["state"] == "reserving"
    assert (await verb(world, "metered_cancel", world.alice, "m-2"))["state"] == "cancelled"
    arow = auth_row(world, world.alice, "m-2")
    assert (arow["state"], arow["grant_id"], arow["token_id"]) == ("cancelled", None, None)
    assert world.service.work_runs == []
    assert committed(world) == 0
    assert_consistent(world)


# --------------------------------------------------------------------------
# Authority separation, privacy, durable records
# --------------------------------------------------------------------------


async def test_metered_authority_is_separate_from_every_other_path(world):
    alice, bob = world.alice, world.bob
    tokens = {cap: await issue(world.auth, world.cfg, alice.account_id, alice.execution_id, cap)
              for cap in (BALANCE_READ_CAPABILITY, BALANCE_TRANSFER_CAPABILITY,
                          BALANCE_PURCHASE_CAPABILITY)}
    for token in (*tokens.values(), "cpbmt_" + "x" * 43, ""):
        assert (await run_error(world, alice, "m-1", token=token)).code == "unauthorized"
    assert count(world.store, "metered_requests") == 0

    # A metered token cannot transfer or buy.
    transfers = BalanceTransfers(world.store, world.cfg, authority=world.authority)
    with pytest.raises(RpcError) as excinfo:
        await transfers.transfer_submit(ctx(world.cfg, Role.DASH), {
            "token": alice.token, "source_ip": IP, "request_id": "x-1",
            "from_account_id": "wallet-a", "to_account_id": "wallet-b",
            "asset_code": ASSET, "amount": 1,
        })
    assert excinfo.value.code == "unauthorized"
    purchases = BalancePurchases(world.store, world.cfg, authority=world.authority, services={})
    with pytest.raises(RpcError) as excinfo:
        await purchases.purchase_submit(ctx(world.cfg, Role.DASH), {
            "token": alice.token, "source_ip": IP, "request_id": "p-1",
            "from_account_id": "wallet-a", "offer_id": "offer-x", "request_ref": "q-1",
        })
    assert excinfo.value.code == "unauthorized"

    # Purchase and transfer grants do not authorize metered work (bob has only those).
    for capability, extra in ((BALANCE_PURCHASE_CAPABILITY, {"service_id": SVC}),
                              (BALANCE_TRANSFER_CAPABILITY, {})):
        await world.auth.create_grant(ctx(world.cfg, Role.DASH), {
            "capability": capability, "account_id": bob.account_id, "asset_code": ASSET,
            **extra,
        })
    view = await run(world, bob, "m-1")
    assert (view["state"], view["reason"]) == ("denied", "no_active_grant")
    # A metered grant for another service does not cover this one.
    view = await run(world, alice, "m-other", quote="quote-other")
    assert (view["state"], view["reason"]) == ("denied", "no_active_grant")

    # Its own ledger request ids and category.
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    rows = world.store.db.execute(
        "SELECT request_id, category FROM operations WHERE initiator = ? ORDER BY seq",
        (alice.account_id,),
    ).fetchall()
    assert [(r["request_id"], r["category"]) for r in rows] == [
        ("metered:m-1:hold", "metered"), ("metered:m-1:capture", "metered"),
    ]
    assert_consistent(world)


async def test_legacy_usd_path_is_no_metered_authority(world):
    store, alice = world.auth.store, world.alice
    token_id = store.db.execute(
        "SELECT token_id FROM tokens WHERE capability = ? AND account_id = ?",
        (BALANCE_METERED_CAPABILITY, alice.account_id),
    ).fetchone()["token_id"]
    before = snapshot_auth(world.auth), store.db.execute(
        "SELECT COUNT(*) FROM reservations").fetchone()[0]
    for kwargs in ({"account_id": alice.account_id}, {}, {"token_id": token_id}):
        result = store.reserve(capability=BALANCE_METERED_CAPABILITY, amount_usd=0.0, **kwargs)
        assert (result["granted"], result["reason"], result["reservation_id"]) == (
            False, "unsupported_grant", None,
        )
    with transaction(store.db) as conn:
        assert store._select_grant(conn, BALANCE_METERED_CAPABILITY, 0.0,
                                   account_id=alice.account_id) == (None, "unsupported_grant")
    assert (snapshot_auth(world.auth), store.db.execute(
        "SELECT COUNT(*) FROM reservations").fetchone()[0]) == before


async def test_unsupported_authority_forms_are_refused_not_ignored(world):
    dash = ctx(world.cfg, Role.DASH)
    base = {"capability": BALANCE_METERED_CAPABILITY, "account_id": world.bob.account_id,
            "asset_code": ASSET, "service_id": SVC}
    for extra in ({"max_spend_usd": 5.0}, {"delegatable": True}, {"scope": {"x": 1}},
                  {"max_total_subunits": UNIT}, {"max_total_subunits": 1.5}, {"max_total_subunits": 0},
                  {"service_id": "Bad Service"}):
        with pytest.raises(RpcError) as excinfo:
            await world.auth.create_grant(dash, {**base, **extra})
        assert excinfo.value.code == "bad_request"
    with transaction(world.auth.store.db) as conn:
        conn.execute(
            "INSERT INTO grants (grant_id, capability, scope, max_spend_usd, max_invocations, "
            "created_at, expires_at, created_by, account_id, delegatable, revocable) "
            "VALUES ('grant_legacy', ?, '{}', 100.0, NULL, ?, NULL, 'OWNER', ?, 0, 1)",
            (BALANCE_METERED_CAPABILITY, utc_now(), world.bob.account_id),
        )
    view = await run(world, world.bob, "m-1")
    assert (view["state"], view["reason"]) == ("denied", "unsupported_grant")


async def test_other_accounts_learn_nothing(world):
    alice, bob = world.alice, world.bob
    await run(world, alice, "m-1")
    for name in ("metered_status", "metered_receipt", "metered_cancel"):
        assert (await verb_error(world, name, bob, "m-1")).code == "not_found"
    await metered_grant(world, bob)
    assert (await run_error(world, bob, "b-1", source="wallet-a")).code == "not_found"
    rows = world.auth.store.db.execute(
        "SELECT event_type, payload FROM audit_outbox WHERE event_type LIKE 'auth.metered_%' "
        "ORDER BY stream_seq"
    ).fetchall()
    assert [r["event_type"] for r in rows] == [
        "auth.metered_reserved", "auth.metered_claimed", "auth.metered_settled",
    ]
    for r in rows:
        text = r["payload"]
        assert str(PARTIAL) not in text and str(MAX) not in text
        assert "wallet-" not in text and ASSET not in text and alice.token not in text


async def test_metered_records_are_immutable(world):
    await run(world, world.alice, "m-1")
    await run(world, world.alice, "m-2", ref="q-zero")
    for sql in (
        "UPDATE metered_requests SET max_amount = max_amount + 1",
        "UPDATE metered_requests SET beneficiary_account_id = 'wallet-b'",
        "UPDATE metered_requests SET charged_amount = 0 WHERE request_id = 'm-1'",
        "UPDATE metered_requests SET actual_cost = 1 WHERE request_id = 'm-1'",
        "UPDATE metered_requests SET evidence_id = 'use_x' WHERE request_id = 'm-1'",
        "UPDATE metered_requests SET state = 'dispatching' WHERE request_id = 'm-2'",
        "UPDATE metered_requests SET auth_finalized = 0",
        "DELETE FROM metered_requests",
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.store.db) as conn:
                conn.execute(sql)
    for sql in (
        "UPDATE metered_authorizations SET charged_amount = 1",
        "UPDATE metered_authorizations SET max_amount = 1",
        "UPDATE metered_authorizations SET state = 'claimed'",
        "DELETE FROM metered_authorizations",
        "UPDATE wallet_permissions SET service_id = 'different'",
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.auth.store.db) as conn:
                conn.execute(sql)
    rid = row_of(world, world.alice, "m-1")["dispatch_id"]
    for sql, params in (
        ("UPDATE statements SET actual_cost = 1", ()),
        ("DELETE FROM statements", ()),
        ("UPDATE dispatches SET state = 'running'", ()),
        ("DELETE FROM dispatches", ()),
        ("INSERT INTO statements (statement_id, dispatch_id, seq, kind, actual_cost, "
         "action_outcome, created_at) VALUES ('use_2', ?, 9, 'final', 1, 'succeeded', 'x')",
         (rid,)),
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.service.db) as conn:
                conn.execute(sql, params)
    assert_consistent(world)


# --------------------------------------------------------------------------
# Review fix 1: verified overrun evidence is durable before money moves
# --------------------------------------------------------------------------

CAPTURE_FAILURE = (
    "CREATE TRIGGER synthetic_capture_failure BEFORE INSERT ON operations "
    "WHEN NEW.op_type = 'capture' AND NEW.category = 'metered' "
    "BEGIN SELECT RAISE(ABORT, 'synthetic capture failure'); END"
)


def fail_captures(w, how: str):
    """Make every metered capture fail until the returned function is
    called: a database-level abort (sqlite3 error), or a refusal raised by
    the store (BalanceError). Deterministic; nothing else is affected."""
    if how == "database_abort":
        with transaction(w.store.db) as conn:
            conn.execute(CAPTURE_FAILURE)

        def restore() -> None:
            with transaction(w.store.db) as conn:
                conn.execute("DROP TRIGGER synthetic_capture_failure")
        return restore

    def refuse(*args, **kwargs):
        raise HoldNotOpen("synthetic capture refusal")
    w.store._capture_plan = refuse
    return lambda: delattr(w.store, "_capture_plan")


def outbox_event(store: BalanceStore, event_id: str):
    return store.db.execute(
        "SELECT * FROM audit_outbox WHERE event_id = ?", (event_id,)
    ).fetchone()


@pytest.mark.parametrize("how", ["store_refusal", "database_abort"])
async def test_failed_overrun_capture_keeps_incident_and_gate_until_recovered(world, how):
    alice, bob, store = world.alice, world.bob, world.store
    await metered_grant(world, bob)
    restore = fail_captures(world, how)
    if how == "store_refusal":
        view = await run(world, alice, "m-1", ref="q-over")
        assert (view["state"], view["charged_amount"], view["under_review"]) == (
            "dispatching", None, True,
        )
    else:
        assert (await run_error(world, alice, "m-1", ref="q-over")).code == "balance_unavailable"
    assert row_of(world, alice, "m-1")["state"] == "dispatching"

    # No money moved: the maximum is still held, nothing was captured.
    assert bal(world, "wallet-a") == (10 * UNIT, MAX, 10 * UNIT - MAX)
    assert ops(world, "capture") == 0
    # The verified evidence is durable: a PROPOSED charge, nothing committed.
    [inc] = list_incidents(store, CORRECTOR)
    assert (inc["kind"], inc["actual_cost"], inc["proposed_charge"], inc["unfunded_amount"],
            inc["max_amount"]) == ("overrun", OVER, MAX, OVER - MAX, MAX)
    assert (inc["charged_amount"], inc["charge_operation_id"]) == (None, None)
    # ... and recorded through the outbox in the transaction that created it.
    event = outbox_event(store, opened_event_id(inc["incident_id"]))
    assert event["event_type"] == INCIDENT_OPENED and event["status"] == "pending"
    payload = json.loads(event["payload"])
    assert (payload["proposed_charge"], payload["unfunded_amount"]) == (MAX, OVER - MAX)
    assert "charged_amount" not in payload

    # The gate is closed: no new risky dispatch, for any account.
    assert not gate_open(store, SVC)
    before = snapshot_balance(store), snapshot_auth(world.auth)
    for who, rid in ((alice, "m-2"), (bob, "b-1")):
        assert (await run_error(world, who, rid)).code == "service_gated"
    assert (snapshot_balance(store), snapshot_auth(world.auth)) == before
    # An uncommitted overrun cannot be resolved away (which would reopen the gate).
    with pytest.raises(InvalidRequest):
        resolve_incident(store, CORRECTOR, inc["incident_id"], resolution="owner_reviewed")
    assert not gate_open(store, SVC)
    # Still failing: retries keep everything exactly as it is.
    for _ in range(2):
        assert (await world.metered.reconcile())["unresolved"] == 1
    assert len(list_incidents(store, CORRECTOR)) == 1 and ops(world, "capture") == 0
    assert_consistent(world)

    # Recovery: settled from the persisted evidence, once.
    restore()
    assert await world.metered.reconcile() == {"examined": 1, "resolved": 1, "unresolved": 0}
    row = row_of(world, alice, "m-1")
    assert (row["state"], row["actual_cost"], row["charged_amount"],
            row["overrun_incident_id"]) == ("settled", OVER, MAX, inc["incident_id"])
    assert ops(world, "capture") == 1
    assert bal(world, "wallet-a") == (10 * UNIT - MAX, 0, 10 * UNIT - MAX)
    assert bal(world, "svc-revenue") == (MAX, 0, MAX)
    [inc] = list_incidents(store, CORRECTOR)
    assert (inc["proposed_charge"], inc["charged_amount"], inc["charge_operation_id"]) == (
        MAX, MAX, row["capture_operation_id"],
    )
    assert store.get_operation(SYSTEM, row["capture_operation_id"])["refs"]["incident"] == (
        inc["incident_id"]
    )
    assert auth_row(world, alice, "m-1")["charged_amount"] == MAX
    # The work ran once and was never dispatched again.
    assert len(world.service.work_runs) == 1 and count(world.service, "dispatches") == 1
    n_ops = count(store, "operations")
    assert (await world.metered.reconcile())["examined"] == 0
    assert count(store, "operations") == n_ops
    assert_consistent(world)

    # Only now may the owner resolve it; the resolution is an outbox record too.
    assert resolve_incident(store, CORRECTOR, inc["incident_id"],
                            resolution="owner_reviewed") is True
    resolved = outbox_event(store, resolved_event_id(inc["incident_id"]))
    assert (resolved["event_type"], resolved["actor"]) == (INCIDENT_RESOLVED, "synthetic-owner")
    assert json.loads(resolved["payload"])["resolution"] == "owner_reviewed"
    assert gate_open(store, SVC)
    assert (await run(world, bob, "b-1"))["charged_amount"] == PARTIAL
    assert_consistent(world)


async def test_settlement_after_restart_is_bound_to_the_persisted_evidence(world):
    alice = world.alice
    fail_captures(world, "store_refusal")
    assert (await run(world, alice, "m-1", ref="q-over"))["state"] == "dispatching"
    [inc] = list_incidents(world.store, CORRECTOR)
    close_world(world)                       # restart: nothing kept in memory
    open_world(world)

    service = TamperingService(world.service)
    use_services(world, service)
    changed = _first_statement(actual_cost=OVER + 1)
    service.rewrites["status"] = [changed]
    assert (await world.metered.reconcile())["resolved"] == 1
    # The service was not asked again: the persisted evidence decided.
    assert service.rewrites["status"] == [changed]
    row = row_of(world, alice, "m-1")
    assert (row["actual_cost"], row["charged_amount"], row["evidence_digest"]) == (
        OVER, MAX, inc["evidence_digest"],
    )
    assert ops(world, "capture") == 1
    assert_consistent(world)


# --------------------------------------------------------------------------
# Review fix 2: late and conflicting evidence is kept, by content
# --------------------------------------------------------------------------


async def test_changed_content_under_a_settled_statement_id_is_never_suppressed(world):
    alice, store = world.alice, world.store
    await run(world, alice, "m-1", ref="q-over")
    row = row_of(world, alice, "m-1")
    service = TamperingService(world.service)
    use_services(world, service)
    plus_one = _first_statement(actual_cost=OVER + 1)
    service.rewrites["status"] = [plus_one, plus_one, _first_statement(actual_cost=OVER + 2)]
    for _ in range(3):
        assert (await world.metered.review_evidence(row["dispatch_id"]))["flagged"] == 1
    conflicts = [i for i in list_incidents(store, CORRECTOR)
                 if i["kind"] == "conflicting_evidence"]
    # Identical evidence once; each different content its own record.
    assert sorted(i["actual_cost"] for i in conflicts) == [OVER + 1, OVER + 2]
    assert {i["statement_id"] for i in conflicts} == {row["evidence_id"]}
    assert len({i["evidence_digest"] for i in conflicts} | {row["evidence_digest"]}) == 3
    for i in conflicts:
        assert (i["proposed_charge"], i["charged_amount"], i["unfunded_amount"]) == (
            None, None, None,
        )
    # Charged once, on the evidence the settlement is bound to.
    assert ops(world, "capture") == 1
    assert (row_of(world, alice, "m-1")["charged_amount"], committed(world)) == (MAX, MAX)
    assert bal(world, "wallet-a") == (10 * UNIT - MAX, 0, 10 * UNIT - MAX)
    assert_consistent(world)


async def test_changed_late_amendment_under_the_same_statement_id_is_kept(world):
    alice, store = world.alice, world.store
    await run(world, alice, "m-1")
    row = row_of(world, alice, "m-1")
    late = world.service.amend_usage(row["dispatch_id"], 11, "succeeded")
    assert (await world.metered.review_evidence(row["dispatch_id"]))["flagged"] == 1
    ledger = snapshot_balance(store)

    def late_costs(cost):
        return lambda a: {**a, "statements": [a["statements"][0],
                                              {**a["statements"][1], "actual_cost": cost}]}
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["status"] = [late_costs(12), late_costs(12), lambda a: a]
    for _ in range(3):
        assert (await world.metered.review_evidence(row["dispatch_id"]))["flagged"] == 1
    found = [(i["kind"], i["statement_id"], i["actual_cost"])
             for i in list_incidents(store, CORRECTOR)]
    assert found == [("additional_evidence", late, 11), ("conflicting_evidence", late, 12)]
    expected = {evidence_digest(row["dispatch_id"], {
        "statement_id": late, "kind": "amendment", "actual_cost": cost,
        "action_outcome": "succeeded"}) for cost in (11, 12)}
    assert {i["evidence_digest"] for i in list_incidents(store, CORRECTOR)} == expected
    # Never charged: ledger, settlement record and Auth unchanged.
    after = snapshot_balance(store)
    for table in ("balances", "operations", "holds", "postings", "posting_lines",
                  "metered_requests"):
        assert after[table] == ledger[table], table
    assert auth_row(world, alice, "m-1")["charged_amount"] == PARTIAL
    assert_consistent(world)


async def test_statements_about_activity_settled_as_not_dispatched_are_conflicting(world):
    view = await run(world, world.alice, "m-1", quote="quote-mismatch")
    assert view["settlement_basis"] == "not_dispatched"
    service = TamperingService(world.service)
    use_services(world, service)
    statement = {"statement_id": "use_forged", "kind": "final", "actual_cost": 9,
                 "action_outcome": "succeeded"}
    service.rewrites["status"] = [
        lambda a: {"outcome": "final", "dispatch_id": a["dispatch_id"],
                   "dispatch_digest": a["dispatch_digest"], "statements": [statement]},
    ] * 2
    for _ in range(2):
        assert (await world.metered.review_evidence(row_of(world, world.alice, "m-1")["dispatch_id"]))["flagged"] == 1
    [inc] = list_incidents(world.store, CORRECTOR)
    assert (inc["kind"], inc["statement_id"], inc["actual_cost"]) == (
        "conflicting_evidence", "use_forged", 9,
    )
    assert ops(world, "capture") == 0
    assert_consistent(world)


def _not_dispatched(reason):
    return lambda a: {"outcome": "not_dispatched", "dispatch_id": a["dispatch_id"],
                      "dispatch_digest": a["dispatch_digest"], "reason": reason}


@pytest.mark.parametrize("settled", ["not_dispatched", "dispatched"])
@pytest.mark.parametrize("reason", [None, 7, "", "Not-Valid", "a" * 65, ["service_gated"]])
async def test_a_malformed_not_dispatched_reason_is_never_a_clean_named_review(
        world, settled, reason):
    """Named review validates the reason exactly as settlement does: a
    correlated not_dispatched answer with a malformed reason is ambiguous
    evidence (one incident with its Trusted Log event), never consistent,
    whatever the receipt was settled on."""
    quote = "quote-mismatch" if settled == "not_dispatched" else "quote-basic"
    view = await run(world, world.alice, "m-1", quote=quote)
    assert (view["settlement_basis"] == "not_dispatched") == (settled == "not_dispatched")
    ledger = snapshot_balance(world.store)
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["status"] = [_not_dispatched(reason)] * 2
    dispatch = row_of(world, world.alice, "m-1")["dispatch_id"]
    for _ in range(2):
        summary = await world.metered.review_evidence(dispatch)
        assert (summary["flagged"], summary["consistent"]) == (1, 0)
    [inc] = list_incidents(world.store, CORRECTOR)
    assert (inc["kind"], inc["request_id"]) == ("ambiguous_evidence", "m-1")
    assert world.store.db.execute(
        "SELECT COUNT(*) FROM audit_outbox WHERE event_type = 'balance.metered_incident_opened'"
    ).fetchone()[0] == 1
    after = snapshot_balance(world.store)
    for table in ("balances", "operations", "holds", "postings", "posting_lines"):
        assert after[table] == ledger[table], table
    assert_consistent(world)


async def test_a_well_formed_not_dispatched_reason_stays_a_clean_named_review(world):
    view = await run(world, world.alice, "m-1", quote="quote-mismatch")
    assert view["settlement_basis"] == "not_dispatched"
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["status"] = [_not_dispatched("other_reason")]
    dispatch = row_of(world, world.alice, "m-1")["dispatch_id"]
    assert (await world.metered.review_evidence(dispatch))["consistent"] == 1
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert_consistent(world)


# --------------------------------------------------------------------------
# Review fix 3: incidents through the outbox and the Trusted Log
# --------------------------------------------------------------------------


class DirectLog:
    """Reaches the log's handler with the Balance uid, as the socket would."""

    def __init__(self, log: LogService, caller: CallContext) -> None:
        self.log = log
        self.caller = caller
        self.calls = 0

    async def deliver(self, **kwargs):
        self.calls += 1
        return await self.log.append(self.caller, {"producer": "balance_service", **kwargs})


class LoseAcknowledgement:
    def __init__(self, real) -> None:
        self.real = real

    async def deliver(self, **kwargs):
        await self.real.deliver(**kwargs)
        raise RpcError("no_response", "append")


class LogDown:
    async def deliver(self, **kwargs):
        raise RpcError("unavailable", "synthetic log outage")


def end_backoff(store: BalanceStore) -> None:
    with transaction(store.db) as conn:
        conn.execute("UPDATE audit_outbox SET next_attempt_at = '' WHERE status = 'pending'")


def with_log_delivery(cfg):
    return dataclasses.replace(cfg, raw={
        **cfg.raw, "balance": {**cfg.raw["balance"], "trusted_log_delivery": True},
    })


NON_FINANCIAL_READERS = (Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.AUTH, Role.KILLSWITCH)


async def test_incident_records_reach_the_trusted_log_reliably(world):
    alice, store = world.alice, world.store
    cfg = with_log_delivery(world.cfg)
    log = LogService(cfg)
    try:
        client = DirectLog(log, ctx(cfg, Role.BALANCE))
        delivery = BalanceLogDelivery(store, cfg, log_client=client)
        assert (await delivery.deliver_pending())["failed"] == 0        # setup history
        restore = fail_captures(world, "store_refusal")
        assert (await run(world, alice, "m-1", ref="q-over"))["state"] == "dispatching"
        [inc] = list_incidents(store, CORRECTOR)
        opened = opened_event_id(inc["incident_id"])
        pending = [r["event_id"] for r in store.db.execute(
            "SELECT event_id FROM audit_outbox WHERE status = 'pending' ORDER BY stream_seq")]
        assert pending[-1] == opened                     # the hold, then the incident
        assert (await delivery.deliver_pending(limit=len(pending) - 1))["delivered"] == (
            len(pending) - 1
        )

        # The incident is delivered although its capture failed; a log
        # outage and a lost acknowledgement lose nothing and duplicate nothing.
        ledger = {t: snapshot_balance(store)[t] for t in ("balances", "operations", "holds")}
        delivery.relay.log_client = LogDown()
        assert (await delivery.deliver_pending())["failed"] == 1
        delivery.relay.log_client = LoseAcknowledgement(client)
        end_backoff(store)
        assert (await delivery.deliver_pending())["failed"] == 1
        assert outbox_event(store, opened)["status"] == "pending"
        delivery.relay.log_client = client
        end_backoff(store)
        assert (await delivery.deliver_pending())["delivered"] == 1
        assert {t: snapshot_balance(store)[t] for t in ledger} == ledger

        restore()
        await world.metered.reconcile()
        assert resolve_incident(store, CORRECTOR, inc["incident_id"],
                                resolution="owner_reviewed") is True
        assert (await delivery.deliver_pending()) == {"delivered": 2, "rejected": 0, "failed": 0}

        rows = [dict(r) for r in store.db.execute(
            "SELECT * FROM audit_outbox WHERE event_type IN (?, ?) ORDER BY stream_seq",
            (INCIDENT_OPENED, INCIDENT_RESOLVED))]
        events = [e for e in log.db.execute(
            "SELECT * FROM trusted_events WHERE event_type LIKE 'balance.metered_incident_%' "
            "ORDER BY seq")]
        assert [e["event_type"] for e in events] == [INCIDENT_OPENED, INCIDENT_RESOLVED]
        for row, event in zip(rows, events):
            stored = json.loads(event["payload"])
            assert stored["_event"]["id"] == row["event_id"]
            assert {k: v for k, v in stored.items() if k != "_event"} == json.loads(row["payload"])
            assert (event["producer"], event["actor"]) == ("balance", row["actor"])
            assert (row["status"], row["log_seq"]) == ("delivered", event["seq"])
            check_incident_event(row["event_type"], json.loads(row["payload"]))
            # Digests and integers only: no raw evidence, no dispatch reference.
            text = event["payload"]
            for raw in (inc["statement_id"], inc["dispatch_id"], inc["detail"], "detail",
                        "statement", alice.token):
                assert raw not in text, raw
        assert json.loads(events[0]["payload"])["evidence_digest"] == inc["evidence_digest"]
        # Recorded once per stable id despite the lost acknowledgement.
        assert log.db.execute(
            "SELECT COUNT(*) FROM event_receipts WHERE event_id = ?", (opened,),
        ).fetchone()[0] == 1
        again = await client.deliver(
            event_id=rows[0]["event_id"], event_type=rows[0]["event_type"],
            actor=rows[0]["actor"], payload=json.loads(rows[0]["payload"]),
            occurred_at=rows[0]["occurred_at"], event_version=rows[0]["event_version"],
        )
        assert again["duplicate"] is True and again["seq"] == rows[0]["log_seq"]

        # Private financial records: owner and operator only.
        for role in (Role.DASH, Role.LOG):
            seen = await log.query(ctx(cfg, role), {"event_type_prefix": "balance.metered_"})
            assert [r["event_type"] for r in seen] == [INCIDENT_RESOLVED, INCIDENT_OPENED]
        for role in NON_FINANCIAL_READERS:
            for args in ({}, {"limit": 1000}, {"event_type": INCIDENT_OPENED},
                         {"event_type_prefix": "balance.metered_"}):
                seen = await log.query(ctx(cfg, role), dict(args))
                assert not any(r["event_type"].startswith("balance.") for r in seen), role
        assert (await log.verify(ctx(cfg, Role.DASH), {"from_seq": 1}))["ok"] is True
        assert delivery.status()["rejected"] == 0
        assert_consistent(world)
    finally:
        log.db.close()


GOOD_OPENED = {
    "incident_id": "inc_" + "a" * 32, "kind": "overrun", "account_id": "acct-1",
    "request_id": "m-1", "service_id": SVC, "asset_code": ASSET, "max_amount": MAX,
    "actual_cost": OVER, "proposed_charge": MAX, "unfunded_amount": OVER - MAX,
    "evidence_digest": "b" * 64,
}
GOOD_RESOLVED = {
    "incident_id": "inc_" + "a" * 32, "kind": "overrun", "account_id": "acct-1",
    "request_id": "m-1", "service_id": SVC, "asset_code": ASSET, "resolution": "owner_reviewed",
}
GOOD_ADDITIONAL = {**GOOD_OPENED, "kind": "additional_evidence", "actual_cost": 11,
                   "proposed_charge": None, "unfunded_amount": None}

MALFORMED_INCIDENT_EVENTS = {
    "raw_detail": (INCIDENT_OPENED, {**GOOD_OPENED, "detail": '{"statement_id":"use_1"}'}),
    "raw_statement_id": (INCIDENT_OPENED, {**GOOD_OPENED, "statement_id": "use_1"}),
    "no_digest": (INCIDENT_OPENED, {k: v for k, v in GOOD_OPENED.items()
                                    if k != "evidence_digest"}),
    "digest_not_hex": (INCIDENT_OPENED, {**GOOD_OPENED, "evidence_digest": "use_1"}),
    "cost_float": (INCIDENT_OPENED, {**GOOD_OPENED, "actual_cost": float(OVER)}),
    "max_bool": (INCIDENT_OPENED, {**GOOD_OPENED, "max_amount": True}),
    "cost_text": (INCIDENT_OPENED, {**GOOD_OPENED, "actual_cost": str(OVER)}),
    "proposed_not_max": (INCIDENT_OPENED, {**GOOD_OPENED, "proposed_charge": MAX - 1}),
    "gap_not_full": (INCIDENT_OPENED, {**GOOD_OPENED, "unfunded_amount": OVER - MAX - 1}),
    "committed_charge": (INCIDENT_OPENED, {**GOOD_OPENED, "charged_amount": MAX}),
    "not_an_overrun": (INCIDENT_OPENED, {**GOOD_OPENED, "actual_cost": MAX}),
    "charge_without_overrun": (INCIDENT_OPENED, {**GOOD_ADDITIONAL, "proposed_charge": 1}),
    "unknown_kind": (INCIDENT_OPENED, {**GOOD_OPENED, "kind": "agent_debt"}),
    "bad_incident_id": (INCIDENT_OPENED, {**GOOD_OPENED, "incident_id": "inc_x"}),
    "free_text_resolution": (INCIDENT_RESOLVED, {**GOOD_RESOLVED,
                                                 "resolution": "Owner said it is fine"}),
    "resolution_with_amount": (INCIDENT_RESOLVED, {**GOOD_RESOLVED, "amount": 1}),
}


def test_incident_event_shapes_are_shared_and_exact():
    assert INCIDENT_KINDS == SCHEMA_INCIDENT_KINDS
    for event_type, payload in ((INCIDENT_OPENED, GOOD_OPENED),
                                (INCIDENT_OPENED, GOOD_ADDITIONAL),
                                (INCIDENT_RESOLVED, GOOD_RESOLVED)):
        check_incident_event(event_type, payload)
        assert prepare_check({"event_type": event_type, "actor": "balance_metered",
                              "payload": balance_outbox.canonical(payload)}) is None
    for event_type, payload in MALFORMED_INCIDENT_EVENTS.values():
        with pytest.raises(InvalidIncidentEvent):
            check_incident_event(event_type, payload)
        # Kept and reported locally, never sent.
        assert prepare_check({"event_type": event_type, "actor": "balance_metered",
                              "payload": balance_outbox.canonical(payload)}) == REJECT_MALFORMED


@pytest.mark.parametrize("name", sorted(MALFORMED_INCIDENT_EVENTS))
async def test_trusted_log_refuses_malformed_incident_records(world, name):
    cfg = with_log_delivery(world.cfg)
    log = LogService(cfg)
    try:
        event_type, payload = MALFORMED_INCIDENT_EVENTS[name]
        args = {"producer": "balance_service", "event_type": event_type,
                "actor": "balance_metered", "payload": payload,
                "event_id": "evt_bal_" + "1" * 32,
                "occurred_at": "2026-12-15T10:00:00.000000+00:00", "event_version": 1}
        with pytest.raises(RpcError) as excinfo:
            await log.append(ctx(cfg, Role.BALANCE), args)
        assert excinfo.value.code == "bad_request"
        assert log.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 0
        good = GOOD_OPENED if event_type == INCIDENT_OPENED else GOOD_RESOLVED
        assert (await log.append(ctx(cfg, Role.BALANCE), {**args, "payload": good}))["seq"] == 1
        # Only the Balance producer may write them at all.
        with pytest.raises(RpcError) as excinfo:
            await log.append(ctx(cfg, Role.DASH), {**args, "payload": good,
                                                   "event_id": "evt_bal_" + "2" * 32})
        assert excinfo.value.code == "denied"
    finally:
        log.db.close()


async def test_store_verification_detects_missing_or_altered_incident_records(world):
    await run(world, world.alice, "m-1", ref="q-over")
    [inc] = list_incidents(world.store, CORRECTOR)
    assert_consistent(world)
    event_id = opened_event_id(inc["incident_id"])
    payload = json.loads(outbox_event(world.store, event_id)["payload"])
    payload["unfunded_amount"] += 1
    with transaction(world.store.db) as conn:
        conn.execute("DROP TRIGGER audit_outbox_content_immutable")
        conn.execute("UPDATE audit_outbox SET payload = ? WHERE event_id = ?",
                     (balance_outbox.canonical(payload), event_id))
    problems = world.store.verify()["problems"]
    assert problems == [f"incident {inc['incident_id']}: event does not match"]
    with transaction(world.store.db) as conn:
        conn.execute("DROP TRIGGER audit_outbox_no_delete")
        conn.execute("DELETE FROM audit_outbox WHERE event_id = ?", (event_id,))
    assert world.store.verify()["problems"] == [f"incident {inc['incident_id']}: no event"]


def incident_snapshot(store: BalanceStore):
    incidents = [dict(r) for r in store.db.execute(
        "SELECT * FROM metered_incidents ORDER BY incident_id")]
    events = {r["event_id"]: (r["event_type"], r["actor"], r["payload"], r["occurred_at"])
              for r in store.db.execute(
                  "SELECT * FROM audit_outbox WHERE event_type IN (?, ?)",
                  (INCIDENT_OPENED, INCIDENT_RESOLVED))}
    return incidents, events


async def test_incidents_keep_all_evidence_and_events_after_restart(world):
    alice = world.alice
    await run(world, alice, "m-1", ref="q-over")
    [overrun] = list_incidents(world.store, CORRECTOR)
    assert resolve_incident(world.store, CORRECTOR, overrun["incident_id"],
                            resolution="owner_reviewed") is True
    await run(world, alice, "m-2")
    world.service.amend_usage(row_of(world, alice, "m-2")["dispatch_id"], 11, "succeeded")
    assert (await world.metered.review_evidence(row_of(world, alice, "m-2")["dispatch_id"]))["flagged"] == 1
    before = incident_snapshot(world.store)
    assert sorted(v[0] for v in before[1].values()) == [
        INCIDENT_OPENED, INCIDENT_OPENED, INCIDENT_RESOLVED,
    ]

    close_world(world)
    open_world(world)
    assert world.store.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 7
    # Every row, id, digest and committed charge, and the very same events.
    assert incident_snapshot(world.store) == before
    assert_consistent(world)


async def test_incomplete_incident_layout_does_not_rewrite_evidence(world):
    await run(world, world.alice, "m-1", ref="q-over")
    db = world.store.db
    with transaction(db) as conn:
        conn.execute("CREATE TEMP TABLE saved AS SELECT incident_id, detail FROM metered_incidents")
        assert conn.execute("SELECT COUNT(*) FROM saved").fetchone()[0] == 1
        conn.execute("DROP TABLE metered_incidents")
        conn.execute("CREATE TABLE metered_incidents AS SELECT * FROM saved")
        conn.execute("DROP TABLE saved")
    before = list(db.iterdump())
    with pytest.raises(SchemaError, match="unsupported metered incident"):
        BalanceStore(world.db_path)
    assert list(db.iterdump()) == before


# --------------------------------------------------------------------------
# One durable store per metered service id; the dispatcher answers
# --------------------------------------------------------------------------


def _empty_store(tmp_path, name="empty"):
    """Another, independent metering store under the world's service id. It
    never ran anything: asked about a dispatch, it would tombstone it and
    answer `not_dispatched/never_received`."""
    return SyntheticMeteringService(
        tmp_path / "svc" / f"{name}.db", service_id=SVC,
        quotes={"quote-basic": (ASSET, MAX, "svc-revenue")}, catalog=CATALOG)


def _earlier_build(w, services) -> BalanceMetered:
    """A coordinator of an earlier build: nothing checked or claimed at its
    start (every coordinator of this build claims its ids)."""
    metered = BalanceMetered(w.store, w.cfg, authority=w.authority, services={})
    metered.services = dict(services)
    return metered


LEDGER_TABLES = ("balances", "operations", "holds", "postings", "posting_lines",
                 "metered_requests")


async def test_a_second_metering_store_is_refused_and_never_answers_for_the_first(
        world, tmp_path):
    """Two independent metering stores (no Gateway hooks) under ONE service
    id. The world's store claimed the id when first registered; one request
    runs there with delayed usage and one is held before its claim. An
    empty second store is refused at construction, writing nothing. On a
    coordinator of an earlier build, its reconcile, direct drives, review
    and a new submission record, reserve, hold, claim and dispatch nothing,
    and it is never asked (its "never received" would void the hold of
    work that ran). The world's store reopened after a restart is the same
    owner and settles both once on verified usage."""
    alice = world.alice
    owner = world.service.recovery_owner()
    assert owner.startswith("mts_")
    assert service_owners(world) == {SVC: owner, OTHER_SVC: world.other_service.recovery_owner()}
    world.service.faults["dispatch"] = ["telemetry_delayed"]
    assert (await run(world, alice, "m-1"))["state"] == "dispatching"
    world.authority.faults["metered_claim"] = ["down"]
    assert (await run(world, alice, "m-2"))["state"] == "held"
    d1 = row_of(world, alice, "m-1")["dispatch_id"]
    empty = _empty_store(tmp_path)
    try:
        assert empty.recovery_owner() != owner
        before = snapshot_balance(world.store), snapshot_auth(world.auth), service_owners(world)
        for _ in range(2):
            with pytest.raises(ConfigError, match="another Gateway store or metering store"):
                BalanceMetered(world.store, world.cfg, authority=world.authority,
                               services={SVC: empty})
            assert (snapshot_balance(world.store), snapshot_auth(world.auth),
                    service_owners(world)) == before
        legacy = _earlier_build(world, {SVC: empty})
        payer = await legacy.verify(alice.token, IP)
        calls = list(world.authority.calls)
        for _ in range(2):
            await legacy.reconcile(limit=100)
            for request_id in ("m-1", "m-2"):
                await legacy._drive(alice.account_id, request_id, recovery=True)
            with pytest.raises(RpcError) as missing:
                await legacy.review_evidence(d1)
            assert missing.value.code == "not_found"
            with pytest.raises(RpcError) as excinfo:
                await legacy.submit(payer, request_id="m-3", from_account_id=alice.wallet,
                                    quote_id="quote-basic", request_ref="q-zero")
            assert excinfo.value.code == "service_unavailable"
        assert (snapshot_balance(world.store), snapshot_auth(world.auth),
                service_owners(world)) == before
        assert world.authority.calls == calls
        assert snapshot_service(empty) == {"dispatches": [], "statements": []}
        assert empty.work_runs == []
    finally:
        empty.close()

    close_world(world)
    open_world(world)                        # the same store reopened: the same owner
    assert world.service.recovery_owner() == owner
    world.service.report_usage(d1, PARTIAL, "succeeded")
    assert (await world.metered.reconcile())["resolved"] == 2
    for request_id in ("m-1", "m-2"):
        r = row_of(world, alice, request_id)
        assert (r["state"], r["settlement_basis"], r["charged_amount"],
                r["auth_finalized"]) == ("settled", "usage_evidence", PARTIAL, 1)
        assert auth_row(world, alice, request_id)["charged_amount"] == PARTIAL
        assert dispatcher_of(world, alice, request_id) == (True, owner)
    assert world.service.work_runs == [row_of(world, alice, "m-2")["dispatch_id"]]
    assert len(snapshot_service(world.service)["dispatches"]) == 2
    assert (ops(world, "capture"), ops(world, "void")) == (2, 0)
    assert bal(world, "wallet-a") == (10 * UNIT - 2 * PARTIAL, 0, 10 * UNIT - 2 * PARTIAL)
    assert service_owners(world)[SVC] == owner
    assert list_incidents(world.store, CORRECTOR) == []
    assert_consistent(world)


async def test_concurrent_metering_stores_claim_a_service_id_once(world, tmp_path):
    """Two metering stores are set up for one new service id at the same
    time, each through its own Balance connection. The claims serialize on
    Balance's write lock: exactly one coordinator exists, the other is
    refused, and the id belongs to the winner's store. Reopened, the
    winner is accepted and the loser refused again."""
    svc = "orphan-meter"
    start = threading.Barrier(2)
    results: dict[str, object] = {}

    def open_store(name):
        return SyntheticMeteringService(tmp_path / "svc" / f"{name}.db", service_id=svc,
                                        quotes={"quote-orphan": (ASSET, UNIT, "orphan-revenue")},
                                        catalog=CATALOG)

    def setup(name: str) -> None:
        store = BalanceStore(world.db_path)
        service = open_store(name)
        try:
            start.wait(timeout=10)
            try:
                BalanceMetered(store, world.cfg, authority=world.authority,
                               services={svc: service})
                results[name] = service.recovery_owner()
            except ConfigError as exc:
                results[name] = exc
        finally:
            service.close()
            store.close()

    threads = [threading.Thread(target=setup, args=(name,)) for name in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert len(results) == 2
    won = [n for n, v in results.items() if isinstance(v, str)]
    lost = [n for n, v in results.items() if isinstance(v, ConfigError)]
    assert len(won) == 1 and len(lost) == 1
    assert "another Gateway store or metering store" in str(results[lost[0]])
    assert service_owners(world)[svc] == results[won[0]]
    assert count(world.store, "metered_requests") == 0

    winner, loser = open_store(won[0]), open_store(lost[0])
    try:
        BalanceMetered(world.store, world.cfg, authority=world.authority,
                       services={svc: winner})
        with pytest.raises(ConfigError, match="another Gateway store or metering store"):
            BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={svc: loser})
        assert service_owners(world)[svc] == winner.recovery_owner()
    finally:
        winner.close()
        loser.close()


class _Unidentified:
    """A metering service that names no durable store (the superseded
    registration contract: an instance without an identity)."""

    service_id = "orphan-meter"

    async def dispatch(self, d):
        raise AssertionError("never dispatched")

    async def status(self, d):
        raise AssertionError("never asked")


class _Unreadable(_Unidentified):
    def recovery_owner(self):
        raise sqlite3.OperationalError("synthetic: identity unreadable")


class _Malformed(_Unidentified):
    def recovery_owner(self):
        return "not a store id!"


@pytest.mark.parametrize("kind", [_Unidentified, _Unreadable, _Malformed])
async def test_a_metering_service_without_a_verifiable_store_is_refused(world, kind):
    """Every metering service must name a verifiable durable store. One that
    names none, whose identity cannot be read, or is malformed, is refused
    at construction before anything is claimed or recorded; on a
    coordinator of an earlier build it is never served: new work is
    refused before anything is recorded, reserved or held."""
    before = snapshot_balance(world.store), snapshot_auth(world.auth), service_owners(world)
    with pytest.raises(ConfigError, match="names no durable store"):
        BalanceMetered(world.store, world.cfg, authority=world.authority,
                       services={"orphan-meter": kind()})
    assert (snapshot_balance(world.store), snapshot_auth(world.auth),
            service_owners(world)) == before
    legacy = _earlier_build(world, {"orphan-meter": kind()})
    payer = await legacy.verify(world.alice.token, IP)
    with pytest.raises(RpcError) as excinfo:
        await legacy.submit(payer, request_id="x-1", from_account_id="wallet-a",
                            quote_id="quote-orphan", request_ref="q-partial")
    assert excinfo.value.code == "service_unavailable"
    assert await legacy.reconcile() == {"examined": 0, "resolved": 0, "unresolved": 0}
    assert legacy._registered(world.store.db, "orphan-meter") is None
    with pytest.raises(RpcError) as missing:
        await legacy.review_evidence("not-created")
    assert missing.value.code == "not_found"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth),
            service_owners(world)) == before
    assert world.authority.calls == []


async def test_the_dispatchers_evidence_is_reviewed_after_settlement_and_restarts(
        world, tmp_path):
    """Usage arrives late, after a restart; the work settles once. The
    store the dispatch was recorded to then appends an amendment. After
    further restarts, that store (reopened) is asked again: the amendment
    is recorded once as additional evidence, however often reviewed; the
    charge, the receipt and the ledger are untouched. An empty store under
    the same id, on a coordinator of an earlier build, is never asked and
    records nothing (its "never received" would be a false conflicting
    evidence incident)."""
    alice = world.alice
    world.service.faults["dispatch"] = ["telemetry_delayed"]
    assert (await run(world, alice, "m-1"))["state"] == "dispatching"
    d = row_of(world, alice, "m-1")["dispatch_id"]
    close_world(world)
    open_world(world)
    world.service.report_usage(d, PARTIAL, "succeeded")
    assert (await world.metered.reconcile())["resolved"] == 1
    view = await verb(world, "metered_status", alice, "m-1")
    assert (view["state"], view["charged_amount"]) == ("settled", PARTIAL)
    receipt = await verb(world, "metered_receipt", alice, "m-1")
    ledger = snapshot_balance(world.store)
    late = world.service.amend_usage(d, 11, "succeeded")

    close_world(world)
    open_world(world)
    empty = _empty_store(tmp_path)
    try:
        legacy = _earlier_build(world, {SVC: empty})
        for _ in range(2):
            # Not a clean review: the empty store does not own the id.
            assert await legacy.review_evidence(d) == {
                "examined": 0, "consistent": 0, "flagged": 0, "unavailable": 0, "blocked": 1}
        assert snapshot_service(empty) == {"dispatches": [], "statements": []}
        assert list_incidents(world.store, CORRECTOR, state=None) == []
    finally:
        empty.close()

    for _ in range(2):
        assert await world.metered.review_evidence(d) == {
            "examined": 1, "consistent": 0, "flagged": 1, "unavailable": 0, "blocked": 0}
        close_world(world)
        open_world(world)
    incidents = list_incidents(world.store, CORRECTOR, state=None)
    assert [(i["kind"], i["evidence_ref"], i["actual_cost"]) for i in incidents] == [
        ("additional_evidence", late, 11)]
    after = snapshot_balance(world.store)
    for table in LEDGER_TABLES:
        assert after[table] == ledger[table], table
    again = await verb(world, "metered_receipt", alice, "m-1")
    assert {**again, "under_review": False} == receipt
    assert auth_row(world, alice, "m-1")["charged_amount"] == PARTIAL
    assert world.service.work_runs == []                 # the reopened store reran nothing
    assert_consistent(world)


def _never_received(answer):
    return {"outcome": "not_dispatched", "reason": "never_received",
            "dispatch_id": answer["dispatch_id"], "dispatch_digest": answer["dispatch_digest"]}


@pytest.mark.parametrize("dispatcher", ["recorded", "not_recorded", "unidentified"])
async def test_review_takes_negative_evidence_only_from_the_recorded_dispatcher(
        world, dispatcher):
    """A request settled on verified usage. Its review is then answered
    "never received" (a store that never saw the dispatch). From the store
    the dispatch is recorded to, that contradicts the settlement: recorded
    as conflicting evidence. For a dispatch made by an earlier build with
    no dispatcher recorded, or recorded as sent to an instance that named
    no store, no store is shown to be its dispatcher (the one owning the id
    now establishes nothing), so its later evidence (here, an amendment)
    could never be reviewed: the owning store's restart is refused with an
    owner-action error, repeatedly, before anything changes, and an
    instance set on an existing coordinator takes no new work. No store is
    asked and nothing is recorded; the charge and the ledger are never
    touched."""
    alice = world.alice
    await run(world, alice, "m-1")
    row = row_of(world, alice, "m-1")
    if dispatcher == "recorded":
        ledger = snapshot_balance(world.store)
        service = TamperingService(world.service)
        use_services(world, service)
        service.rewrites["status"] = [_never_received]
        summary = await world.metered.review_evidence(row["dispatch_id"])
        assert summary == {"examined": 1, "consistent": 0, "flagged": 1, "unavailable": 0,
                           "blocked": 0}
        assert [i["kind"] for i in list_incidents(world.store, CORRECTOR)] == [
            "conflicting_evidence"]
        after = snapshot_balance(world.store)
        for table in LEDGER_TABLES:
            assert after[table] == ledger[table], table
        assert auth_row(world, alice, "m-1")["charged_amount"] == PARTIAL
        assert_consistent(world)
        return

    owners = service_owners(world)
    world.service.amend_usage(row["dispatch_id"], 11, "succeeded")
    receipt = await verb(world, "metered_receipt", alice, "m-1")
    before = as_forgotten(world, snapshot_balance(world.store)), snapshot_auth(world.auth)
    evidence = snapshot_service(world.service)
    close_world(world)
    forget_dispatchers(world, reopen=False, unidentified=(
        ((alice, "m-1"),) if dispatcher == "unidentified" else ()))
    for attempt in range(2):
        if attempt:
            close_world(world)                           # restart again
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)                            # the owning store's restart
        stale = _earlier_build(world, {SVC: world.service})
        assert (await stale.review_evidence(row["dispatch_id"]))["examined"] == 0
        with pytest.raises(RpcError) as excinfo:
            await stale.submit(await stale.verify(alice.token, IP), request_id="m-new",
                               from_account_id=alice.wallet, quote_id="quote-basic",
                               request_ref="q-partial")
        assert excinfo.value.code == "service_unavailable"
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
        assert service_owners(world) == owners           # nothing claimed or reassigned
        assert snapshot_service(world.service) == evidence           # never asked
    assert dispatcher_of(world, alice, "m-1") == (
        (True, None) if dispatcher == "unidentified" else (False, None))
    world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                   services={})
    assert await verb(world, "metered_receipt", alice, "m-1") == receipt
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert_consistent(world)


async def test_named_audits_of_distinct_sources_progress_across_restarts(world):
    """Two independent sources, each with one amended receipt among settled
    ones. After every restart, a coordinator serving only one source audits
    its receipts by name: each amended receipt is recorded once as
    additional evidence, unamended ones are consistent, and the other
    source's receipt is never reviewed through it. No turn or queue state is
    written for review, the durable notices stay as they are, and the
    ledger is untouched."""
    alice = world.alice
    await metered_grant(world, alice, service=OTHER_SVC)
    order = ["o-1", "o-2", "m-1", "o-3", "m-2", "o-4"]
    for request_id in order:
        quote = "quote-other" if request_id.startswith("o-") else "quote-basic"
        assert (await run(world, alice, request_id, quote=quote))["state"] == "settled"
    world.service.amend_usage(row_of(world, alice, "m-2")["dispatch_id"], 3, "succeeded")
    world.other_service.amend_usage(row_of(world, alice, "o-4")["dispatch_id"], 3,
                                    "succeeded")
    ledger = snapshot_balance(world.store)
    notices = (world.service.evidence_notices(), world.other_service.evidence_notices())
    turns = list(world.store.db.execute("SELECT groups, turn FROM metered_reconcile_turn"))

    def coordinator(name):
        services = {SVC: world.service} if name == "a" else {OTHER_SVC: world.other_service}
        return BalanceMetered(world.store, world.cfg, authority=world.authority,
                              services=services)

    def dispatch(rid):
        return row_of(world, alice, rid)["dispatch_id"]

    for _ in range(2):
        for name, mine, amended, foreign in (("a", ["m-1", "m-2"], "m-2", "o-4"),
                                             ("b", ["o-1", "o-4"], "o-4", "m-2")):
            close_world(world)
            open_world(world)
            meter = coordinator(name)
            for rid in mine:
                result = await meter.review_evidence(dispatch(rid))
                assert result["blocked"] == result["unavailable"] == 0, (rid, result)
                assert result["examined"] == 1
                if rid != amended:
                    assert result["consistent"] == 1, (rid, result)
            # Not served by this coordinator: blocked, never a clean check.
            assert (await meter.review_evidence(dispatch(foreign)))["blocked"] == 1
    incidents = list_incidents(world.store, CORRECTOR, state=None)
    assert sorted((i["kind"], i["request_id"], i["actual_cost"]) for i in incidents) == [
        ("additional_evidence", "m-2", 3), ("additional_evidence", "o-4", 3)]
    assert list(world.store.db.execute("SELECT groups, turn FROM metered_reconcile_turn")) == turns
    assert (world.service.evidence_notices(), world.other_service.evidence_notices()) == notices
    after = snapshot_balance(world.store)
    for table in LEDGER_TABLES:
        assert after[table] == ledger[table], table
    assert_consistent(world)


def _svc_reviewer(w) -> BalanceMetered:
    return BalanceMetered(w.store, w.cfg, authority=w.authority, services={SVC: w.service})


async def test_an_audit_interrupted_after_its_incident_replays_once_without_recharging(
        world, monkeypatch):
    """The named audit commits its incident, then the process stops before
    reporting it. After a restart the same audit records nothing new: one
    incident and one audit event per distinct statement, no second charge,
    and the durable notice is still visible (a named audit consumes none)."""
    await run(world, world.alice, "a")
    dispatch = row_of(world, world.alice, "a")["dispatch_id"]
    world.service.amend_usage(dispatch, 3, "succeeded")
    notices = world.service.evidence_notices()
    assert [n[1] for n in notices] == [dispatch]
    review = world.metered._review_one

    async def interrupted(row, service):
        await review(row, service)
        raise RuntimeError("synthetic: stopped")    # after the incident committed

    monkeypatch.setattr(world.metered, "_review_one", interrupted)
    with pytest.raises(RuntimeError, match="stopped"):
        await world.metered.review_evidence(dispatch)
    assert len(list_incidents(world.store, CORRECTOR, state=None)) == 1
    before = snapshot_balance(world.store)
    close_world(world)
    open_world(world)
    assert (await world.metered.review_evidence(dispatch))["flagged"] == 1   # still differs
    assert snapshot_balance(world.store) == before                         # nothing new
    assert len(list_incidents(world.store, CORRECTOR, state=None)) == 1
    assert world.service.evidence_notices() == notices
    assert ops(world, "capture") == 1
    assert_consistent(world)


async def test_first_recovery_turn_checks_a_bound_fourth_record_only_once_during_selection(world):
    for i in range(4):
        world.authority.faults["metered_reserve"] = ["down"]
        assert (await run(world, world.alice, f"r-{i}"))["state"] == "reserving"
    checked, selected = [], []
    last = row_of(world, world.alice, "r-3")["dispatch_id"]

    def binds(dispatch):
        checked.append(dispatch["dispatch_id"])
        return checked[-1] == last

    world.service.binds_dispatch = binds
    reviewer = _svc_reviewer(world)
    recover = reviewer._recover_one

    async def record(row, summary):
        # Actual execution still rechecks the binding before every protected step.
        selected.append((row["request_id"], list(checked)))
        await recover(row, summary)

    reviewer._recover_one = record
    assert (await reviewer.reconcile(limit=1))["resolved"] == 1
    assert selected == [("r-3", [row_of(world, world.alice, f"r-{i}")["dispatch_id"]
                                 for i in range(4)])]
    assert checked[4:] and all(d == last for d in checked[4:])
    assert ops(world, "capture") == 1
    assert_consistent(world)


async def test_first_recovery_pass_reads_no_record_outside_the_scan_budget(world):
    """Freezing a group's first round reads index bounds only. For eight
    unbound records and limit=1, Balance reads and checks at most four
    records, on the first pass and on the next."""
    import re

    for i in range(8):
        world.authority.faults["metered_reserve"] = ["down"]
        assert (await run(world, world.alice, f"r-{i}"))["state"] == "reserving"
    checked = []

    def binds(dispatch):
        checked.append(dispatch["dispatch_id"])
        return False

    world.service.binds_dispatch = binds
    reviewer = _svc_reviewer(world)
    for _ in range(2):
        checked.clear()
        trace = []
        world.store.db.set_trace_callback(trace.append)
        try:
            result = await reviewer.reconcile(limit=1)
        finally:
            world.store.db.set_trace_callback(None)
        records = [q for q in trace
                   if re.search(r"SELECT (rowid AS pos, )?\* FROM metered_requests", q)]
        assert result["examined"] == 0
        assert len(checked) <= 4 and len(records) <= 4, (checked, records)
    assert ops(world, "capture") == 0
    assert_consistent(world)


async def test_notice_failure_rolls_back_the_amendment_with_it(world):
    await run(world, world.alice, "a")
    dispatch = row_of(world, world.alice, "a")["dispatch_id"]
    before = snapshot_service(world.service)
    world.service.db.execute(
        "CREATE TEMP TRIGGER fail_notice AFTER INSERT ON evidence_pending "
        "BEGIN SELECT RAISE(ABORT, 'enqueue interrupted'); END")
    with pytest.raises(sqlite3.IntegrityError, match="enqueue interrupted"):
        world.service.amend_usage(dispatch, 3, "succeeded")
    assert snapshot_service(world.service) == before
    assert world.service.evidence_notices() == []
    assert_consistent(world)


class _PreOwnershipBuild(BalanceMetered):
    """A coordinator of a build before service ownership was recorded: it
    claims and checks nothing, at its start or at any use. Used only to
    build such a store's history."""

    def _claim_owners(self) -> None:
        # Test-only source metadata allows the current evidence reader to
        # read the actual fixture store without claiming any durable owner.
        self._registrations = {
            sid: (service, service.recovery_owner(), service, service.db)
            for sid, service in self.services.items()
        }

    def _owner_of(self, service):
        return self._read_owner(service)

    def _registered(self, conn, service_id):
        return self.services.get(service_id)

    def _finalizable_in(self, conn, row):
        # Nor did it check a settlement's attribution before reporting it
        # to Auth.
        return True


async def _seed_prior_dispatch(w, legacy, bob):
    """Build pre-guard history only in the temporary test database.
    Restore both guards before testing any current behavior."""
    db = w.store.db
    guards = list(db.execute("SELECT name, sql FROM sqlite_master WHERE type='trigger' AND "
                             "name IN ('metered_requests_settles_claimed_dispatch', "
                             "'metered_requests_settling_store')"))
    assert len(guards) == 2
    for name, _ in guards:
        db.execute(f"DROP TRIGGER {name}")
    try:
        return await legacy.submit(await legacy.verify(bob.token, IP), request_id="b-1",
                                   from_account_id=bob.wallet, quote_id="quote-basic",
                                   request_ref="q-partial")
    finally:
        for _, sql in guards:
            db.execute(sql)


def drop_service_owners(w) -> None:
    """Turn the (closed) Balance store into one from a build without service
    ownership records; reopening creates the table empty."""
    raw = sqlite3.connect(w.db_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            conn.execute("DROP TRIGGER metered_service_owners_no_update")
            conn.execute("DROP TRIGGER metered_service_owners_no_delete")
            conn.execute("DROP TABLE metered_service_owners")
    finally:
        raw.close()


@pytest.mark.parametrize("history", ["another_store", "absent", "unknown"])
async def test_an_incompatible_historical_upgrade_is_refused_before_anything_changes(
        world, tmp_path, history):
    """A Balance store from a build without service ownership records holds
    SETTLED work of one service id whose later evidence only its dispatcher
    could show: `another_store`, work dispatched to a second metering store
    (which then appends an amendment) besides the original store's own;
    `absent` and `unknown`, the original store's work with no dispatcher
    recorded, or an unknown one. Claiming the id for whichever store opens
    first would leave that work without a verifiable path to review its
    later evidence. Every registration, the original store's restart
    included, is refused with an owner-action error, repeatedly, before
    anything is claimed (not even another service's id), accepted or
    changed. Records, receipts, holds, incidents and the stores' evidence
    are kept exactly as they are."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, bob)
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    second = _empty_store(tmp_path, "second")
    try:
        settled = [(alice, "m-1")]
        if history == "another_store":
            legacy = _PreOwnershipBuild(world.store, world.cfg, authority=world.authority,
                                        services={SVC: second})
            view = await _seed_prior_dispatch(world, legacy, bob)
            assert (view["state"], view["charged_amount"]) == ("settled", PARTIAL)
            assert dispatcher_of(world, bob, "b-1") == (True, second.recovery_owner())
            second.amend_usage(row_of(world, bob, "b-1")["dispatch_id"], 11, "succeeded")
            settled.append((bob, "b-1"))
        else:
            world.service.amend_usage(row_of(world, alice, "m-1")["dispatch_id"], 11,
                                      "succeeded")
        receipts = [(key, await verb(world, "metered_receipt", *key)) for key in settled]
        ledger = snapshot_balance(world.store)
        if history != "another_store":
            ledger = as_forgotten(world, ledger)         # forgotten below
        before = ledger, snapshot_auth(world.auth)
        evidence = snapshot_service(world.service), snapshot_service(second)
        close_world(world)
        if history != "another_store":
            forget_dispatchers(world, reopen=False, unidentified=(
                ((alice, "m-1"),) if history == "unknown" else ()))
        drop_service_owners(world)

        for attempt in range(2):
            if attempt:
                close_world(world)                       # restart again
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)                        # the original store's restart
            with pytest.raises(ConfigError, match="owner decision"):
                BalanceMetered(world.store, world.cfg, authority=world.authority,
                               services={SVC: second})
            assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
            assert service_owners(world) == {}           # not even OTHER_SVC's claim
            assert (snapshot_service(world.service), snapshot_service(second)) == evidence

        world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                       services={})
        for key, receipt in receipts:
            assert await verb(world, "metered_receipt", *key) == receipt
        assert list_incidents(world.store, CORRECTOR, state=None) == []
        assert (ops(world, "capture"), ops(world, "void")) == (len(settled), 0)
        assert_consistent(world)
    finally:
        second.close()


def predispatch_provenance(w, who, request_id) -> bool:
    """Whether the record has recorded pre-dispatch settlement provenance."""
    return w.store.db.execute(
        "SELECT predispatch_settled FROM metered_requests WHERE account_id = ? "
        "AND request_id = ?", (who.account_id, request_id)).fetchone()[0] == 1


def set_provenance(conn, who, request_id, value: int = 1) -> None:
    """A direct write of the provenance, outside any transition."""
    conn.execute("UPDATE metered_requests SET predispatch_settled = ? WHERE account_id = ? "
                 "AND request_id = ?", (value, who.account_id, request_id))


def drop_predispatch_provenance(w) -> None:
    """Turn the (closed) Balance store into one from a build that recorded
    no pre-dispatch provenance: every record has none (as the column
    added to such a store reads) and there is no review-block indicator
    yet (the next open rebuilds it)."""
    raw = sqlite3.connect(w.db_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            conn.execute("DROP TRIGGER metered_requests_predispatch_only_in_transition")
            conn.execute("UPDATE metered_requests SET predispatch_settled = 0")
            drop_review_blocks(conn)
    finally:
        raw.close()


async def _settle_gated_before_dispatch(w, who, request_id):
    """`request_id` is authorized (claimed at Auth) but not yet dispatched
    when an overrun (`over-1`, dispatched to the world's store) closes the
    service's gate; recovery then settles it at zero without sending it to
    any store."""
    w.authority.faults["metered_claim"] = ["lost"]              # claimed at Auth only
    assert (await run(w, who, request_id))["state"] == "held"
    assert auth_row(w, who, request_id)["state"] == "claimed"
    assert (await run(w, who, "over-1", ref="q-over"))["state"] == "settled"
    assert not gate_open(w.store, SVC)
    await w.metered.reconcile()
    row = row_of(w, who, request_id)
    assert (row["state"], row["settlement_basis"], row["reason"], row["charged_amount"]) == (
        "settled", "not_dispatched", "service_gated", 0)
    assert dispatcher_of(w, who, request_id) == (False, None)
    assert dispatcher_of(w, who, "over-1") == (True, w.service.recovery_owner())
    assert row["dispatch_id"] not in w.service.work_runs           # never sent
    return row


@pytest.mark.parametrize("provenance", ["recorded", "not_recorded"])
async def test_a_settlement_before_any_dispatch_does_not_block_its_stores_upgrade(
        world, provenance):
    """A Balance store from a build without service ownership records holds
    one record settled at zero by the closed gate BEFORE any dispatch (no
    dispatcher can exist for it) and one dispatched to the world's store.
    With the provenance the database records with that `claimed ->
    settled` transition (`recorded`), the record never ran anywhere: the
    original store claims the id, again after every restart, and settles
    and reviews its work normally (its later evidence recorded exactly
    once, the original charge unchanged); the gated record is never asked
    about. Without it (`not_recorded`, a build that kept none), the same
    record is indistinguishable from one a store answered "not dispatched"
    and stays an owner decision: refused, repeatedly, nothing claimed or
    changed, and no provenance is assigned to it afterwards. The
    provenance can be written for no other record, nor changed or removed."""
    alice = world.alice
    await metered_grant(world, alice)
    gated = await _settle_gated_before_dispatch(world, alice, "m-gated")
    assert predispatch_provenance(world, alice, "m-gated")
    assert not predispatch_provenance(world, alice, "over-1")
    over = row_of(world, alice, "over-1")
    for sql, args in (
        # Neither given to another settled record, nor changed or removed.
        ("UPDATE metered_requests SET predispatch_settled = 1 WHERE request_id = 'over-1'", ()),
        ("UPDATE metered_requests SET predispatch_settled = 0 WHERE request_id = 'm-gated'", ()),
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.store.db) as conn:
                conn.execute(sql, args)
    assert predispatch_provenance(world, alice, "m-gated")
    assert not predispatch_provenance(world, alice, "over-1")
    receipts = {rid: await verb(world, "metered_receipt", alice, rid)
                for rid in ("m-gated", "over-1")}
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    evidence = snapshot_service(world.service)
    column = [r[1] for r in world.store.db.execute(
        "PRAGMA table_info(metered_requests)")].index("predispatch_settled")
    close_world(world)
    if provenance == "not_recorded":
        drop_predispatch_provenance(world)
        # Such a build's records read as having none (its column; added
        # columns follow it, e.g. `dispatcher_settled`, kept as recorded).
        ledger, auth = before
        before = ({**ledger, "metered_requests": [
            r[:column] + (0,) + r[column + 1:] for r in ledger["metered_requests"]]}, auth)
    drop_service_owners(world)

    if provenance == "not_recorded":
        for attempt in range(2):
            if attempt:
                close_world(world)                       # restart again
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)
            assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
            assert service_owners(world) == {}
            assert snapshot_service(world.service) == evidence
            # Nor can it be manufactured for the settled record by a direct
            # write: only the record's own transition could have written it.
            with pytest.raises(sqlite3.DatabaseError, match="only by a claimed -> settled"):
                with transaction(world.store.db) as conn:
                    set_provenance(conn, alice, "m-gated")
            assert not predispatch_provenance(world, alice, "m-gated")
        world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                       services={})
        for rid, receipt in receipts.items():
            assert await verb(world, "metered_receipt", alice, rid) == receipt
        assert_consistent(world)
        return

    for attempt in range(2):
        if attempt:
            close_world(world)                           # a restart: the same owner
        open_world(world)
        assert service_owners(world)[SVC] == world.service.recovery_owner()
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
        assert snapshot_service(world.service) == evidence
        for rid, receipt in receipts.items():
            assert await verb(world, "metered_receipt", alice, rid) == receipt

    # Normal single-store operation continues: settlement ...
    [inc] = list_incidents(world.store, CORRECTOR)
    assert resolve_incident(world.store, CORRECTOR, inc["incident_id"],
                            resolution="owner_reviewed") is True
    assert (await run(world, alice, "m-2"))["charged_amount"] == PARTIAL
    # ... and review of the dispatcher's later evidence, once, across restarts.
    ledger = snapshot_balance(world.store)
    late = world.service.amend_usage(over["dispatch_id"], 11, "succeeded")
    for _ in range(2):
        summary = await world.metered.review_evidence(over["dispatch_id"])
        assert (summary["examined"], summary["flagged"]) == (1, 1)
        second = row_of(world, alice, "m-2")["dispatch_id"]
        assert (await world.metered.review_evidence(second))["consistent"] == 1
        with pytest.raises(RpcError) as missing:
            await world.metered.review_evidence(gated["dispatch_id"])
        assert missing.value.code == "not_found"
        close_world(world)
        open_world(world)
    assert [(i["kind"], i["request_id"], i["evidence_ref"]) for i in list_incidents(
        world.store, CORRECTOR)] == [("additional_evidence", "over-1", late)]
    after = snapshot_balance(world.store)
    for table in ("balances", "operations", "holds", "postings", "posting_lines"):
        assert after[table] == ledger[table], table
    assert row_of(world, alice, "over-1")["charged_amount"] == MAX
    assert tuple(row_of(world, alice, "m-gated")) == tuple(gated)
    assert gated["dispatch_id"] not in world.service.work_runs
    assert_consistent(world)


@pytest.mark.parametrize("verb_name", ["dispatch", "status"])
async def test_negative_answer_cannot_void_a_dispatch_with_durable_usage(world, verb_name):
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites[verb_name] = [_not_dispatched("service_gated")] * 2
    if verb_name == "status":
        world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    if verb_name == "status":
        await world.metered.reconcile()
    row = row_of(world, world.alice, "m-1")
    assert row["state"] == "dispatching"
    assert world.service.work_runs == [row["dispatch_id"]]
    assert bal(world, "wallet-a")[1] == MAX
    assert ops(world, "void", "capture") == 0
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR)] == ["conflicting_evidence"]

    service.rewrites[verb_name].clear()
    await world.metered.reconcile()
    row = row_of(world, world.alice, "m-1")
    assert (row["state"], row["charged_amount"]) == ("settled", PARTIAL)
    assert ops(world, "capture") == 1 and ops(world, "void") == 0
    assert world.service.work_runs == [row["dispatch_id"]]
    assert_consistent(world)


async def test_a_not_dispatched_answer_is_no_pre_dispatch_provenance(world, monkeypatch):
    """A store answers a dispatch "not dispatched" with the very reason a
    closed gate records (`service_gated`): the record settles at zero just
    like one settled before any dispatch, but it WAS sent. Only its
    recorded dispatcher attributes it; no pre-dispatch provenance is
    written, nor can be. Once that dispatcher record is lost (as by an
    earlier build), an upgrade without ownership records is refused with an
    owner-action error, repeatedly, nothing claimed or changed."""
    alice = world.alice
    monkeypatch.setattr(world.service, "_refusal", lambda d: "service_gated")
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    row = row_of(world, alice, "m-1")
    assert (row["settlement_basis"], row["reason"], row["charged_amount"]) == (
        "not_dispatched", "service_gated", 0)
    assert dispatcher_of(world, alice, "m-1") == (True, world.service.recovery_owner())
    assert not predispatch_provenance(world, alice, "m-1")
    receipt = await verb(world, "metered_receipt", alice, "m-1")
    before = as_forgotten(world, snapshot_balance(world.store)), snapshot_auth(world.auth)
    close_world(world)
    forget_dispatchers(world, reopen=False)
    # With its dispatcher record gone, the record is exactly an ambiguous
    # legacy one (settled at zero, not dispatched, no dispatcher row). The
    # provenance still cannot be written for it: only its own `claimed ->
    # settled` transition could have, and it never made that transition.
    raw = sqlite3.connect(world.db_path, isolation_level=None)
    try:
        for write in (
            lambda conn: set_provenance(conn, alice, "m-1"),
            lambda conn: conn.execute(
                "UPDATE metered_requests SET predispatch_settled = 1, reason = reason "
                "WHERE account_id = ? AND request_id = ?", (alice.account_id, "m-1")),
        ):
            with pytest.raises(sqlite3.DatabaseError, match="only by a claimed -> settled"):
                with transaction(raw) as conn:
                    write(conn)
    finally:
        raw.close()
    drop_service_owners(world)
    for attempt in range(2):
        if attempt:
            close_world(world)
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
        assert service_owners(world) == {}
        assert not predispatch_provenance(world, alice, "m-1")
        # Nor after an upgrade: the store's own guards refuse it the same way.
        with pytest.raises(sqlite3.DatabaseError, match="only by a claimed -> settled"):
            with transaction(world.store.db) as conn:
                set_provenance(conn, alice, "m-1")
    world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                   services={})
    assert await verb(world, "metered_receipt", alice, "m-1") == receipt
    assert_consistent(world)


@pytest.mark.parametrize("table", ["metered_predispatch_settlements", "metered_service_recovery"])
@pytest.mark.parametrize("populated", [True, False])
def test_retired_balance_history_is_never_ignored_or_recreated(tmp_path, table, populated):
    path = tmp_path / "ledger.db"
    for _ in range(2):
        store = BalanceStore(path)
        try:
            assert not store.db.execute("SELECT 1 FROM sqlite_master WHERE name=?", (table,)).fetchone()
        finally:
            store.close()
    raw = sqlite3.connect(path, isolation_level=None)
    try:
        raw.execute(f"CREATE TABLE {table} (id TEXT PRIMARY KEY)")
        if populated:
            raw.execute(f"INSERT INTO {table} VALUES ('prior')")
            before = list(raw.iterdump())
            for _ in range(2):
                with pytest.raises(SchemaError, match="retired Balance history"):
                    BalanceStore(path)
                assert list(raw.iterdump()) == before
        else:
            for _ in range(2):
                BalanceStore(path).close()
                with pytest.raises(sqlite3.IntegrityError, match="retired Balance table"):
                    raw.execute(f"INSERT OR REPLACE INTO {table} VALUES ('late')")
                assert not raw.execute(f"SELECT 1 FROM {table}").fetchone()
    finally:
        raw.close()


async def test_pre_dispatch_provenance_is_written_only_by_its_transition(world):
    """Pre-dispatch provenance means "never sent to any store", so the
    database accepts it only in the UPDATE that makes the `claimed ->
    settled` transition. For a record still `claimed`: not by a direct
    write, nor with a dispatch, nor on a new record, nor in the retired
    table. The rejected writes change nothing, and the record is then
    dispatched exactly once and settled exactly once on its evidence, by
    recovery, across restarts, without provenance."""
    alice = world.alice

    async def crash(row):
        raise RuntimeError("synthetic: the coordinator died right after the claim")
    world.metered._begin_dispatch = crash
    with pytest.raises(RuntimeError):
        await run(world, alice, "m-1")
    del world.metered._begin_dispatch
    row = row_of(world, alice, "m-1")
    assert row["state"] == "claimed"
    ledger = snapshot_balance(world.store)
    key = (alice.account_id, "m-1")
    for sql, args in (
        ("UPDATE metered_requests SET predispatch_settled = 1 "
         "WHERE account_id = ? AND request_id = ?", key),
        ("UPDATE metered_requests SET predispatch_settled = 1, state = 'dispatching' "
         "WHERE account_id = ? AND request_id = ?", key),
        ("INSERT INTO metered_requests (account_id, request_id, intent_digest, execution_id, "
         "token_id, payer_account_id, service_id, quote_id, request_ref, asset_code, "
         "max_amount, beneficiary_account_id, dispatch_id, state, created_at, updated_at, "
         "predispatch_settled) SELECT account_id, 'm-forged', intent_digest, execution_id, "
         "token_id, payer_account_id, service_id, quote_id, request_ref, asset_code, "
         "max_amount, beneficiary_account_id, 'forged-dispatch', 'reserving', created_at, "
         "updated_at, 1 FROM metered_requests WHERE account_id = ? AND request_id = ?", key),
    ):
        # A dispatch that names no store is refused as well (whichever guard
        # fires first); either way nothing is written.
        refusal = ("only by a claimed -> settled|names the store it is sent to"
                   if "'dispatching'" in sql else "only by a claimed -> settled")
        with pytest.raises(sqlite3.DatabaseError, match=refusal):
            with transaction(world.store.db) as conn:
                conn.execute(sql, args)
    assert snapshot_balance(world.store) == ledger            # every rejected write rolled back
    await world.metered.reconcile()
    assert world.service.work_runs == [row["dispatch_id"]]    # dispatched once
    for _ in range(2):
        close_world(world)
        open_world(world)
        await world.metered.reconcile()
        assert world.service.work_runs == []                  # never again
    settled = row_of(world, alice, "m-1")
    assert (settled["state"], settled["settlement_basis"], settled["charged_amount"],
            settled["auth_finalized"]) == ("settled", "usage_evidence", PARTIAL, 1)
    assert not predispatch_provenance(world, alice, "m-1")
    assert len(snapshot_service(world.service)["dispatches"]) == 1
    assert dispatcher_of(world, alice, "m-1") == (True, world.service.recovery_owner())
    assert (ops(world, "capture"), ops(world, "void")) == (1, 0)
    with pytest.raises(sqlite3.DatabaseError, match="only by a claimed -> settled"):
        with transaction(world.store.db) as conn:
            set_provenance(conn, alice, "m-1")                 # nor after settlement
    assert review_blocks(world) == []
    assert_consistent(world)


async def test_a_gate_settlement_and_its_provenance_commit_or_roll_back_together(world):
    """A closed gate settles an authorized, undispatched record at zero.
    The first attempt fails at the void: the transition and its provenance
    roll back together (the record stays `claimed`, hold open, no
    provenance, and none can be written for it meanwhile). Recovery, by
    another coordinator on its own connection, then settles it with its
    provenance exactly once; the first coordinator's stale attempt changes
    nothing. The owning store's restart is accepted and review reads only
    the dispatched work, never the gated record."""
    alice = world.alice
    await metered_grant(world, alice)
    world.authority.faults["metered_claim"] = ["lost"]              # claimed at Auth only
    assert (await run(world, alice, "m-gated"))["state"] == "held"
    assert (await run(world, alice, "over-1", ref="q-over"))["state"] == "settled"
    assert not gate_open(world.store, SVC)

    def refuse(*args, **kwargs):
        raise HoldNotOpen("synthetic void refusal")
    world.store._void_plan = refuse
    await world.metered.reconcile()
    del world.store._void_plan
    stale = row_of(world, alice, "m-gated")
    assert (stale["state"], stale["void_operation_id"]) == ("claimed", None)
    assert not predispatch_provenance(world, alice, "m-gated")
    assert world.store.db.execute(
        "SELECT status FROM holds WHERE hold_id = ?", (stale["hold_id"],)
    ).fetchone()["status"] == "open"
    with pytest.raises(sqlite3.DatabaseError, match="only by a claimed -> settled"):
        with transaction(world.store.db) as conn:
            set_provenance(conn, alice, "m-gated")

    other = BalanceStore(world.db_path)
    try:
        second = BalanceMetered(other, world.cfg, authority=world.authority,
                                services={SVC: world.service, OTHER_SVC: world.other_service})
        await second.reconcile()
        after = snapshot_balance(world.store)
        assert await world.metered._begin_dispatch(stale) is True   # stale: nothing done
        assert snapshot_balance(world.store) == after
    finally:
        other.close()
    row = row_of(world, alice, "m-gated")
    assert (row["state"], row["settlement_basis"], row["reason"], row["charged_amount"]) == (
        "settled", "not_dispatched", "service_gated", 0)
    assert predispatch_provenance(world, alice, "m-gated")
    assert ops(world, "void") == 1
    assert dispatcher_of(world, alice, "m-gated") == (False, None)
    assert row["dispatch_id"] not in world.service.work_runs
    assert review_blocks(world) == []
    close_world(world)
    open_world(world)                                   # the owner's restart: accepted
    summary = await world.metered.review_evidence(row_of(world, alice, "over-1")["dispatch_id"])
    assert (summary["examined"], summary["blocked"]) == (1, 0)      # over-1 only
    with pytest.raises(RpcError) as missing:
        await world.metered.review_evidence(row_of(world, alice, "m-gated")["dispatch_id"])
    assert missing.value.code == "not_found"
    assert_consistent(world)


class _UnprovenGateWriter(BalanceMetered):
    """A running writer of an earlier build: a closed gate settles an
    authorized, undispatched record at zero without the pre-dispatch
    provenance of that `claimed -> settled` transition."""

    def _settle_zero_in(self, conn, current, expected, reason):
        void_id = self._void_in(conn, current)
        self._transition_in(conn, current, expected, "settled",
                            settlement_basis="not_dispatched", actual_cost=0,
                            charged_amount=0, reason=reason, void_operation_id=void_id)


async def test_a_gate_settlement_without_its_provenance_is_refused_for_every_writer(world):
    """A closed gate settles an authorized, undispatched record at zero. A
    live writer of an earlier build makes that `claimed -> settled`
    transition without its provenance: the database refuses it as a whole
    (the void rolls back with it), repeatedly, so it never commits a
    settlement that is indistinguishable from work some store answered
    "not dispatched" (which would block the service's review and restart
    for good, including review of its supported work). The record stays
    `claimed` with its hold open; a current writer then settles it once,
    with its provenance, and the owning store's restart and review are
    unaffected."""
    alice = world.alice
    await metered_grant(world, alice)
    world.authority.faults["metered_claim"] = ["lost"]              # claimed at Auth only
    assert (await run(world, alice, "m-gated"))["state"] == "held"
    assert (await run(world, alice, "over-1", ref="q-over"))["state"] == "settled"
    assert not gate_open(world.store, SVC)

    writer = _UnprovenGateWriter(world.store, world.cfg, authority=world.authority,
                                 services={SVC: world.service, OTHER_SVC: world.other_service})
    for _ in range(2):
        await writer.reconcile()
    stale = row_of(world, alice, "m-gated")
    assert (stale["state"], stale["void_operation_id"], stale["charged_amount"]) == (
        "claimed", None, None)
    ledger = snapshot_balance(world.store)
    with pytest.raises(sqlite3.DatabaseError, match="only with its pre-dispatch provenance"):
        await writer._begin_dispatch(stale)
    assert snapshot_balance(world.store) == ledger                  # the void rolled back
    assert not predispatch_provenance(world, alice, "m-gated")
    assert world.store.db.execute(
        "SELECT status FROM holds WHERE hold_id = ?", (stale["hold_id"],)
    ).fetchone()["status"] == "open"
    assert ops(world, "void") == 0
    assert review_blocks(world) == []

    await world.metered.reconcile()                                 # a current writer
    row = row_of(world, alice, "m-gated")
    assert (row["state"], row["settlement_basis"], row["reason"], row["charged_amount"]) == (
        "settled", "not_dispatched", "service_gated", 0)
    assert predispatch_provenance(world, alice, "m-gated")
    assert ops(world, "void") == 1
    assert row["dispatch_id"] not in world.service.work_runs
    assert review_blocks(world) == []
    for _ in range(2):
        close_world(world)
        open_world(world)                               # the owner's restart: accepted
        summary = await world.metered.review_evidence(row_of(world, alice, "over-1")["dispatch_id"])
        assert (summary["examined"], summary["blocked"]) == (1, 0)  # over-1 only
        with pytest.raises(RpcError) as missing:
            await world.metered.review_evidence(row_of(world, alice, "m-gated")["dispatch_id"])
        assert missing.value.code == "not_found"
    assert_consistent(world)


async def test_persisted_evidence_of_a_claimed_id_settles_only_where_its_store_is_served(world):
    """`m-1` ran on the world's store (its recorded dispatcher, which owns
    the id) and overran; its verified evidence was persisted but the
    capture failed, so it is still dispatching with the hold open.
    Coordinators that do not serve that store (none registered, or only
    other services), reading it through their shared recovery range or a
    direct drive, never settle it from that evidence: a recorded
    dispatcher alone establishes no pairing with this ledger. Nothing is
    captured, released or finalized, repeatedly. The coordinator serving
    the owning store then settles it once, at the maximum."""
    alice = world.alice
    restore = fail_captures(world, "store_refusal")
    assert (await run(world, alice, "m-1", ref="q-over"))["state"] == "dispatching"
    restore()
    [inc] = list_incidents(world.store, CORRECTOR)
    assert (inc["kind"], inc["charged_amount"]) == ("overrun", None)
    m1 = row_of(world, alice, "m-1")
    assert dispatcher_of(world, alice, "m-1") == (True, world.service.recovery_owner())
    assert service_owners(world)[SVC] == world.service.recovery_owner()
    ledger = snapshot_balance(world.store)

    others = (
        BalanceMetered(world.store, world.cfg, authority=world.authority, services={}),
        BalanceMetered(world.store, world.cfg, authority=world.authority,
                       services={OTHER_SVC: world.other_service}),
    )
    for _ in range(2):
        for coordinator in others:
            await coordinator.reconcile()
            await coordinator._drive(alice.account_id, "m-1", recovery=True)
    assert tuple(row_of(world, alice, "m-1")) == tuple(m1)
    assert snapshot_balance(world.store) == ledger
    assert world.store.db.execute(
        "SELECT status FROM holds WHERE hold_id = ?", (m1["hold_id"],)
    ).fetchone()["status"] == "open"
    assert auth_row(world, alice, "m-1")["state"] == "claimed"
    assert ops(world, "capture") == 0

    assert await world.metered.reconcile() == {"examined": 1, "resolved": 1, "unresolved": 0}
    row = row_of(world, alice, "m-1")
    assert (row["state"], row["actual_cost"], row["charged_amount"], row["auth_finalized"]) == (
        "settled", OVER, MAX, 1)
    assert ops(world, "capture") == 1
    assert len(world.service.work_runs) == 1
    assert_consistent(world)


@pytest.mark.parametrize("table, rowid", [
    ("metered_requests", -1), ("metered_requests", 0), ("metered_review_blocks", -1)])
async def test_a_store_holding_a_metered_row_below_rowid_1_is_refused_on_open(
        world, table, rowid):
    """An earlier schema accepted an explicit nonpositive rowid. A record
    there collides with the rowid (-1) every ordinary insert sees in its
    replacement guard (refusing every submission, or silently ignoring an
    indicator row), and one at 0 is never reached by recovery, which seeks
    rowids from 1. Every writable open refuses such a store with an
    owner-review error before anything is written, repeatedly: no guard is
    installed, nothing is backfilled, and the row is kept as it is."""
    alice = world.alice
    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, alice, "m-1"))["state"] == "reserving"
    close_world(world)

    def schema_and_rows(db):
        return (sorted(tuple(r) for r in db.execute("SELECT type, name, sql FROM sqlite_master")),
                [tuple(r) for r in db.execute(f"SELECT rowid, * FROM {table} ORDER BY rowid")])

    raw = sqlite3.connect(world.db_path, isolation_level=None)
    raw.row_factory = sqlite3.Row
    try:
        with transaction(raw) as conn:
            conn.execute(f"DROP TRIGGER {table}_rowid_from_1")        # as an earlier schema
            if table == "metered_requests":
                columns = [r[1] for r in conn.execute("PRAGMA table_info(metered_requests)")]
                values = {**dict(conn.execute(
                    "SELECT * FROM metered_requests WHERE account_id = ? AND request_id = ?",
                    (alice.account_id, "m-1")).fetchone()),
                    "request_id": "m-low", "dispatch_id": "dsp-m-low"}
                conn.execute(
                    f"INSERT INTO metered_requests (rowid, {', '.join(columns)}) "
                    f"VALUES (?, {', '.join('?' for _ in columns)})",
                    [rowid, *(values[c] for c in columns)])
            else:
                conn.execute(
                    "INSERT INTO metered_review_blocks (rowid, account_id, request_id, "
                    "service_id, owner_id, created_at) VALUES (?, ?, 'm-low', ?, "
                    "'another-store', ?)", (rowid, alice.account_id, SVC, utc_now()))
        before = schema_and_rows(raw)
    finally:
        raw.close()
    assert any(r[0] == rowid for r in before[1])

    for _ in range(2):
        with pytest.raises(SchemaError, match="below rowid 1"):
            BalanceStore(world.db_path)
        raw = sqlite3.connect(world.db_path, isolation_level=None)
        try:
            assert schema_and_rows(raw) == before                     # nothing written
        finally:
            raw.close()


async def test_a_claimed_stores_restart_is_refused_while_another_store_settled_its_work(
        world, tmp_path):
    """The world's store claimed the service id. A coordinator of an earlier
    build (nothing checked) then dispatched Bob's request to a second store
    under the same id, where it settled; that store later appends an
    amendment. Only it could show that evidence, and it may never serve the
    id: continuing would leave settled work without a verifiable path to
    review. The claiming store's restart is refused with an owner-action
    error, repeatedly, before anything changes; the second store is refused
    too; an instance set on an existing coordinator reviews nothing and
    takes no new work. Records, receipts, holds and both stores' evidence
    are kept; the claim is never reassigned."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, bob)
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    owners = service_owners(world)
    assert owners[SVC] == world.service.recovery_owner()
    second = _empty_store(tmp_path, "second")
    try:
        legacy = _PreOwnershipBuild(world.store, world.cfg, authority=world.authority,
                                    services={SVC: second})
        view = await _seed_prior_dispatch(world, legacy, bob)
        assert (view["state"], view["charged_amount"]) == ("settled", PARTIAL)
        assert dispatcher_of(world, bob, "b-1") == (True, second.recovery_owner())
        second.amend_usage(row_of(world, bob, "b-1")["dispatch_id"], 11, "succeeded")
        keys = ((alice, "m-1"), (bob, "b-1"))
        receipts = [await verb(world, "metered_receipt", *key) for key in keys]
        before = snapshot_balance(world.store), snapshot_auth(world.auth)
        evidence = snapshot_service(world.service), snapshot_service(second)

        for _ in range(2):
            close_world(world)                           # a restart
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)
            with pytest.raises(ConfigError, match="another Gateway store"):
                BalanceMetered(world.store, world.cfg, authority=world.authority,
                               services={SVC: second})
            stale = _earlier_build(world, {SVC: world.service})
            summary = await stale.review_evidence(stale._row(bob.account_id, "b-1")["dispatch_id"])
            assert (summary["examined"], summary["blocked"]) == (0, 1)   # not a clean review
            assert (await stale.reconcile())["examined"] == 0
            with pytest.raises(RpcError) as excinfo:
                await stale.submit(await stale.verify(alice.token, IP), request_id="m-new",
                                   from_account_id=alice.wallet, quote_id="quote-basic",
                                   request_ref="q-partial")
            assert excinfo.value.code == "service_unavailable"
            assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
            assert service_owners(world) == owners
            assert (snapshot_service(world.service), snapshot_service(second)) == evidence
            # Attributed to the one dispatch, recorded by the settling transaction.
            assert review_blocks(world) == [(bob.account_id, "b-1", SVC, owners[SVC])]

        world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                       services={})
        assert [await verb(world, "metered_receipt", *key) for key in keys] == receipts
        assert list_incidents(world.store, CORRECTOR, state=None) == []
        assert (ops(world, "capture"), ops(world, "void")) == (2, 0)
        assert_consistent(world)
    finally:
        second.close()


async def test_persisted_evidence_never_settles_another_stores_dispatch_of_an_owned_id(
        world, tmp_path):
    """The world's store claimed the service id. A coordinator of an earlier
    build (nothing checked) dispatched Bob's request to a second store
    under that id; its verified overrun evidence was persisted in Balance,
    but the capture failed. Settling it from that evidence would create
    settled work whose later evidence no store serving the id could ever
    show (the condition that refuses a restart). The coordinator that was
    already running, a coordinator without instances, and the store's
    restarted coordinators, by recovery, direct drives and replays, never
    settle it: its hold, evidence and uncommitted overrun stay as they are
    for an owner decision, and nothing is asked of either store about it.
    The owning store's own work is unaffected: its restart is accepted and
    its later evidence is reviewed exactly once, the original charge
    unchanged."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, bob)
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    owners = service_owners(world)
    second = _empty_store(tmp_path, "second")
    try:
        legacy = _PreOwnershipBuild(world.store, world.cfg, authority=world.authority,
                                    services={SVC: second})
        restore = fail_captures(world, "store_refusal")
        view = await legacy.submit(await legacy.verify(bob.token, IP), request_id="b-1",
                                   from_account_id=bob.wallet, quote_id="quote-basic",
                                   request_ref="q-over")
        restore()
        assert view["state"] == "dispatching"
        assert dispatcher_of(world, bob, "b-1") == (True, second.recovery_owner())
        [overrun] = list_incidents(world.store, CORRECTOR)
        assert (overrun["kind"], overrun["request_id"], overrun["charge_operation_id"]) == (
            "overrun", "b-1", None)
        b1 = row_of(world, bob, "b-1")
        pending = tuple(b1)
        late = world.service.amend_usage(row_of(world, alice, "m-1")["dispatch_id"], 11,
                                         "succeeded")
        ledger = snapshot_balance(world.store)
        second_evidence = snapshot_service(second)

        # The older writer skips the Python check. SQLite must still roll
        # back the entire capture, even when it uses persisted evidence.
        running = _EarlierCandidate(world.store, world.cfg, authority=world.authority,
                                    services={})
        assert (await running.reconcile(limit=1))["resolved"] == 0
        with pytest.raises(sqlite3.DatabaseError, match="claimed service owner"):
            await running._drive(bob.account_id, "b-1", recovery=True)
        assert tuple(row_of(world, bob, "b-1")) == pending
        for attempt in range(2):
            # First pass: the coordinator built before b-1 existed.
            idle = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                  services={})
            for coordinator in (world.metered, idle):
                await coordinator.reconcile()
                await coordinator._drive(bob.account_id, "b-1", recovery=True)
            assert (await run(world, bob, "b-1", ref="q-over"))["state"] == "dispatching"
            assert tuple(row_of(world, bob, "b-1")) == pending
            assert await world.metered.review_evidence(row_of(world, alice, "m-1")["dispatch_id"]) == {
                "examined": 1, "consistent": 0, "flagged": 1, "unavailable": 0,
                "blocked": 0}                                                     # m-1
            close_world(world)
            open_world(world)                    # the owner's restart: accepted

        assert tuple(row_of(world, bob, "b-1")) == pending
        after = snapshot_balance(world.store)
        for table in LEDGER_TABLES:
            assert after[table] == ledger[table], table
        assert world.store.db.execute(
            "SELECT status FROM holds WHERE hold_id = ?", (b1["hold_id"],)
        ).fetchone()["status"] == "open"
        assert bal(world, "wallet-b") == (3 * UNIT, MAX, 3 * UNIT - MAX)
        assert (ops(world, "capture"), ops(world, "void")) == (1, 0)          # m-1 only
        assert row_of(world, alice, "m-1")["charged_amount"] == PARTIAL
        incidents = list_incidents(world.store, CORRECTOR, state=None)
        assert sorted((i["kind"], i["request_id"], i["evidence_ref"]) for i in incidents) == [
            ("additional_evidence", "m-1", late),
            ("overrun", "b-1", overrun["evidence_ref"])]
        [kept] = [i for i in incidents if i["kind"] == "overrun"]
        assert kept["charge_operation_id"] is None
        with pytest.raises(InvalidRequest):
            resolve_incident(world.store, CORRECTOR, kept["incident_id"],
                             resolution="owner_reviewed")
        assert snapshot_service(second) == second_evidence                    # never asked
        assert world.service._row(b1["dispatch_id"]) is None                  # nor this one
        assert service_owners(world) == owners
        assert_consistent(world)
    finally:
        second.close()


async def test_a_running_coordinator_stops_serving_an_id_whose_settled_work_loses_review(
        world, tmp_path):
    """The world's coordinator verified the service id's history at its
    construction. While it runs, a coordinator of an earlier build in
    another process (nothing checked) dispatches Bob's request under the
    same id to a second store, where it settles; that store then appends an
    amendment. The running coordinator re-checks from durable state, as a
    restart would: it takes no new work for the id, reviews and drives
    nothing of it, and asks neither store, repeatedly, while an
    independent service it serves continues normally. Its restart is then
    refused with an owner-action error. Records, receipts, holds and both
    stores' evidence are kept; the claim is never reassigned."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, bob)
    await metered_grant(world, alice, service=OTHER_SVC)
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    running = world.metered                      # verified before b-1 existed
    owners = service_owners(world)
    second = _empty_store(tmp_path, "second")
    try:
        legacy = _PreOwnershipBuild(world.store, world.cfg, authority=world.authority,
                                    services={SVC: second})
        view = await _seed_prior_dispatch(world, legacy, bob)
        assert (view["state"], view["charged_amount"]) == ("settled", PARTIAL)
        assert dispatcher_of(world, bob, "b-1") == (True, second.recovery_owner())
        world.service.amend_usage(row_of(world, alice, "m-1")["dispatch_id"], 11, "succeeded")
        second.amend_usage(row_of(world, bob, "b-1")["dispatch_id"], 11, "succeeded")
        before = snapshot_balance(world.store), snapshot_auth(world.auth)
        evidence = snapshot_service(world.service), snapshot_service(second)
        payer = await running.verify(alice.token, IP)

        for _ in range(2):
            with pytest.raises(RpcError) as excinfo:
                await running.submit(payer, request_id="m-new", from_account_id=alice.wallet,
                                     quote_id="quote-basic", request_ref="q-partial")
            assert excinfo.value.code == "service_unavailable"
            # Blocked, and reported so: never mistaken for a clean review.
            assert await running.review_evidence(row_of(world, alice, "m-1")["dispatch_id"]) == {
                "examined": 0, "consistent": 0, "flagged": 0, "unavailable": 0, "blocked": 1}
            assert (await running.reconcile())["examined"] == 0
            assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
            assert (snapshot_service(world.service), snapshot_service(second)) == evidence
        # Independent services are unaffected.
        assert (await run(world, alice, "o-1", quote="quote-other"))["state"] == "settled"

        for _ in range(2):
            close_world(world)                   # a restart
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)
            assert service_owners(world) == owners
        world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                       services={})
        assert row_of(world, alice, "m-1")["charged_amount"] == PARTIAL
        assert row_of(world, bob, "b-1")["charged_amount"] == PARTIAL
        assert list_incidents(world.store, CORRECTOR, state=None) == []
        assert (ops(world, "capture"), ops(world, "void")) == (3, 0)
        assert_consistent(world)
    finally:
        second.close()


@pytest.mark.parametrize("writer", ["late_dispatcher", "unchecked_claim"])
async def test_every_writer_records_unreviewable_history_in_its_own_transaction(
        world, tmp_path, writer):
    """The database records settled work its owning store cannot review in
    the transaction that creates it, whichever build or connection writes
    it, so no check depends on a startup scan. (An earlier build's
    dispatch without a dispatcher, and its settlement, are refused outright
    now: test_an_earlier_writer_can_no_longer_leave_or_settle_an_unattributed_dispatch.)

    * `late_dispatcher`: a dispatcher is recorded for a request settled at
      zero before any dispatch (which contradicts its provenance);
    * `unchecked_claim`: an earlier build claims the id, without checking,
      over work a second store settled under it.

    Each records one block, attributed to that record and the owning store.
    The running coordinator then takes no new work for the id, and its
    review reports the id as blocked (not as a clean, empty review), while
    another service continues. The owning store's restart is refused with
    an owner-action error. Records, receipts and holds are kept."""
    alice, bob = world.alice, world.bob
    owner = world.service.recovery_owner()
    await metered_grant(world, alice, service=OTHER_SVC)
    running = world.metered
    if writer == "late_dispatcher":
        await metered_grant(world, alice)
        gated = await _settle_gated_before_dispatch(world, alice, "m-gated")
        assert review_blocks(world) == []
        with transaction(world.store.db) as conn:
            # This build refuses such a row outright (see
            # test_a_dispatcher_is_recorded_only_while_its_record_dispatches);
            # a writer without that guard still leaves a block.
            conn.execute("DROP TRIGGER metered_dispatch_owners_only_while_dispatching")
            conn.execute(
                "INSERT INTO metered_dispatch_owners (account_id, request_id, dispatch_id, "
                "owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                (alice.account_id, "m-gated", gated["dispatch_id"], owner, utc_now()))
        expected = [(alice.account_id, "m-gated", SVC, owner)]
    else:
        await metered_grant(world, bob)
        close_world(world)
        drop_service_owners(world)
        second = _empty_store(tmp_path, "second")
        store = BalanceStore(world.db_path)
        try:
            # Reproduce a settlement predating the unclaimed-service guard.
            store.db.execute("DROP TRIGGER metered_requests_settles_reviewable_unclaimed")
            legacy = _PreOwnershipBuild(store, world.cfg, authority=world.authority,
                                        services={SVC: second})
            view = await legacy.submit(await legacy.verify(bob.token, IP), request_id="b-1",
                                       from_account_id=bob.wallet, quote_id="quote-basic",
                                       request_ref="q-partial")
            assert view["state"] == "settled"
            blocks = "SELECT COUNT(*) FROM metered_review_blocks"
            assert store.db.execute(blocks).fetchone()[0] == 0      # no claim yet
            with transaction(store.db) as conn:                     # unchecked claim
                conn.execute("INSERT INTO metered_service_owners (service_id, owner_id, "
                             "created_at) VALUES (?, ?, ?)", (SVC, owner, utc_now()))
            assert store.db.execute(blocks).fetchone()[0] == 1
        finally:
            store.close()
            second.close()
        expected = [(bob.account_id, "b-1", SVC, owner)]

    if writer != "unchecked_claim":
        assert review_blocks(world) == expected
        before = snapshot_balance(world.store), snapshot_auth(world.auth)
        payer = await running.verify(alice.token, IP)
        for _ in range(2):
            with pytest.raises(RpcError) as excinfo:
                await running.submit(payer, request_id="m-new", from_account_id=alice.wallet,
                                     quote_id="quote-basic", request_ref="q-partial")
            assert excinfo.value.code == "service_unavailable"
            summary = await running.review_evidence(row_of(world, alice, "over-1")["dispatch_id"])
            assert (summary["examined"], summary["blocked"]) == (0, 1)
            if writer == "late_dispatcher":
                # The affected receipt itself surfaces the owner decision: its
                # pre-dispatch flag never hides the contradictory dispatcher.
                for reviewer in (running, BalanceMetered(
                        world.store, world.cfg, authority=world.authority, services={})):
                    assert await reviewer.review_evidence(gated["dispatch_id"]) == {
                        "examined": 0, "consistent": 0, "flagged": 0,
                        "unavailable": 0, "blocked": 1}
            assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
        assert (await run(world, alice, "o-1", quote="quote-other"))["state"] == "settled"
        close_world(world)
    for _ in range(2):
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)
        assert review_blocks(world) == expected
        close_world(world)
    open_world_without_services(world)
    assert_consistent(world)


async def _claimed_then_crashed(w, who, request_id) -> sqlite3.Row:
    """The coordinator dies right after Auth's claim: the record is
    `claimed`, with its hold, and nothing is dispatched."""
    async def crash(row):
        raise RuntimeError("synthetic: the coordinator died right after the claim")
    w.metered._begin_dispatch = crash
    with pytest.raises(RuntimeError):
        await run(w, who, request_id)
    del w.metered._begin_dispatch
    row = row_of(w, who, request_id)
    assert row["state"] == "claimed"
    return row


@pytest.mark.parametrize("history", ["absent", "unknown"])
async def test_an_earlier_writer_can_no_longer_leave_or_settle_an_unattributed_dispatch(
        world, history):
    """An already-running writer of an earlier build (its own connection,
    none of this build's checks) shares the store with the world's
    coordinator. The database itself fences it:

    * it cannot dispatch a claimed request without naming the store it is
      sent to (in the transition), nor record a dispatcher apart from that
      transition: refused, its transaction rolled back, the record still
      `claimed` with its hold, and no conflict history created;
    * a dispatch such a build left earlier with no dispatcher (`absent`)
      or an unknown one (`unknown`) cannot be settled by any writer,
      whatever it was told: neither voided as "never received" (another
      store may have run it) nor captured. Hold and record stay as they
      are for an owner decision, before and after restarts.

    The world's own dispatch of the same claimed request then runs and
    settles once; the coordinator keeps serving the id."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, bob)
    claimed = await _claimed_then_crashed(world, alice, "m-1")
    key = (alice.account_id, "m-1")
    before = snapshot_balance(world.store)
    earlier = BalanceStore(world.db_path)                 # the earlier writer's connection
    try:
        with pytest.raises(sqlite3.DatabaseError, match="names the store it is sent to"):
            with transaction(earlier.db) as conn:
                conn.execute("UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
                             "WHERE account_id = ? AND request_id = ? AND state = 'claimed'",
                             (utc_now(), *key))
        for owner_id in (None, world.service.recovery_owner()):
            with pytest.raises(sqlite3.DatabaseError,
                               match="only with the claimed -> dispatching transition"):
                with transaction(earlier.db) as conn:
                    conn.execute(
                        "INSERT INTO metered_dispatch_owners (account_id, request_id, "
                        "dispatch_id, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                        (*key, claimed["dispatch_id"], owner_id, utc_now()))
    finally:
        earlier.close()
    assert snapshot_balance(world.store) == before
    assert row_of(world, alice, "m-1")["state"] == "claimed"
    assert review_blocks(world) == []

    # History an earlier build left before these guards: Bob's b-1 was
    # dispatched with no (or an unknown) dispatcher. The upgrade (a
    # restart) installs the guards again.
    b1 = await _claimed_then_crashed(world, bob, "b-1")
    with transaction(world.store.db) as conn:
        as_earlier_build(conn)
        conn.execute("UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
                     "WHERE account_id = ? AND request_id = ?",
                     (utc_now(), bob.account_id, "b-1"))
        if history == "unknown":
            conn.execute("INSERT INTO metered_dispatch_owners (account_id, request_id, "
                         "dispatch_id, owner_id, created_at) VALUES (?, ?, ?, NULL, ?)",
                         (bob.account_id, "b-1", b1["dispatch_id"], utc_now()))
    close_world(world)
    open_world(world)
    pending = tuple(row_of(world, bob, "b-1"))
    before = snapshot_balance(world.store)
    earlier = BalanceStore(world.db_path)
    try:
        writer = BalanceMetered(earlier, world.cfg, authority=world.authority, services={})
        for _ in range(2):
            with pytest.raises(sqlite3.DatabaseError, match="kept for an owner decision"):
                with transaction(earlier.db) as conn:     # void it as "never received"
                    current = conn.execute(
                        "SELECT * FROM metered_requests WHERE account_id = ? "
                        "AND request_id = ?", (bob.account_id, "b-1")).fetchone()
                    writer._settle_zero_in(conn, current, "dispatching", "never_received")
    finally:
        earlier.close()
    assert snapshot_balance(world.store) == before                         # nothing voided
    assert tuple(row_of(world, bob, "b-1")) == pending
    assert (await world.metered.reconcile())["resolved"] == 1              # m-1 only
    # Work that ran, per metering-store instance (each restart opens a new
    # one, whose in-memory record of runs starts empty).
    runs: list[str] = []
    for _ in range(2):
        await world.metered.reconcile()
        assert tuple(row_of(world, bob, "b-1")) == pending
        runs += world.service.work_runs
        close_world(world)
        open_world(world)
    b1_now = row_of(world, bob, "b-1")
    assert (b1_now["state"], b1_now["void_operation_id"], b1_now["capture_operation_id"]) == (
        "dispatching", None, None)
    hold = world.store.db.execute("SELECT status FROM holds WHERE hold_id = ?",
                                  (b1_now["hold_id"],)).fetchone()
    assert hold["status"] == "open"
    m1 = row_of(world, alice, "m-1")
    assert (m1["state"], m1["auth_finalized"]) == ("settled", 1)
    assert dispatcher_of(world, alice, "m-1") == (True, world.service.recovery_owner())
    assert runs == [m1["dispatch_id"]]                 # m-1 ran once; b-1 never ran here
    assert review_blocks(world) == []
    assert_consistent(world)


def _insert_copy(conn, key, request_id, **override) -> None:
    """A direct INSERT of a copy of the record `key` (every column), as
    `request_id` with its own dispatch id and `override`. The copy has no
    dispatcher row, so by default no settlement provenance either."""
    columns = [r[1] for r in conn.execute("PRAGMA table_info(metered_requests)")]
    values = {**dict(conn.execute(
        "SELECT * FROM metered_requests WHERE account_id = ? AND request_id = ?", key
    ).fetchone()), "request_id": request_id, "dispatch_id": f"dsp-{request_id}",
        "dispatcher_settled": 0, "settled_by": None, "dispatched_to": None, **override}
    conn.execute(f"INSERT INTO metered_requests ({', '.join(columns)}) "
                 f"VALUES ({', '.join('?' for _ in columns)})", [values[c] for c in columns])


async def test_a_record_is_created_only_at_the_start_of_the_protocol(world):
    """The review-block indicator is maintained on settlement, which is an
    UPDATE. A direct INSERT of a record already settled (valid settlement
    columns, no provenance, no dispatcher) would otherwise create settled
    history of a claimed id that no store can review without any block, so
    running coordinators and restarts would keep serving it. The database
    refuses any record created past `reserving`, from another connection
    too, with nothing changed; the id's own history stays reviewable, by
    the running coordinator and after restarts."""
    alice = world.alice
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    running = world.metered
    key = (alice.account_id, "m-1")
    before = snapshot_balance(world.store)
    writer = BalanceStore(world.db_path)                 # another writer
    try:
        for state in ("settled", "dispatching", "claimed", "held", "reserved",
                      "cancelling", "cancelled", "denied"):
            with pytest.raises(sqlite3.DatabaseError, match="created only in reserving"):
                with transaction(writer.db) as conn:
                    _insert_copy(conn, key, f"forged-{state}", state=state)
    finally:
        writer.close()
    assert snapshot_balance(world.store) == before
    assert review_blocks(world) == []
    assert await running.review_evidence(row_of(world, alice, "m-1")["dispatch_id"]) == {
        "examined": 1, "consistent": 1, "flagged": 0, "unavailable": 0, "blocked": 0}
    for _ in range(2):
        close_world(world)
        open_world(world)                                # the owner's restart: accepted
        summary = await world.metered.review_evidence(row_of(world, alice, "m-1")["dispatch_id"])
        assert (summary["examined"], summary["blocked"]) == (1, 0)
    assert (await run(world, alice, "m-2"))["state"] == "settled"
    assert_consistent(world)


def _backfill_runs(db_path) -> bool:
    """Whether a writable open of the store now (apply_metered_additions,
    in its own schema transaction) reads settled history to backfill the
    review-block indicator."""
    raw = sqlite3.connect(db_path, isolation_level=None)
    statements: list[str] = []
    try:
        raw.set_trace_callback(statements.append)
        with transaction(raw) as conn:
            apply_metered_additions(conn)
    finally:
        raw.close()
    # Only the backfill itself starts so (trigger bodies are inside
    # CREATE TRIGGER statements).
    return any(s.lstrip().startswith("INSERT OR IGNORE INTO metered_review_blocks")
               for s in statements)


async def test_a_settled_insert_an_earlier_candidate_accepted_is_caught_on_upgrade(world):
    """A store an earlier candidate wrote: it already had the review-block
    indicator, but not the guard that a record is created only in
    `reserving`. A record INSERTED already settled (valid settlement
    columns, no provenance, no dispatcher) under the claimed id left no
    block, since only a settlement UPDATE records one. The upgrade (the
    first writable open that installs the guard), by any process, checks
    that history once and records the block, even though the indicator
    table already existed: the running coordinator then takes no new work
    for the id and reports its review `blocked` (not clean), and restarts
    are refused with an owner-action error, with every record kept. Later
    opens, with the current guards in place, never read settled history
    again."""
    alice = world.alice
    owner = world.service.recovery_owner()
    await metered_grant(world, alice, service=OTHER_SVC)
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    running = world.metered
    raw = sqlite3.connect(world.db_path, isolation_level=None)
    raw.row_factory = sqlite3.Row
    try:
        with transaction(raw) as conn:                  # the earlier candidate's store
            conn.execute("DROP TRIGGER metered_requests_created_reserving")
            _insert_copy(conn, (alice.account_id, "m-1"), "forged-settled")
    finally:
        raw.close()
    assert review_blocks(world) == []                   # the defect: nothing recorded
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    assert _backfill_runs(world.db_path)                # the upgrade: another process's open
    expected = [(alice.account_id, "forged-settled", SVC, owner)]
    assert review_blocks(world) == expected
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    assert not _backfill_runs(world.db_path)            # guards current: never again
    upgrade = BalanceStore(world.db_path)               # a writable open: nothing changes
    upgrade.close()
    assert review_blocks(world) == expected
    payer = await running.verify(alice.token, IP)
    for _ in range(2):
        assert await running.review_evidence(row_of(world, alice, "m-1")["dispatch_id"]) == {
            "examined": 0, "consistent": 0, "flagged": 0, "unavailable": 0, "blocked": 1}
        with pytest.raises(RpcError) as excinfo:
            await running.submit(payer, request_id="m-new", from_account_id=alice.wallet,
                                 quote_id="quote-basic", request_ref="q-partial")
        assert excinfo.value.code == "service_unavailable"
    assert (await run(world, alice, "o-1", quote="quote-other"))["state"] == "settled"
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    close_world(world)
    for _ in range(2):
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)
        assert review_blocks(world) == expected
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
        close_world(world)
    assert not _backfill_runs(world.db_path)            # restarts never rescan either
    writer = BalanceStore(world.db_path)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="created only in reserving"):
            with transaction(writer.db) as conn:        # the guard is back for every writer
                _insert_copy(conn, (alice.account_id, "m-1"), "forged-again")
        assert (snapshot_balance(writer), snapshot_auth(world.auth)) == before
    finally:
        writer.close()
    open_world_without_services(world)
    assert review_blocks(world) == expected


@pytest.mark.parametrize("stamp", ["now", "at_settlement", "before_settlement"])
@pytest.mark.parametrize("claim", ["refused", "unchecked_earlier_candidate"])
async def test_a_dispatcher_recorded_after_settlement_before_the_claim_stays_unverifiable(
        world, claim, stamp):
    """A store of an earlier build without pre-dispatch provenance or the
    guard on when a dispatcher is recorded: a request settled at zero by a
    closed gate before any dispatch (no provenance: unverifiable, it would
    refuse a claim) was given a dispatcher naming the world's store AFTER
    its settlement, while the id was not claimed. That late attribution
    must not launder the history into a reviewable one:

    * `refused`: the claim compares the dispatcher with the settlement
      operation and refuses with an owner-action error, before anything
      is claimed or changed, on every attempt;
    * `unchecked_earlier_candidate`: an earlier candidate claimed the id
      anyway, under a claim trigger that saw only a matching dispatcher
      (absent here), so no block exists. The upgrade backfills the block
      although the indicator table exists.

    The late row's timestamp establishes nothing (`stamp`): written now,
    equal to the settlement operation's, or earlier than it (any text a
    writer without the guards chooses, or a clock set back), it is the
    same unverifiable history, since only the provenance written in a
    `dispatching -> settled` UPDATE shows that a dispatcher row existed at
    settlement.

    The genuinely dispatched `over-1` (dispatcher recorded before its
    capture) stays verifiable: it never gets a block."""
    alice = world.alice
    owner = world.service.recovery_owner()
    await metered_grant(world, alice)
    gated = await _settle_gated_before_dispatch(world, alice, "m-gated")
    settled_at = world.store.db.execute(
        "SELECT created_at FROM operations WHERE operation_id = ?",
        (gated["void_operation_id"],)).fetchone()[0]
    late_at = {"now": utc_now(), "at_settlement": settled_at,
               "before_settlement": gated["created_at"]}[stamp]
    assert (late_at > settled_at) == (stamp == "now")
    owners = service_owners(world)                    # the claims an earlier candidate made
    close_world(world)
    drop_predispatch_provenance(world)
    drop_service_owners(world)
    raw = sqlite3.connect(world.db_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            conn.execute("DROP TRIGGER metered_dispatch_owners_only_while_dispatching")
            conn.execute(
                "INSERT INTO metered_dispatch_owners (account_id, request_id, dispatch_id, "
                "owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                (alice.account_id, "m-gated", gated["dispatch_id"], owner, late_at))
            if claim == "unchecked_earlier_candidate":
                conn.execute("CREATE TABLE IF NOT EXISTS metered_review_blocks ("
                             "account_id TEXT NOT NULL, request_id TEXT NOT NULL, "
                             "service_id TEXT NOT NULL, owner_id TEXT NOT NULL, "
                             "created_at TEXT NOT NULL, "
                             "PRIMARY KEY (account_id, request_id, owner_id))")
                conn.execute("DROP TRIGGER IF EXISTS metered_service_owners_review_blocks")
                conn.execute("CREATE TABLE metered_service_owners (service_id TEXT PRIMARY "
                             "KEY, owner_id TEXT NOT NULL, created_at TEXT NOT NULL)")
                for service_id, owner_id in sorted(owners.items()):
                    conn.execute("INSERT INTO metered_service_owners (service_id, owner_id, "
                                 "created_at) VALUES (?, ?, ?)",
                                 (service_id, owner_id, utc_now()))
                assert conn.execute(                    # the defect: nothing recorded
                    "SELECT COUNT(*) FROM metered_review_blocks").fetchone()[0] == 0
    finally:
        raw.close()
    expected = [(alice.account_id, "m-gated", SVC, owner)]

    if claim == "refused":
        before = None
        for _ in range(2):
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)
            assert service_owners(world) == {}                  # nothing claimed
            assert review_blocks(world) == []
            before = before or snapshot_balance(world.store)
            assert snapshot_balance(world.store) == before
            close_world(world)
        world.store = BalanceStore(world.db_path)
        with transaction(world.store.db) as conn:               # an unchecked claim now
            conn.execute("INSERT INTO metered_service_owners (service_id, owner_id, "
                         "created_at) VALUES (?, ?, ?)", (SVC, owner, utc_now()))
        assert review_blocks(world) == expected
        world.store.close()
    for _ in range(2):
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)
        assert review_blocks(world) == expected                 # over-1: no block
        close_world(world)
    open_world_without_services(world)
    assert dispatcher_of(world, alice, "over-1") == (True, owner)
    assert_consistent(world)


@pytest.mark.parametrize("registration", ["claimed", "unclaimed", "unclaimed_without_guard"])
async def test_a_dispatcher_is_recorded_only_while_its_record_dispatches(world, registration):
    """A record settled at zero by a closed gate before any dispatch has
    pre-dispatch provenance and no dispatcher. A dispatcher recorded for it
    later must never establish review authority, whether or not its id is
    claimed yet (`unclaimed`: a store from a build without ownership
    records; the late attribution would otherwise pass the claim's history
    check and the claim trigger, which both see a matching dispatcher).
    The database refuses a dispatcher for any record that is not
    `dispatching` under that dispatch id (after settlement, before the
    dispatch, or of no record), from another connection too, with nothing
    changed; the store then claims (or keeps) the id and reviews its
    dispatched work normally.

    `unclaimed_without_guard`: such a row written anyway (the guard absent)
    is contradictory history: the claim is refused with an owner-action
    error before anything is claimed, and an unchecked claim records a
    review block."""
    alice = world.alice
    owner = world.service.recovery_owner()
    await metered_grant(world, alice)
    gated = await _settle_gated_before_dispatch(world, alice, "m-gated")
    assert predispatch_provenance(world, alice, "m-gated")
    late = [(alice.account_id, "m-gated", gated["dispatch_id"])]          # after settlement
    if registration == "claimed":
        for incident in list_incidents(world.store, CORRECTOR, service_id=SVC):
            assert resolve_incident(world.store, CORRECTOR, incident["incident_id"],
                                    resolution="owner_reviewed")       # over-1's, charged
        assert gate_open(world.store, SVC)

        async def crash(row):
            raise RuntimeError("synthetic: the coordinator died right after the claim")
        world.metered._begin_dispatch = crash
        with pytest.raises(RuntimeError):
            await run(world, alice, "m-claimed")
        del world.metered._begin_dispatch
        claimed = row_of(world, alice, "m-claimed")
        assert claimed["state"] == "claimed"
        late += [(alice.account_id, "m-claimed", claimed["dispatch_id"]),  # before dispatch
                 (alice.account_id, "m-unknown", "dsp-unknown")]           # no such record
    else:
        close_world(world)
        drop_service_owners(world)
        world.store = BalanceStore(world.db_path)       # reads only: nothing claimed
        assert service_owners(world) == {}
    insert = ("INSERT INTO metered_dispatch_owners (account_id, request_id, dispatch_id, "
              "owner_id, created_at) VALUES (?, ?, ?, ?, ?)")

    if registration == "unclaimed_without_guard":
        raw = sqlite3.connect(world.db_path, isolation_level=None)
        try:
            with transaction(raw) as conn:
                conn.execute("DROP TRIGGER metered_dispatch_owners_only_while_dispatching")
                conn.execute(insert, (*late[0], owner, utc_now()))
        finally:
            raw.close()
        world.store.close()
        before = None
        for _ in range(2):
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)
            assert service_owners(world) == {}                      # nothing claimed
            assert review_blocks(world) == []
            before = before or snapshot_balance(world.store)
            assert snapshot_balance(world.store) == before
            close_world(world)
        world.store = BalanceStore(world.db_path)
        with transaction(world.store.db) as conn:                   # unchecked claim
            conn.execute("INSERT INTO metered_service_owners (service_id, owner_id, "
                         "created_at) VALUES (?, ?, ?)", (SVC, owner, utc_now()))
        assert review_blocks(world) == [(alice.account_id, "m-gated", SVC, owner)]
        world.store.close()
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)
        close_world(world)
        open_world_without_services(world)
        assert_consistent(world)
        return

    dispatchers = [tuple(r) for r in world.store.db.execute(
        "SELECT * FROM metered_dispatch_owners ORDER BY rowid")]
    before = snapshot_balance(world.store)
    writer = BalanceStore(world.db_path)                            # another writer
    try:
        for values in late:
            with pytest.raises(sqlite3.DatabaseError,
                               match="only with the claimed -> dispatching transition"):
                with transaction(writer.db) as conn:
                    conn.execute(insert, (*values, owner, utc_now()))
    finally:
        writer.close()
    assert [tuple(r) for r in world.store.db.execute(
        "SELECT * FROM metered_dispatch_owners ORDER BY rowid")] == dispatchers
    assert snapshot_balance(world.store) == before
    assert dispatcher_of(world, alice, "m-gated") == (False, None)
    assert review_blocks(world) == []
    if registration == "unclaimed":
        world.store.close()
        open_world(world)                               # claims: the history is its own
        assert service_owners(world)[SVC] == owner
        with pytest.raises(sqlite3.DatabaseError,
                           match="only with the claimed -> dispatching transition"):
            with transaction(world.store.db) as conn:   # nor once claimed
                conn.execute(insert, (*late[0], owner, utc_now()))
    for _ in range(2):
        summary = await world.metered.review_evidence(row_of(world, alice, "over-1")["dispatch_id"])
        assert (summary["examined"], summary["blocked"]) == (1, 0)   # over-1 only
        with pytest.raises(RpcError) as missing:
            await world.metered.review_evidence(row_of(world, alice, "m-gated")["dispatch_id"])
        assert missing.value.code == "not_found"
        close_world(world)
        open_world(world)                               # the owner's restart: accepted
    assert review_blocks(world) == []
    assert_consistent(world)


async def test_a_clock_set_back_between_dispatch_and_settlement_blocks_nothing(
        world, monkeypatch):
    """A dispatch recorded by this build (dispatcher row with `claimed ->
    dispatching`, under the guard) while the clock runs far ahead; the
    clock is then set back, so the settlement operation is timestamped
    BEFORE the dispatcher row. Transaction order, not wall-clock order,
    decides: the settlement records that its dispatcher row existed
    (`dispatcher_settled`), no review block is recorded, the running
    coordinator keeps serving the id, restarts are accepted, and the
    dispatcher's late amendment is reviewed and recorded once, with the
    charge, receipt and ledger unchanged."""
    from services.balance_service import metered as metered_module
    alice = world.alice
    ahead = "2999-01-01T00:00:00.000000+00:00"
    dispatch = world.metered._begin_dispatch

    async def clock_ahead(row):
        monkeypatch.setattr(metered_module, "utc_now", lambda: ahead)
        try:
            return await dispatch(row)
        finally:
            monkeypatch.setattr(metered_module, "utc_now", utc_now)
    world.metered._begin_dispatch = clock_ahead
    world.service.faults["dispatch"] = ["telemetry_delayed"]
    assert (await run(world, alice, "m-1"))["state"] == "dispatching"
    del world.metered._begin_dispatch
    d = row_of(world, alice, "m-1")["dispatch_id"]
    world.service.report_usage(d, PARTIAL, "succeeded")
    assert (await world.metered.reconcile())["resolved"] == 1
    row = row_of(world, alice, "m-1")
    assert (row["state"], row["charged_amount"], row["dispatcher_settled"]) == (
        "settled", PARTIAL, 1)
    recorded_at = world.store.db.execute(
        "SELECT created_at FROM metered_dispatch_owners WHERE account_id = ? "
        "AND request_id = ?", (alice.account_id, "m-1")).fetchone()[0]
    settled_at = world.store.db.execute(
        "SELECT created_at FROM operations WHERE operation_id = ?",
        (row["capture_operation_id"],)).fetchone()[0]
    assert recorded_at == ahead and recorded_at > settled_at     # clocks disagree
    assert review_blocks(world) == []
    receipt = await verb(world, "metered_receipt", alice, "m-1")
    ledger = snapshot_balance(world.store)
    assert await world.metered.review_evidence(d) == {
        "examined": 1, "consistent": 1, "flagged": 0, "unavailable": 0, "blocked": 0}
    late = world.service.amend_usage(d, 11, "succeeded")
    for _ in range(2):
        close_world(world)
        open_world(world)                               # the owner's restart: accepted
        summary = await world.metered.review_evidence(d)
        assert (summary["examined"], summary["blocked"]) == (1, 0)
    incidents = list_incidents(world.store, CORRECTOR, state=None)
    assert [(i["kind"], i["evidence_ref"], i["actual_cost"]) for i in incidents] == [
        ("additional_evidence", late, 11)]
    after = snapshot_balance(world.store)
    for table in LEDGER_TABLES:
        assert after[table] == ledger[table], table
    again = await verb(world, "metered_receipt", alice, "m-1")
    assert {**again, "under_review": False} == receipt
    assert review_blocks(world) == []
    # The open incident closes the gate (as any does) until the owner
    # resolves it; then normal settlement continues.
    assert not gate_open(world.store, SVC)
    assert resolve_incident(world.store, CORRECTOR, incidents[0]["incident_id"],
                            resolution="owner_reviewed") is True
    assert (await run(world, alice, "m-2"))["state"] == "settled"
    assert_consistent(world)


class _NoDispatcherProofBuild(BalanceMetered):
    """A coordinator of a build that settles without recording dispatcher
    provenance (`dispatcher_settled`)."""

    def _dispatcher_proof_in(self, conn, current):
        return {}


async def test_dispatcher_provenance_is_written_only_by_and_with_its_settlement(world):
    """`dispatcher_settled` (the dispatcher row existed when the record
    settled) is accepted only in the UPDATE that makes its `dispatching ->
    settled` transition, and required there: never on insert, before the
    transition or after it, and never changed, from any connection. A
    settlement without it (a build that does not record it) is refused as
    a whole: its void rolls back with it, nothing changes and the record
    stays `dispatching`; recovery then settles it once, with the
    provenance, and the id stays reviewable."""
    alice = world.alice
    await metered_grant(world, alice)
    gated = await _settle_gated_before_dispatch(world, alice, "m-gated")
    for incident in list_incidents(world.store, CORRECTOR, service_id=SVC):
        assert resolve_incident(world.store, CORRECTOR, incident["incident_id"],
                                resolution="owner_reviewed")
    world.service.faults["dispatch"] = ["telemetry_delayed"]
    assert (await run(world, alice, "m-1"))["state"] == "dispatching"
    key = (alice.account_id, "m-1")
    pending = tuple(row_of(world, alice, "m-1"))
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    proof = "dispatcher provenance is recorded only by a dispatching -> settled transition"
    writer = BalanceStore(world.db_path)                            # another writer
    try:
        for statement, params in (
            ("UPDATE metered_requests SET dispatcher_settled = 1 "          # before
             "WHERE account_id = ? AND request_id = ?", key),
            ("UPDATE metered_requests SET dispatcher_settled = 1 "          # settled, gate
             "WHERE account_id = ? AND request_id = ?", (alice.account_id, "m-gated")),
            ("UPDATE metered_requests SET dispatcher_settled = 0 "          # settled, changed
             "WHERE account_id = ? AND request_id = ?", (alice.account_id, "over-1")),
        ):
            with pytest.raises(sqlite3.DatabaseError, match=proof):
                with transaction(writer.db) as conn:
                    conn.execute(statement, params)
        with pytest.raises(sqlite3.DatabaseError, match=proof):
            with transaction(writer.db) as conn:                    # on insert
                _insert_copy(conn, (alice.account_id, "m-gated"), "forged", state="reserving",
                             predispatch_settled=0, dispatcher_settled=1)
        earlier = _NoDispatcherProofBuild(writer, world.cfg, authority=world.authority,
                                          services={})
        with pytest.raises(sqlite3.DatabaseError, match="settles only with its dispatcher"):
            with transaction(writer.db) as conn:
                current = conn.execute("SELECT * FROM metered_requests WHERE account_id = ? "
                                       "AND request_id = ?", key).fetchone()
                earlier._settle_zero_in(conn, current, "dispatching", "never_received")
    finally:
        writer.close()
    assert tuple(row_of(world, alice, "m-1")) == pending
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    assert row_of(world, alice, "m-gated")["dispatcher_settled"] == 0
    assert row_of(world, alice, "over-1")["dispatcher_settled"] == 1
    assert gated["dispatcher_settled"] == 0
    world.service.report_usage(row_of(world, alice, "m-1")["dispatch_id"], PARTIAL,
                               "succeeded")
    assert (await world.metered.reconcile())["resolved"] >= 1
    row = row_of(world, alice, "m-1")
    assert (row["state"], row["charged_amount"], row["dispatcher_settled"]) == (
        "settled", PARTIAL, 1)
    assert review_blocks(world) == []
    for _ in range(2):
        close_world(world)
        open_world(world)                               # the owner's restart: accepted
        for rid in ("over-1", "m-1"):
            dispatch = row_of(world, alice, rid)["dispatch_id"]
            summary = await world.metered.review_evidence(dispatch)
            assert (summary["examined"], summary["blocked"]) == (1, 0)
        with pytest.raises(RpcError) as missing:
            await world.metered.review_evidence(row_of(world, alice, "m-gated")["dispatch_id"])
        assert missing.value.code == "not_found"
    assert review_blocks(world) == []
    assert_consistent(world)


async def test_settled_dispatches_without_dispatcher_provenance_need_an_owner_decision(world):
    """A store whose settled dispatch carries no dispatcher provenance (a
    build before it existed settled it: the column reads 0, and that build
    kept no review-block indicator). Whether its dispatcher row existed at
    settlement is not established, so the upgrade keeps it unverified: the
    open records a review block, and the owning store's registration is
    refused with an owner-action error on every attempt, before anything
    is claimed or changed. The record, its dispatcher, receipt and ledger
    are kept; nothing is migrated or reviewed."""
    alice = world.alice
    owner = world.service.recovery_owner()
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    receipt = await verb(world, "metered_receipt", alice, "m-1")
    owners = service_owners(world)
    close_world(world)
    raw = sqlite3.connect(world.db_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            conn.execute("DROP TRIGGER metered_requests_dispatcher_settled_only_in_transition")
            conn.execute("UPDATE metered_requests SET dispatcher_settled = 0")
            drop_review_blocks(conn)
    finally:
        raw.close()
    before = None
    for _ in range(2):
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)
        assert review_blocks(world) == [(alice.account_id, "m-1", SVC, owner)]
        assert service_owners(world) == owners
        before = before or snapshot_balance(world.store)
        assert snapshot_balance(world.store) == before
        close_world(world)
    open_world_without_services(world)
    assert await verb(world, "metered_receipt", alice, "m-1") == receipt
    assert dispatcher_of(world, alice, "m-1") == (True, owner)
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert_consistent(world)


class _HooklessEarlierBuild(_PreOwnershipBuild):
    """A coordinator of an earlier build that served a recovery-restricted
    id to a hookless runner: it asked whichever instance it had about any
    dispatch, recorded none (NULL) and settled on that instance's answer."""

    def _unverified_dispatch_in(self, conn, row):
        return False

    def _service(self, row, conn=None):
        return self.services.get(row["service_id"])

    def _reviewable_dispatch_in(self, conn, row):
        return True

    def _attributed_in(self, conn, row, service):
        return True


async def test_a_hookless_runners_settled_history_is_refused_and_reported_blocked(
        world, tmp_path):
    """The supported boundary of issue 49 (the owner decision this build
    keeps): the world's store claimed the id. An earlier build dispatched
    Bob's request to a hookless runner with an unknown (NULL) dispatcher and
    settled it on the runner's delayed usage. The runner then appends an
    amendment. Nothing establishes that the runner ran it, so its evidence
    has no authenticated review path: it is never read or recorded, nothing
    is migrated, reassigned or replayed. Instead the database records the
    block in the settling transaction; the running coordinator reports the
    review as `blocked` (never as a clean, empty one) and takes no new work
    for the id; restarts and the runner's registration are refused with an
    owner-action error. Records, receipts, holds and the runner's evidence
    (its amendment included) are kept for the owner decision."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, bob)
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    owner = world.service.recovery_owner()
    running = world.metered

    async def crash(row):
        raise RuntimeError("synthetic: the coordinator died right after the claim")
    world.metered._begin_dispatch = crash
    with pytest.raises(RuntimeError):
        await run(world, bob, "b-1")
    del world.metered._begin_dispatch
    row = row_of(world, bob, "b-1")
    runner = _empty_store(tmp_path, "runner")
    try:
        runner.faults["dispatch"] = ["telemetry_delayed"]
        with transaction(world.store.db) as conn:       # the earlier build's records
            as_earlier_build(conn)
            conn.execute("UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
                         "WHERE account_id = ? AND request_id = ? AND state = 'claimed'",
                         (utc_now(), bob.account_id, "b-1"))
            conn.execute("INSERT INTO metered_dispatch_owners (account_id, request_id, "
                         "dispatch_id, owner_id, created_at) VALUES (?, ?, ?, NULL, ?)",
                         (bob.account_id, "b-1", row["dispatch_id"], utc_now()))
        answer = await runner.dispatch(dict(world.metered._dispatch(row)))
        assert answer["outcome"] == "running"
        runner.report_usage(row["dispatch_id"], PARTIAL, "succeeded")
        earlier = _HooklessEarlierBuild(world.store, world.cfg, authority=world.authority,
                                        services={SVC: runner})
        settled = await earlier._drive(bob.account_id, "b-1", recovery=True)
        assert (settled["state"], settled["charged_amount"]) == ("settled", PARTIAL)
        assert dispatcher_of(world, bob, "b-1") == (True, None)
        assert review_blocks(world) == [(bob.account_id, "b-1", SVC, owner)]
        runner.amend_usage(row["dispatch_id"], 11, "succeeded")     # after settlement
        keys = ((alice, "m-1"), (bob, "b-1"))
        receipts = [await verb(world, "metered_receipt", *k) for k in keys]
        before = snapshot_balance(world.store), snapshot_auth(world.auth)
        evidence = snapshot_service(world.service), snapshot_service(runner)
        payer = await running.verify(alice.token, IP)
        owners = service_owners(world)       # the fixture's claims, OTHER_SVC's included
        assert owners[SVC] == owner

        for _ in range(2):
            assert await running.review_evidence(row["dispatch_id"]) == {
                "examined": 0, "consistent": 0, "flagged": 0, "unavailable": 0, "blocked": 1}
            with pytest.raises(RpcError) as excinfo:
                await running.submit(payer, request_id="m-new", from_account_id=alice.wallet,
                                     quote_id="quote-basic", request_ref="q-partial")
            assert excinfo.value.code == "service_unavailable"
            assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
            assert (snapshot_service(world.service), snapshot_service(runner)) == evidence
        for _ in range(2):
            close_world(world)                                      # a restart
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)
            with pytest.raises(ConfigError, match="another Gateway store"):
                BalanceMetered(world.store, world.cfg, authority=world.authority,
                               services={SVC: runner})
            assert service_owners(world) == owners           # nothing claimed or reassigned
            assert review_blocks(world) == [(bob.account_id, "b-1", SVC, owner)]
        close_world(world)
        open_world_without_services(world)
        assert [await verb(world, "metered_receipt", *k) for k in keys] == receipts
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
        assert (snapshot_service(world.service), snapshot_service(runner)) == evidence
        assert list_incidents(world.store, CORRECTOR, state=None) == []
        assert_consistent(world)
    finally:
        runner.close()


@pytest.mark.parametrize("outcome", ["usage", "never_received"])
@pytest.mark.parametrize("auth", ["down", "lost"])
@pytest.mark.parametrize("history", ["another_store", "unknown", "absent"])
async def test_incompatible_settled_history_is_never_finalized_at_auth(
        world, tmp_path, history, auth, outcome):
    """The world's store claimed the id. An earlier build dispatched Bob's
    request under it to another store (`another_store`), with an unknown
    dispatcher (`unknown`, NULL) or none recorded (`absent`), and settled it
    on that runner's answer (usage, captured; or "never received", voided)
    while Auth was unavailable (`down`: Auth still holds the claim; `lost`:
    Auth committed, its reply lost). Balance shows it settled, not
    finalized: incompatible history needing an owner decision.

    No recovery entry point reports it to Auth or touches the record:
    recovery of the running coordinator, of one without instances, of the
    owned-finalizing selection, direct drives, a resubmission and a
    cancellation, repeated, and again after refused restarts. Auth's
    authorization, the grant's capacity, the record, receipt, ledger and
    audit outbox stay exactly as they are, and the runner is never asked.
    Attributable work of an independent service, settled while Auth was
    down, still finalizes exactly once in the same pass."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, bob)
    await metered_grant(world, alice, service=OTHER_SVC)
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    owner = world.service.recovery_owner()
    running = world.metered

    async def crash(row):
        raise RuntimeError("synthetic: the coordinator died right after the claim")
    world.metered._begin_dispatch = crash
    with pytest.raises(RuntimeError):
        await run(world, bob, "b-1")
    del world.metered._begin_dispatch
    row = row_of(world, bob, "b-1")
    runner = _empty_store(tmp_path, "runner")
    try:
        dispatcher = {"another_store": runner.recovery_owner(), "unknown": None}
        with transaction(world.store.db) as conn:       # the earlier build's records
            as_earlier_build(conn)
            conn.execute("UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
                         "WHERE account_id = ? AND request_id = ? AND state = 'claimed'",
                         (utc_now(), bob.account_id, "b-1"))
            if history != "absent":
                conn.execute("INSERT INTO metered_dispatch_owners (account_id, request_id, "
                             "dispatch_id, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                             (bob.account_id, "b-1", row["dispatch_id"],
                              dispatcher[history], utc_now()))
        if outcome == "usage":
            runner.faults["dispatch"] = ["telemetry_delayed"]
            answer = await runner.dispatch(dict(world.metered._dispatch(row)))
            assert answer["outcome"] == "running"
            runner.report_usage(row["dispatch_id"], PARTIAL, "succeeded")
        world.authority.faults["metered_settle"] = [auth]
        earlier = _HooklessEarlierBuild(world.store, world.cfg, authority=world.authority,
                                        services={SVC: runner})
        settled = await earlier._drive(bob.account_id, "b-1", recovery=True)
        charged = PARTIAL if outcome == "usage" else 0
        assert (settled["state"], settled["charged_amount"], settled["auth_finalized"]) == (
            "settled", charged, 0)
        assert world.authority.calls[-1] == "metered_settle"        # tried once, failed
        auth_state = "claimed" if auth == "down" else "settled"
        assert auth_row(world, bob, "b-1")["state"] == auth_state
        assert review_blocks(world) == [(bob.account_id, "b-1", SVC, owner)]

        # Independent, attributable work settled during the same outage.
        world.authority.faults["metered_settle"] = ["down"]
        assert (await run(world, alice, "o-1", quote="quote-other"))["state"] == "settled"
        assert auth_row(world, alice, "o-1")["state"] == "claimed"
        n_ops = count(world.store, "operations")
        n_events = count(world.store, "audit_outbox")
        world.authority.calls.clear()
        assert await running.reconcile() == {"examined": 2, "resolved": 1, "unresolved": 1}
        assert world.authority.calls == ["metered_settle"]          # o-1 only, once
        assert row_of(world, alice, "o-1")["auth_finalized"] == 1
        assert auth_row(world, alice, "o-1")["state"] == "settled"
        assert (count(world.store, "operations"), count(world.store, "audit_outbox")) == (
            n_ops, n_events)

        receipt = await verb(world, "metered_receipt", bob, "b-1")
        pending = tuple(row_of(world, bob, "b-1"))
        before = snapshot_balance(world.store), snapshot_auth(world.auth)
        evidence = snapshot_service(world.service), snapshot_service(runner)

        for _ in range(2):
            world.authority.calls.clear()
            idle = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                  services={})
            for coordinator in (world.metered, idle):
                assert await coordinator.reconcile() == {
                    "examined": 1, "resolved": 0, "unresolved": 1}
                for recovery in (True, False):
                    again = await coordinator._drive(bob.account_id, "b-1", recovery=recovery)
                    assert tuple(again) == pending
            assert await idle._reconcile_owned(runner, [], 10, owns=lambda r: True,
                                               finalizing=None) == {
                "examined": 1, "resolved": 0, "unresolved": 1}
            assert (await run(world, bob, "b-1"))["state"] == "settled"
            assert (await verb(world, "metered_cancel", bob, "b-1"))["state"] == "settled"
            assert world.authority.calls == []                      # Auth never asked
            assert tuple(row_of(world, bob, "b-1")) == pending
            assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
            assert (snapshot_service(world.service), snapshot_service(runner)) == evidence
            close_world(world)                                      # a restart
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)
            world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                           services={})

        assert auth_row(world, bob, "b-1")["state"] == auth_state
        assert await verb(world, "metered_receipt", bob, "b-1") == receipt
        assert review_blocks(world) == [(bob.account_id, "b-1", SVC, owner)]
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
        assert_consistent(world)
    finally:
        runner.close()


@pytest.mark.parametrize("auth", ["down", "lost"])
async def test_attributable_settlements_finalize_once_after_an_auth_outage(world, auth):
    """A dispatch settled on its recorded dispatcher's evidence (`over-1`,
    with dispatcher provenance) and a request settled at zero by a closed
    gate before any dispatch (`m-gated`, with pre-dispatch provenance),
    both while Auth was unavailable (`down`) or its replies were lost
    (`lost`). After a restart, recovery reports each to Auth exactly once,
    with no further posting, operation or audit event; later passes and
    restarts ask nothing more."""
    alice = world.alice
    await metered_grant(world, alice)
    world.authority.faults["metered_settle"] = [auth] * 8
    await _settle_gated_before_dispatch(world, alice, "m-gated")
    world.authority.faults["metered_settle"] = []
    keys = ("over-1", "m-gated")
    for key in keys:
        assert row_of(world, alice, key)["auth_finalized"] == 0
        assert auth_row(world, alice, key)["state"] == (
            "claimed" if auth == "down" else "settled")
    assert predispatch_provenance(world, alice, "m-gated")
    assert row_of(world, alice, "over-1")["dispatcher_settled"] == 1
    assert review_blocks(world) == []
    funds = ("accounts", "balances", "operations", "postings", "posting_lines", "holds",
             "audit_outbox", "metered_incidents")
    ledger = {t: snapshot_balance(world.store)[t] for t in funds}

    close_world(world)
    open_world(world)                                   # the owner's restart: accepted
    assert await world.metered.reconcile() == {"examined": 2, "resolved": 2, "unresolved": 0}
    assert world.authority.calls == ["metered_settle", "metered_settle"]
    for key in keys:
        assert row_of(world, alice, key)["auth_finalized"] == 1
        assert (auth_row(world, alice, key)["state"], auth_row(world, alice, key)[
            "charged_amount"]) == ("settled", row_of(world, alice, key)["charged_amount"])
    settled = snapshot_balance(world.store), snapshot_auth(world.auth)
    assert {t: settled[0][t] for t in funds} == ledger
    for _ in range(2):
        world.authority.calls.clear()
        assert (await world.metered.reconcile())["examined"] == 0
        for key in keys:
            await world.metered._drive(alice.account_id, key, recovery=True)
        assert world.authority.calls == []
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == settled
        close_world(world)
        open_world(world)
    assert_consistent(world)


@pytest.mark.parametrize("auth", ["down", "lost"])
@pytest.mark.parametrize("history", ["another_store", "another_store_dispatching", "unknown",
                                     "absent"])
async def test_an_incompatible_unclaimed_ids_settlement_is_never_finalized_at_auth(
        world, tmp_path, history, auth):
    """Alice's `m-1` was dispatched to the world's store and settled on its
    evidence, with dispatcher provenance, while Auth was unavailable
    (`down`: Auth still holds the claim; `lost`: Auth committed, its reply
    lost): attributable on its own. But the Balance store then comes from
    a build without ownership records (the id is unclaimed), and the id's
    history refuses every claim: another store dispatched Bob's `b-1` under
    it, settled (`another_store`) or not (`another_store_dispatching`);
    `b-1` was dispatched with an unknown (NULL, `unknown`) or no
    (`absent`) dispatcher. Every registration is refused
    with an owner-action error.

    The same policy holds at the authorization boundary: no recovery entry
    point of a coordinator without instances (its reconciliation, the
    owned-finalizing selection, direct drives, a resubmission, a
    cancellation), repeated and after refused restarts, reports `m-1` to
    Auth. Auth's authorization and grant capacity, the record, its receipt,
    the ledger and both stores' evidence stay exactly as they are.
    Attributable work of an independent unclaimed id with compatible
    history (`o-1`, settled during the same outage) still finalizes
    exactly once, with no further posting, operation or audit event."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, bob)
    await metered_grant(world, alice, service=OTHER_SVC)
    world.authority.faults["metered_settle"] = [auth, auth]
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    assert (await run(world, alice, "o-1", quote="quote-other"))["state"] == "settled"
    assert world.authority.faults["metered_settle"] == []
    auth_state = "claimed" if auth == "down" else "settled"
    for key in ("m-1", "o-1"):
        row = row_of(world, alice, key)
        assert (row["auth_finalized"], row["dispatcher_settled"]) == (0, 1)
        assert auth_row(world, alice, key)["state"] == auth_state
    assert dispatcher_of(world, alice, "m-1") == (True, world.service.recovery_owner())
    second = _empty_store(tmp_path, "second")
    try:
        if history.startswith("another_store"):
            legacy = _PreOwnershipBuild(world.store, world.cfg, authority=world.authority,
                                        services={SVC: second})
            if history == "another_store_dispatching":
                second.faults["dispatch"] = ["lost"]
            view = await _seed_prior_dispatch(world, legacy, bob)
            assert view["state"] == (
                "settled" if history == "another_store" else "dispatching")
            assert dispatcher_of(world, bob, "b-1") == (True, second.recovery_owner())
        elif history in ("unknown", "absent"):
            async def crash(row):
                raise RuntimeError("synthetic: the coordinator died right after the claim")
            world.metered._begin_dispatch = crash
            with pytest.raises(RuntimeError):
                await run(world, bob, "b-1")
            del world.metered._begin_dispatch
            b1 = row_of(world, bob, "b-1")
            with transaction(world.store.db) as conn:       # the earlier build's records
                as_earlier_build(conn)
                conn.execute("UPDATE metered_requests SET state = 'dispatching', "
                             "updated_at = ? WHERE account_id = ? AND request_id = ? "
                             "AND state = 'claimed'", (utc_now(), bob.account_id, "b-1"))
                if history == "unknown":
                    conn.execute("INSERT INTO metered_dispatch_owners (account_id, "
                                 "request_id, dispatch_id, owner_id, created_at) "
                                 "VALUES (?, ?, ?, NULL, ?)",
                                 (bob.account_id, "b-1", b1["dispatch_id"], utc_now()))
        pending = tuple(row_of(world, alice, "m-1"))
        receipt = await verb(world, "metered_receipt", alice, "m-1")
        close_world(world)
        drop_service_owners(world)

        def reopen():
            with pytest.raises(ConfigError, match="owner decision"):
                open_world(world)                               # the original store's restart
            assert service_owners(world) == {}                  # nothing claimed
            world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                           services={})
            return world.metered

        # First recovery after the restart: o-1 is finalized once, m-1 never.
        idle = reopen()
        n_ops = count(world.store, "operations")
        n_events = count(world.store, "audit_outbox")
        held = committed(world)
        assert (await idle.reconcile())["resolved"] >= 1
        assert world.authority.calls == ["metered_settle"]      # o-1 only, once
        assert row_of(world, alice, "o-1")["auth_finalized"] == 1
        assert auth_row(world, alice, "o-1")["state"] == "settled"
        assert tuple(row_of(world, alice, "m-1")) == pending
        assert auth_row(world, alice, "m-1")["state"] == auth_state
        assert committed(world) == held                         # capacity not released
        assert (count(world.store, "operations"), count(world.store, "audit_outbox")) == (
            n_ops, n_events)
        before = snapshot_balance(world.store), snapshot_auth(world.auth)
        evidence = snapshot_service(world.service), snapshot_service(second)

        for attempt in range(2):
            if attempt:
                close_world(world)                              # a restart
                idle = reopen()
            world.authority.calls.clear()
            for _ in range(2):
                assert (await idle.reconcile())["resolved"] == 0
                for recovery in (True, False):
                    again = await idle._drive(alice.account_id, "m-1", recovery=recovery)
                    assert tuple(again) == pending
                assert (await idle._reconcile_owned(world.service, [], 10,
                                                    owns=lambda r: True,
                                                    finalizing=None))["resolved"] == 0
                assert (await run(world, alice, "m-1"))["state"] == "settled"
                assert (await verb(world, "metered_cancel", alice, "m-1"))["state"] == "settled"
            assert world.authority.calls == []                  # Auth never asked
            assert tuple(row_of(world, alice, "m-1")) == pending
            assert auth_row(world, alice, "m-1")["state"] == auth_state
            assert committed(world) == held
            assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
            assert (snapshot_service(world.service), snapshot_service(second)) == evidence
            assert row_of(world, alice, "o-1")["auth_finalized"] == 1     # once, kept

        assert await verb(world, "metered_receipt", alice, "m-1") == receipt
        assert_consistent(world)
    finally:
        second.close()


@pytest.mark.parametrize("auth", ["down", "lost"])
async def test_an_incompatible_unclaimed_ids_predispatch_settlement_is_never_finalized(
        world, auth):
    """Alice's `m-gated` was settled at zero by the closed gate before any
    dispatch, with pre-dispatch provenance, while Auth was unavailable. But
    Bob's `b-1` of the same id was dispatched with no dispatcher recorded
    (an earlier build's), and the store then lost its ownership records:
    the unclaimed id's history refuses every claim. No entry point of a
    coordinator without instances reports `m-gated` (or `over-1`) to Auth;
    Auth's authorization, the grant and the record are kept as they are."""
    alice, bob = world.alice, world.bob
    await metered_grant(world, alice)
    await metered_grant(world, bob)

    async def crash(row):
        raise RuntimeError("synthetic: the coordinator died right after the claim")
    world.metered._begin_dispatch = crash
    with pytest.raises(RuntimeError):
        await run(world, bob, "b-1")
    del world.metered._begin_dispatch
    with transaction(world.store.db) as conn:                   # the earlier build's records
        as_earlier_build(conn)
        conn.execute("UPDATE metered_requests SET state = 'dispatching', "
                     "updated_at = ? WHERE account_id = ? AND request_id = ? "
                     "AND state = 'claimed'", (utc_now(), bob.account_id, "b-1"))
    assert dispatcher_of(world, bob, "b-1") == (False, None)

    world.authority.faults["metered_settle"] = [auth] * 8
    await _settle_gated_before_dispatch(world, alice, "m-gated")
    world.authority.faults["metered_settle"] = []
    assert predispatch_provenance(world, alice, "m-gated")
    auth_state = "claimed" if auth == "down" else "settled"
    pending = {}
    for key in ("m-gated", "over-1"):
        assert row_of(world, alice, key)["auth_finalized"] == 0
        assert auth_row(world, alice, key)["state"] == auth_state
        pending[key] = tuple(row_of(world, alice, key))
    close_world(world)
    drop_service_owners(world)

    for attempt in range(2):
        if attempt:
            close_world(world)                                  # a restart
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)
        assert service_owners(world) == {}                      # nothing claimed
        idle = BalanceMetered(world.store, world.cfg, authority=world.authority,
                              services={})
        world.metered = idle
        held = committed(world)
        before = snapshot_balance(world.store), snapshot_auth(world.auth)
        world.authority.calls.clear()
        for _ in range(2):
            assert (await idle.reconcile())["resolved"] == 0
            for recovery in (True, False):
                again = await idle._drive(alice.account_id, "m-gated", recovery=recovery)
                assert tuple(again) == pending["m-gated"]
            assert (await idle._reconcile_owned(world.service, [], 10,
                                                owns=lambda r: True,
                                                finalizing=None))["resolved"] == 0
        assert world.authority.calls == []                      # Auth never asked
        for key in ("m-gated", "over-1"):
            assert tuple(row_of(world, alice, key)) == pending[key]
            assert auth_row(world, alice, key)["state"] == auth_state
        assert committed(world) == held                         # capacity not released
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    assert_consistent(world)


#: Recovery entry points that can drive `m-1` to the authorization boundary
#: (all through `_finalize`), on a coordinator without instances.
_FINALIZE_ENTRIES = {
    "reconcile": lambda w, idle: idle.reconcile(),
    "drive_recovery": lambda w, idle: idle._drive(w.alice.account_id, "m-1", recovery=True),
    "drive": lambda w, idle: idle._drive(w.alice.account_id, "m-1", recovery=False),
    "reconcile_owned": lambda w, idle: idle._reconcile_owned(
        w.service, [], 10, owns=lambda r: True, finalizing=None),
    "resubmit": lambda w, idle: run(w, w.alice, "m-1"),
    "cancel": lambda w, idle: verb(w, "metered_cancel", w.alice, "m-1"),
}


@pytest.mark.parametrize("entry", sorted(_FINALIZE_ENTRIES))
@pytest.mark.parametrize("dispatcher,auth,point", [
    ("unknown", "down", "unattributed"),
    ("another", "lost", "unattributed"),
    ("unknown", "lost", "marks"),
    ("another", "down", "marks"),
])
async def test_a_concurrent_writer_cannot_open_the_authorization_boundary_mid_check(
        world, entry, dispatcher, auth, point):
    """The id's history is incompatible THROUGHOUT: Bob's `b-1` was
    dispatched under it with no dispatcher recorded (an unattributed
    dispatch). While the boundary check of Alice's attributable `m-1` runs,
    another writer, on its own connection, records `b-1`'s dispatcher as
    unknown (NULL) or another store. Its trigger moves the conflict from
    the unattributed dispatches to the history marks in one commit, so the
    history stays incompatible before, during and after. The write lands
    just before the check's read of either indicator (`point`).

    Read in separate autocommit statements, the marks could be read clean
    before the write and the unattributed dispatches clean after it, and
    Auth would be told. The check must read one snapshot: no entry point
    reports `m-1` to Auth, either during the interleaving or on repeated
    attempts and restarts afterwards. Auth's authorization and grant
    capacity, the record, its receipt and the ledger stay as they are.
    Attributable work of an independent unclaimed id (`o-1`) is still
    finalized exactly once, with no posting, operation or audit event."""
    alice, bob = world.alice, world.bob
    owner = world.service.recovery_owner()
    await metered_grant(world, bob)
    await metered_grant(world, alice, service=OTHER_SVC)
    world.authority.faults["metered_settle"] = [auth, auth]
    assert (await run(world, alice, "m-1"))["state"] == "settled"
    assert (await run(world, alice, "o-1", quote="quote-other"))["state"] == "settled"
    assert world.authority.faults["metered_settle"] == []
    auth_state = "claimed" if auth == "down" else "settled"
    for key in ("m-1", "o-1"):
        row = row_of(world, alice, key)
        assert (row["auth_finalized"], row["dispatcher_settled"]) == (0, 1)
        assert auth_row(world, alice, key)["state"] == auth_state

    async def crash(row):
        raise RuntimeError("synthetic: the coordinator died right after the claim")
    world.metered._begin_dispatch = crash
    with pytest.raises(RuntimeError):
        await run(world, bob, "b-1")
    del world.metered._begin_dispatch
    b1 = row_of(world, bob, "b-1")
    with transaction(world.store.db) as conn:               # an earlier build's dispatch
        as_earlier_build(conn)
        conn.execute("UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
                     "WHERE account_id = ? AND request_id = ? AND state = 'claimed'",
                     (utc_now(), bob.account_id, "b-1"))
    pending = tuple(row_of(world, alice, "m-1"))
    receipt = await verb(world, "metered_receipt", alice, "m-1")
    close_world(world)
    drop_service_owners(world)

    def reopen():
        with pytest.raises(ConfigError, match="owner decision"):
            open_world(world)
        assert service_owners(world) == {}                  # nothing claimed
        world.metered = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                       services={})
        return world.metered

    idle = reopen()
    db = world.store.db
    assert db.execute("SELECT COUNT(*) FROM metered_unattributed_dispatches "
                      "WHERE service_id = ?", (SVC,)).fetchone()[0] == 1
    assert _history_refuses(db, SVC, owner)                 # incompatible before
    held = committed(world)
    ledger = (count(world.store, "operations"), count(world.store, "postings"),
              count(world.store, "audit_outbox"))
    world.authority.calls.clear()

    def other_writer():
        """Another writer's own connection and transaction."""
        raw = sqlite3.connect(world.db_path, isolation_level=None, timeout=30.0)
        try:
            with transaction(raw) as conn:
                # A writer without this build's guard (it now refuses any
                # dispatcher recorded apart from its dispatch's transition).
                as_earlier_build(conn)
                conn.execute(
                    "INSERT INTO metered_dispatch_owners (account_id, request_id, "
                    "dispatch_id, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                    (bob.account_id, "b-1", b1["dispatch_id"],
                     {"unknown": None, "another": "another-store"}[dispatcher], utc_now()))
        finally:
            raw.close()

    marker = {"marks": "FROM metered_history_marks",
              "unattributed": "FROM metered_unattributed_dispatches"}[point]
    armed, fired, errors = [], [], []
    check = idle._finalizable_in

    def checking(conn, row):
        if row["request_id"] == "m-1":
            armed.append(True)
        try:
            return check(conn, row)
        finally:
            armed.clear()

    def interleave(statement):
        # Before the statement runs (its first step): the write commits
        # between the check's reads.
        if not armed or fired or marker not in statement:
            return
        fired.append(statement)
        try:
            other_writer()
        except BaseException as exc:                    # surfaced below
            errors.append(exc)

    idle._finalizable_in = checking
    db.set_trace_callback(interleave)
    try:
        await _FINALIZE_ENTRIES[entry](world, idle)
    finally:
        db.set_trace_callback(None)
        del idle._finalizable_in
    assert errors == [] and len(fired) == 1                 # the write landed mid-check
    assert db.execute("SELECT COUNT(*) FROM metered_unattributed_dispatches "
                      "WHERE service_id = ?", (SVC,)).fetchone()[0] == 0
    assert _history_refuses(db, SVC, owner)                 # incompatible after

    # Auth is asked at most for o-1 (only reconciliation reaches it), never m-1.
    assert world.authority.calls == (
        ["metered_settle"] if entry in ("reconcile", "reconcile_owned") else [])
    assert tuple(row_of(world, alice, "m-1")) == pending
    assert auth_row(world, alice, "m-1")["state"] == auth_state
    assert committed(world) == held                         # capacity not released
    assert (count(world.store, "operations"), count(world.store, "postings"),
            count(world.store, "audit_outbox")) == ledger

    # Repeated attempts at every entry point, and restarts. A restart
    # (`open_world`) installs a fresh `DirectAuth`, so Auth's calls are
    # accumulated across restarts to count them over the whole run.
    calls: list[str] = []
    for attempt in range(2):
        if attempt:
            calls += world.authority.calls
            close_world(world)
            idle = reopen()
        for _ in range(2):
            for name in sorted(_FINALIZE_ENTRIES):
                await _FINALIZE_ENTRIES[name](world, idle)
        assert tuple(row_of(world, alice, "m-1")) == pending
        assert auth_row(world, alice, "m-1")["state"] == auth_state
    calls += world.authority.calls
    # o-1 finalized exactly once over the whole run; m-1 never.
    assert calls == ["metered_settle"]
    assert row_of(world, alice, "o-1")["auth_finalized"] == 1
    assert auth_row(world, alice, "o-1")["state"] == "settled"
    assert (count(world.store, "operations"), count(world.store, "postings"),
            count(world.store, "audit_outbox")) == ledger
    assert await verb(world, "metered_receipt", alice, "m-1") == receipt
    assert_consistent(world)


async def test_recovery_never_reviews_settled_receipts_even_when_amended(world, monkeypatch):
    """Issue 63: pending settlement recovery is the only background work.
    With only settled history, amended at both sources, every recovery pass
    examines nothing, asks no source and reviews no receipt, across
    restarts. The amendments stay durable and visible at their sources (one
    notice each), and the named audit still records each of them once."""
    await metered_grant(world, world.alice, service=OTHER_SVC)
    for i in range(5):
        for quote in ("quote-basic", "quote-other"):
            assert (await run(world, world.alice, f"{quote}-{i}", quote=quote))["state"] == "settled"
    amended = {}
    for quote, source in (("quote-basic", world.service), ("quote-other", world.other_service)):
        amended[quote] = row_of(world, world.alice, f"{quote}-4")["dispatch_id"]
        source.amend_usage(amended[quote], 3, "succeeded")
    ledger = snapshot_balance(world.store)
    reviewed = []
    original = BalanceMetered._review_one

    async def recording(self, row, service):
        reviewed.append(row["request_id"])
        return await original(self, row, service)

    monkeypatch.setattr(BalanceMetered, "_review_one", recording)
    for restart in range(3):
        if restart:
            close_world(world)
            open_world(world)
        asked = []
        for source in (world.service, world.other_service):
            status = source.status

            async def counted(d, status=status):
                asked.append(d["dispatch_id"])
                return await status(d)

            monkeypatch.setattr(source, "status", counted)
        assert await world.metered.reconcile(limit=100) == {
            "examined": 0, "resolved": 0, "unresolved": 0}
        assert asked == [] and reviewed == []
    assert snapshot_balance(world.store) == ledger
    assert [n[1] for n in world.service.evidence_notices()] == [amended["quote-basic"]]
    assert [n[1] for n in world.other_service.evidence_notices()] == [amended["quote-other"]]
    for dispatch in amended.values():
        assert (await world.metered.review_evidence(dispatch))["flagged"] == 1
    assert sorted(i["request_id"] for i in list_incidents(world.store, CORRECTOR, state=None)) == [
        "quote-basic-4", "quote-other-4"]
    assert_consistent(world)


class _ReviewReads:
    """Count every Balance request lookup of one named audit
    (`review_evidence`), including the transactional re-read."""
    def __init__(self, world):
        self.world = world
        self.total = self.rechecked = 0

    async def review(self, dispatch):
        db = self.world.store.db
        reads = []

        def trace(sql):
            query = " ".join(sql.split())
            if query.startswith("SELECT") and "FROM metered_requests " in query:
                reads.append((query, db.in_transaction))

        db.set_trace_callback(trace)
        try:
            result = await self.world.metered.review_evidence(dispatch)
        finally:
            db.set_trace_callback(None)
        for query, locked in reads:
            if "WHERE account_id = " in query:
                assert locked and " AND request_id = " in query
                self.rechecked += 1
            else:
                assert "WHERE dispatch_id=" in query, query
            plan = " ".join(r[3] for r in db.execute("EXPLAIN QUERY PLAN " + query))
            assert "SEARCH" in plan and "SCAN" not in plan, plan
        self.total = len(reads)
        # One indexed lookup by dispatch id; one recheck only if it differs.
        assert self.total <= 2 and self.rechecked <= result["flagged"]
        return result


async def test_a_named_audit_reads_only_its_record_and_appends_one_incident(world):
    """Only the named record is looked up, and transactionally rechecked
    only when its evidence differs, across restarts. Auditing it again adds
    nothing; an unchanged receipt is consistent with a single lookup."""
    alice = world.alice
    for i in range(_OWNED_SCAN - 1):
        assert (await run(world, alice, f"r-{i}"))["state"] == "settled"
    settled = row_of(world, alice, "r-0")
    late = world.service.amend_usage(settled["dispatch_id"], 11, "succeeded")
    receipt = await verb(world, "metered_receipt", alice, "r-0")
    ledger = snapshot_balance(world.store)
    for _ in range(3):
        close_world(world)
        open_world(world)
        reads = _ReviewReads(world)
        assert (await reads.review(settled["dispatch_id"]))["flagged"] == 1
        assert reads.rechecked == 1 and reads.total == 2
        reads = _ReviewReads(world)
        assert (await reads.review(row_of(world, alice, "r-1")["dispatch_id"]))["consistent"] == 1
        assert reads.rechecked == 0 and reads.total == 1
    incidents = list_incidents(world.store, CORRECTOR)
    assert [(i["kind"], i["evidence_ref"], i["actual_cost"]) for i in incidents] == [
        ("additional_evidence", late, 11),
    ]
    after = row_of(world, alice, "r-0")
    assert {k: after[k] for k in after.keys() if k not in ("auth_finalized", "updated_at")} \
        == {k: settled[k] for k in settled.keys() if k not in ("auth_finalized", "updated_at")}
    again = await verb(world, "metered_receipt", alice, "r-0")
    assert (receipt["under_review"], again["under_review"]) == (False, True)
    assert {**again, "under_review": False} == receipt
    # Only the new incident and its corresponding audit event may be appended.
    incident = incidents[0]
    assert incident["request_id"] == "r-0" and incident["dispatch_id"] == settled["dispatch_id"]
    incident_row = world.store.db.execute(
        "SELECT * FROM metered_incidents WHERE incident_id = ?", (incident["incident_id"],)
    ).fetchone()
    event = outbox_event(world.store, opened_event_id(incident["incident_id"]))
    assert event is not None and event["event_type"] == INCIDENT_OPENED
    assert json.loads(event["payload"])["incident_id"] == incident["incident_id"]
    expected = {
        **ledger,
        "metered_incidents": ledger["metered_incidents"] + [tuple(incident_row)],
        "audit_outbox": ledger["audit_outbox"] + [tuple(event)],
    }
    assert snapshot_balance(world.store) == expected
    assert_consistent(world)


@pytest.mark.parametrize("amended_sid", [OTHER_SVC, SVC])
async def test_named_audits_record_each_changed_receipt_once_amid_arrivals_and_restarts(
        world, monkeypatch, amended_sid):
    """Every receipt of one service is amended while another service keeps
    settling and restarts interleave. Each named audit is bounded (one
    lookup, one recheck), appends exactly one incident and its event, and
    leaves receipts, Auth records and source evidence unchanged."""
    alice = world.alice
    limit = 2
    await metered_grant(world, alice, service=OTHER_SVC)
    busy = SVC if amended_sid == OTHER_SVC else OTHER_SVC

    def settle(sid, request_id):
        if sid == SVC:
            return run(world, alice, request_id, ref="q-zero")
        return run(world, alice, request_id, quote="quote-other")

    def store_of(sid):
        return world.service if sid == SVC else world.other_service

    size = 2 * limit + 1
    for i in range(size):
        assert (await settle(amended_sid, f"a-{i}"))["state"] == "settled"
    for i in range(2):
        assert (await settle(busy, f"n-{i}"))["state"] == "settled"
    order = [r[0] for r in world.store.db.execute(
        "SELECT request_id FROM metered_requests WHERE service_id = ? AND state = 'settled' "
        "ORDER BY created_at, account_id, request_id", (amended_sid,))]
    assert sorted(order) == sorted(f"a-{i}" for i in range(size))
    settled = {rid: row_of(world, alice, rid) for rid in order}
    late = {rid: store_of(amended_sid).amend_usage(settled[rid]["dispatch_id"], 3, "succeeded")
            for rid in order}
    receipts = {rid: await verb(world, "metered_receipt", alice, rid) for rid in order}
    authorized = {rid: tuple(auth_row(world, alice, rid)) for rid in order}
    evidence = snapshot_service(store_of(amended_sid))

    reviewed: list[tuple[str, str, str]] = []
    original = BalanceMetered._review_one

    async def recording(self, row, service):
        outcome = await original(self, row, service)
        reviewed.append((row["service_id"], row["request_id"], outcome))
        return outcome

    monkeypatch.setattr(BalanceMetered, "_review_one", recording)
    appended = ("metered_incidents", "audit_outbox")
    for i, rid in enumerate(order):
        assert (await settle(busy, f"n-{i+2}"))["state"] == "settled"
        if i % 2:
            close_world(world)
            open_world(world)
        before = snapshot_balance(world.store)
        reads = _ReviewReads(world)
        assert (await reads.review(settled[rid]["dispatch_id"]))["flagged"] == 1
        assert reads.rechecked == 1 and reads.total == 2
        after = snapshot_balance(world.store)
        for table, rows in before.items():
            if table in appended:
                assert after[table][:-1] == rows
            else:
                assert after[table] == rows
    before = snapshot_balance(world.store)
    assert (await _ReviewReads(world).review(settled[order[0]]["dispatch_id"]))["flagged"] == 1
    assert snapshot_balance(world.store) == before          # nothing recorded twice
    assert reviewed == [(amended_sid, rid, "flagged") for rid in [*order, order[0]]]
    incidents = list_incidents(world.store, CORRECTOR, state=None)
    assert sorted((i["request_id"], i["kind"], i["evidence_ref"], i["actual_cost"])
                  for i in incidents) == sorted(
        (rid, "additional_evidence", late[rid], 3) for rid in order)
    for incident in incidents:
        event = outbox_event(world.store, opened_event_id(incident["incident_id"]))
        assert event is not None and event["event_type"] == INCIDENT_OPENED
    assert world.store.db.execute(
        "SELECT COUNT(*) FROM audit_outbox WHERE event_type = ?", (INCIDENT_OPENED,)
    ).fetchone()[0] == len(incidents)
    volatile = ("auth_finalized", "updated_at")
    for rid in order:
        now = row_of(world, alice, rid)
        assert {k: now[k] for k in now.keys() if k not in volatile} == \
            {k: settled[rid][k] for k in settled[rid].keys() if k not in volatile}
        assert tuple(auth_row(world, alice, rid)) == authorized[rid]
        again = await verb(world, "metered_receipt", alice, rid)
        assert again["under_review"] is True
        assert {**again, "under_review": False} == receipts[rid]
    assert snapshot_service(store_of(amended_sid)) == evidence
    assert_consistent(world)


async def test_delayed_finals_still_settle_without_a_history_scan(world, monkeypatch):
    alice = world.alice
    # Two delayed requests stay committed at MAX each; room for the rest.
    await metered_grant(world, alice)
    late = ("r-1", "r-3")
    for i in range(5):
        rid = f"r-{i}"
        view = await run(world, alice, rid, ref="q-late" if rid in late else "q-zero")
        assert view["state"] == ("dispatching" if rid in late else "settled"), rid
    assert [r[0] for r in world.store.db.execute(
        "SELECT request_id FROM metered_requests WHERE service_id = ? "
        "ORDER BY created_at, account_id, request_id", (SVC,))] == [f"r-{i}" for i in range(5)]
    reviewed: list[str] = []
    original = BalanceMetered._review_one

    async def recording(self, row, service):
        reviewed.append(row["request_id"])
        return await original(self, row, service)

    monkeypatch.setattr(BalanceMetered, "_review_one", recording)

    for rid in late:
        world.service.report_usage(row_of(world, alice, rid)["dispatch_id"], PARTIAL, "failed")
    assert (await world.metered.reconcile())["resolved"] == 2
    assert all(row_of(world, alice, rid)["state"] == "settled" for rid in late)
    ledger = snapshot_balance(world.store)
    close_world(world)
    open_world(world)
    assert await world.metered.reconcile() == {"examined": 0, "resolved": 0, "unresolved": 0}
    assert not reviewed
    assert world.service.evidence_notices() == []      # a delayed final is no notice
    assert snapshot_balance(world.store) == ledger
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert_consistent(world)


@pytest.mark.parametrize("busy", [OTHER_SVC, SVC])
async def test_named_audits_reach_quiet_and_busy_services_amid_sustained_settlements(
        world, busy):
    """New settlements keep arriving and restarts interleave. A named audit
    still records the quiet service's amendment, and later the busy one's;
    the busy service's open incident then closes its gate (new work is
    refused and records nothing). Receipts, Auth records and source
    evidence never change."""
    alice = world.alice
    limit = 2
    quiet = SVC if busy == OTHER_SVC else OTHER_SVC
    await metered_grant(world, alice, service=OTHER_SVC)

    def settle(sid, request_id, ref="q-zero"):
        if sid == SVC:
            return run(world, alice, request_id, ref=ref)
        return run(world, alice, request_id, quote="quote-other")

    def store_of(sid):
        return world.service if sid == SVC else world.other_service

    assert (await settle(busy, "busy-amended", ref="q-partial"))["state"] == "settled"
    for i in range(2):
        assert (await settle(busy, f"busy-{i}"))["state"] == "settled"
    for i in range(3):
        assert (await settle(quiet, f"quiet-{i}"))["state"] == "settled"
    amended = {rid: row_of(world, alice, rid) for rid in ("busy-amended", "quiet-1")}
    store_of(quiet).amend_usage(amended["quiet-1"]["dispatch_id"], 3, "succeeded")
    receipts = {rid: await verb(world, "metered_receipt", alice, rid) for rid in amended}
    authorized = {rid: tuple(auth_row(world, alice, rid)) for rid in amended}
    quiet_evidence = snapshot_service(store_of(quiet))
    arrivals = calls = 0

    async def review_call(rid, gated=False):
        nonlocal arrivals, calls
        for _ in range(limit):
            if gated:
                # The busy service's open incident closes its gate: new work
                # is refused and records nothing.
                new_rid = f"new-{arrivals}"
                assert (await run_error(world, alice, new_rid, **(
                    {"ref": "q-zero"} if busy == SVC else {"quote": "quote-other"}
                ))).code == "service_gated"
                assert world.store.db.execute(
                    "SELECT 1 FROM metered_requests WHERE account_id = ? AND request_id = ?",
                    (alice.account_id, new_rid)).fetchone() is None
            else:
                assert (await settle(busy, f"new-{arrivals}"))["state"] == "settled"
            arrivals += 1
        calls += 1
        if calls % 2:
            close_world(world)
            open_world(world)
        before = len(list_incidents(world.store, CORRECTOR, state=None))
        result = await _ReviewReads(world).review(amended[rid]["dispatch_id"])
        assert result["flagged"] == 1
        assert len(list_incidents(world.store, CORRECTOR, state=None)) == before + int(not gated)

    def incidents(request_id):
        return [i for i in list_incidents(world.store, CORRECTOR, state=None)
                if i["request_id"] == request_id]

    await review_call("quiet-1")
    assert len(incidents("quiet-1")) == 1

    dispatch_id = amended["busy-amended"]["dispatch_id"]
    store_of(busy).amend_usage(dispatch_id, 11, "succeeded")
    busy_execution = tuple(store_of(busy)._row(dispatch_id))
    await review_call("busy-amended")
    assert len(incidents("busy-amended")) == 1
    for _ in range(3):                           # no more changes: nothing new
        await review_call("busy-amended", gated=True)

    assert sorted((i["kind"], i["request_id"], i["actual_cost"])
                  for i in list_incidents(world.store, CORRECTOR, state=None)) == [
        ("additional_evidence", "busy-amended", 11), ("additional_evidence", "quiet-1", 3)]
    for rid, row in amended.items():
        assert tuple(row_of(world, alice, rid)) == tuple(row), rid
        again = await verb(world, "metered_receipt", alice, rid)
        assert {**again, "under_review": False} == receipts[rid], rid
        assert tuple(auth_row(world, alice, rid)) == authorized[rid], rid
    assert snapshot_service(store_of(quiet)) == quiet_evidence
    assert tuple(store_of(busy)._row(dispatch_id)) == busy_execution
    assert_consistent(world)


def open_world_without_services(w) -> None:
    """Reopen the world with a coordinator that serves nothing (reads only)."""
    try:
        open_world(w)
    except ConfigError:
        w.metered = BalanceMetered(w.store, w.cfg, authority=w.authority, services={})


# --------------------------------------------------------------------------
# Database work as settled history grows (VM steps, not wall-clock time)
# --------------------------------------------------------------------------

#: Settled history sizes compared: the larger is ten times the smaller.
SMALL, LARGE = 5, 50


class _Work:
    """Counts the SQLite virtual-machine progress callbacks on one
    connection while active (`set_progress_handler`, every instruction
    check): deterministic database work, proportional to rows visited,
    independent of timing."""

    def __init__(self, db):
        self.db, self.steps = db, 0

    def __enter__(self):
        def tick():
            self.steps += 1
            return 0
        self.db.set_progress_handler(tick, 1)
        return self

    def __exit__(self, *exc):
        self.db.set_progress_handler(None, 1)


def _bounded(small: float, large: float) -> bool:
    """`large` (at ten times the settled history) is the work of `small`,
    up to a fixed allowance: any per-record scan would add at least the
    added history."""
    return large <= small * 1.25 + 2 * (LARGE - SMALL) // 3


async def _grow(w, who, prefix, n, *, quote="quote-basic", ref="q-zero") -> None:
    for i in range(n):
        assert (await run(w, who, f"{prefix}-{i}", quote=quote, ref=ref))["state"] == "settled"


async def test_submission_and_registration_work_is_bounded_as_settled_history_grows(world):
    """A new submission (record, reserve, hold, claim, dispatch, settle,
    finalize) and a coordinator's registration do the same database work
    with ten times the settled history of the same service."""
    alice = world.alice
    measured = []
    for size, grow in ((SMALL, SMALL), (LARGE, LARGE - SMALL)):
        await _grow(world, alice, f"h{size}", grow)
        with _Work(world.store.db) as submit:
            assert (await run(world, alice, f"probe-{size}"))["state"] == "settled"
        with _Work(world.store.db) as register:
            BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: world.service, OTHER_SVC: world.other_service})
        measured.append((submit.steps, register.steps))
    (small_submit, small_register), (large_submit, large_register) = measured
    assert _bounded(small_submit, large_submit), measured
    assert _bounded(small_register, large_register), measured
    assert_consistent(world)


@pytest.mark.parametrize("history", ["same_service", "sparse_mixed"])
async def test_a_named_review_is_bounded_as_settled_history_grows(world, history):
    """`review_evidence(dispatch_id)` does the same database work with ten times
    the settled history: of the reviewed service itself (`same_service`),
    or of another service, among which the reviewed one's few records are
    sparse (`sparse_mixed`, a coordinator serving only the reviewed
    service). Each call still reviews one record."""
    alice = world.alice
    if history == "sparse_mixed":
        await metered_grant(world, alice, service=OTHER_SVC)
        await _grow(world, alice, "mine", 2 * _OWNED_SCAN)
        reviewer = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                  services={SVC: world.service})
    else:
        reviewer = world.metered
    measured = []
    for size, grow in ((SMALL, SMALL), (LARGE, LARGE - SMALL)):
        if history == "sparse_mixed":
            await _grow(world, alice, f"o{size}", grow, quote="quote-other", ref="q-partial")
        else:
            await _grow(world, alice, f"h{size}", grow)
        rid = "mine-0" if history == "sparse_mixed" else f"h{size}-0"
        dispatch = row_of(world, alice, rid)["dispatch_id"]
        await reviewer.review_evidence(dispatch)
        with _Work(world.store.db) as review:
            summary = await reviewer.review_evidence(dispatch)
        assert (summary["examined"], summary["blocked"]) == (1, 0)
        measured.append(review.steps)
    assert _bounded(*measured), measured


async def test_manual_review_of_a_named_receipt_is_indexed(world):
    per_record = []
    for size, grow in ((SMALL, SMALL), (LARGE, LARGE - SMALL)):
        await _grow(world, world.alice, f"h{size}", grow)
        ids = [r[0] for r in world.store.db.execute("SELECT dispatch_id FROM metered_requests")]
        assert len(ids) == size
        reviewer = _svc_reviewer(world)
        with _Work(world.store.db) as audit:
            for dispatch in ids:
                assert (await reviewer.review_evidence(dispatch))["consistent"] == 1
        per_record.append(audit.steps / size)
    assert _bounded(*per_record), per_record


async def test_a_limit_one_recovery_is_bounded_as_settled_history_grows(world):
    """`reconcile(limit=1)` reads the one unresolved record (a dispatch
    awaiting its usage) with the same database work whatever the settled
    history: the recovery selection and its rotation end are indexed seeks
    over unresolved records only, never a walk of settled ones."""
    alice = world.alice
    assert (await run(world, alice, "m-wait", ref="q-late"))["state"] == "dispatching"
    measured = []
    for size, grow in ((SMALL, SMALL), (LARGE, LARGE - SMALL)):
        await _grow(world, alice, f"h{size}", grow)
        await world.metered.reconcile(limit=1)
        with _Work(world.store.db) as work:
            summary = await world.metered.reconcile(limit=1)
        assert summary == {"examined": 1, "resolved": 0, "unresolved": 1}
        measured.append(work.steps)
    assert _bounded(*measured), measured


@pytest.mark.parametrize("restarts", [False, True])
async def test_shared_recovery_revisits_a_waiting_dispatch_despite_sustained_arrivals(
        world, restarts):
    """limit=1. A dispatch awaits its usage and is read (unresolved). Its
    usage then arrives, while a new interrupted request is added before
    every later pass. The shared recovery reads in rotations with a fixed
    end (kept durably), so the waiting dispatch is revisited in the next
    rotation and settles at once, instead of the cursor moving forward to
    the newest record forever; with or without restarts between passes."""
    alice = world.alice
    assert (await run(world, alice, "m-wait", ref="q-late"))["state"] == "dispatching"
    assert await world.metered.reconcile(limit=1) == {
        "examined": 1, "resolved": 0, "unresolved": 1}
    world.service.report_usage(row_of(world, alice, "m-wait")["dispatch_id"], PARTIAL,
                               "succeeded")
    for i in range(6):
        world.authority.faults["metered_reserve"] = ["down"]
        assert (await run(world, alice, f"n-{i}", ref="q-zero"))["state"] == "reserving"
        if restarts:
            close_world(world)
            open_world(world)
        assert (await world.metered.reconcile(limit=1))["examined"] == 1
        if row_of(world, alice, "m-wait")["state"] == "settled":
            break
    assert i <= 1, i                                    # the next rotation, not never
    row = row_of(world, alice, "m-wait")
    assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
        "usage_evidence", PARTIAL, 1)
    await world.metered.reconcile()
    assert all(row_of(world, alice, f"n-{j}")["state"] == "settled" for j in range(i + 1))
    assert_consistent(world)


def _reopen_unclaimed(w) -> BalanceMetered:
    """Close the world and reopen its Balance store as a build without
    ownership records left it (every id unclaimed), with a coordinator
    that serves nothing (so nothing is claimed)."""
    close_world(w)
    drop_service_owners(w)
    w.store = BalanceStore(w.db_path)
    w.metered = BalanceMetered(w.store, w.cfg, authority=w.authority, services={})
    assert service_owners(w) == {}
    return w.metered


@pytest.mark.parametrize("history", ["finalized", "awaiting_finalization"])
async def test_finalizing_an_unclaimed_ids_settlement_is_bounded_as_its_history_grows(
        world, history):
    """A dispatch settled on its recorded dispatcher's evidence, with
    dispatcher provenance, while Auth's reply was lost, under an id that
    is then unclaimed (a store from a build without ownership records),
    with compatible history: ten times more settled work of the same id,
    dispatched by the same store, already finalized (`finalized`) or itself
    awaiting finalization after the same outage (`awaiting_finalization`).

    The check at the authorization boundary, and the finalization it
    guards, do the same database work whatever the id's history (the
    conflict check is never a scan of it, so recovering N such settlements
    is never quadratic). The settlement is still reported to Auth exactly
    once, with no posting, operation or audit event; recovery then
    finalizes every other pending settlement once, and later passes ask
    nothing."""
    alice = world.alice
    measured = []
    for size, grow in ((SMALL, SMALL), (LARGE, LARGE - SMALL)):
        if history == "awaiting_finalization":
            world.authority.faults["metered_settle"] = ["lost"] * grow
        await _grow(world, alice, f"h{size}", grow)
        world.authority.faults["metered_settle"] = ["lost"]
        assert (await run(world, alice, f"probe-{size}"))["state"] == "settled"
        assert world.authority.faults["metered_settle"] == []
        probe = row_of(world, alice, f"probe-{size}")
        assert (probe["auth_finalized"], probe["dispatcher_settled"]) == (0, 1)

        idle = _reopen_unclaimed(world)
        row = row_of(world, alice, f"probe-{size}")
        ledger = (count(world.store, "operations"), count(world.store, "postings"),
                  count(world.store, "audit_outbox"))
        world.authority.calls.clear()
        with _Work(world.store.db) as check:
            assert idle._finalizable_in(world.store.db, row)
        with _Work(world.store.db) as finalize:
            assert await idle._finalize(row) is True
        assert world.authority.calls == ["metered_settle"]          # once
        assert row_of(world, alice, f"probe-{size}")["auth_finalized"] == 1
        assert auth_row(world, alice, f"probe-{size}")["state"] == "settled"
        assert await idle._finalize(row_of(world, alice, f"probe-{size}")) is False
        assert world.authority.calls == ["metered_settle"]          # never again
        assert (count(world.store, "operations"), count(world.store, "postings"),
                count(world.store, "audit_outbox")) == ledger
        measured.append((check.steps, finalize.steps))
        world.store.close()
        open_world(world)                     # compatible history: claimed again
    (small_check, small_finalize), (large_check, large_finalize) = measured
    assert _bounded(small_check, large_check), measured
    assert _bounded(small_finalize, large_finalize), measured

    # Recovery after the outage: every pending settlement once, then nothing.
    idle = _reopen_unclaimed(world)
    pending = world.store.db.execute(
        "SELECT COUNT(*) FROM metered_requests WHERE state = 'settled' "
        "AND auth_finalized = 0").fetchone()[0]
    assert pending == (LARGE if history == "awaiting_finalization" else 0)
    ledger = (count(world.store, "operations"), count(world.store, "postings"),
              count(world.store, "audit_outbox"))
    world.authority.calls.clear()
    assert await idle.reconcile() == {"examined": pending, "resolved": pending,
                                      "unresolved": 0}
    assert world.authority.calls == ["metered_settle"] * pending
    world.authority.calls.clear()
    assert (await idle.reconcile())["examined"] == 0
    assert world.authority.calls == []
    assert world.store.db.execute(
        "SELECT COUNT(*) FROM metered_requests WHERE auth_finalized = 0").fetchone()[0] == 0
    assert (count(world.store, "operations"), count(world.store, "postings"),
            count(world.store, "audit_outbox")) == ledger
    assert_consistent(world)


#: The history-conflict indicator (metered_schema), as a build without it
#: left the store.
_HISTORY_INDICATOR_TRIGGERS = (
    "metered_requests_unattributed_on_dispatch", "metered_requests_history_on_settle",
    "metered_dispatch_owners_history", "metered_history_marks_no_update",
    "metered_history_marks_no_delete", "metered_unattributed_dispatches_no_update",
)


def drop_history_indicator(conn) -> None:
    for name in _HISTORY_INDICATOR_TRIGGERS:
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")
    conn.execute("DROP TABLE IF EXISTS metered_history_marks")
    conn.execute("DROP TABLE IF EXISTS metered_unattributed_dispatches")


def _history_refuses(db, service_id: str, store: str) -> bool:
    """The reference: the ownership policy of a claim (`_claim_owners`) for
    work that may have run, read from the id's WHOLE history (a scan).
    True if any record
    not cancelled or denied was dispatched to another or an unidentified
    store, has a dispatcher row with pre-dispatch provenance or without
    dispatcher provenance at settlement, or has no dispatcher row though
    it left the pre-dispatch states (unless settled at zero before any
    dispatch, with its provenance)."""
    pre = BalanceMetered._PRE_DISPATCH
    marks = ",".join("?" for _ in pre)
    return db.execute(
        "SELECT 1 FROM metered_requests r LEFT JOIN metered_dispatch_owners o "
        "ON o.account_id = r.account_id AND o.request_id = r.request_id "
        "WHERE r.service_id = ? AND r.state NOT IN ('cancelled', 'denied') AND ("
        "(o.request_id IS NOT NULL AND (o.owner_id IS NOT ? OR r.predispatch_settled = 1 "
        "OR (r.state = 'settled' AND r.dispatcher_settled IS NOT 1))) "
        f"OR (o.request_id IS NULL AND r.state NOT IN ({marks}) AND NOT ("
        "r.predispatch_settled = 1 AND r.state = 'settled' AND r.dispatched_to IS NULL "
        "AND r.dispatcher_settled = 0 AND r.settlement_basis = 'not_dispatched' "
        "AND r.charged_amount = 0)))",
        (service_id, store, *pre),
    ).fetchone() is not None


@pytest.mark.parametrize("history", [
    "compatible", "absent_dispatching", "unknown_dispatching", "another_dispatching",
    "attributed_dispatching", "gated", "late_dispatcher", "absent_settled",
])
async def test_the_bounded_conflict_check_agrees_with_the_whole_history(world, history):
    """The conflict check at the authorization boundary of an unclaimed id
    reads the database's indicator instead of the id's history. It must
    give the policy's answer for every kind of history, for the id's own
    dispatcher and for any other store, both as maintained in the writers'
    own transactions and as rebuilt on the upgrade of a store without it:

    * `compatible`: work dispatched to and settled by the world's store;
    * `absent_dispatching`, `unknown_dispatching`, `another_dispatching`:
      unresolved work dispatched with no dispatcher recorded, an unknown
      one (NULL), or another store (refuses the world's store);
    * `attributed_dispatching`: unresolved work whose dispatcher, the
      world's store, is recorded after its transition, while it is still
      dispatching (as this build records it): never a conflict for it;
    * `gated`: settled at zero before any dispatch, with its provenance;
    * `late_dispatcher`: that record given a dispatcher after settlement
      by a writer without the guard (refuses every store);
    * `absent_settled`: settled work whose dispatcher rows an earlier build
      never wrote (refuses every store)."""
    alice, bob = world.alice, world.bob
    owner = world.service.recovery_owner()
    other = "another-store"
    live = True
    if history in ("gated", "late_dispatcher"):
        await metered_grant(world, alice)
        gated = await _settle_gated_before_dispatch(world, alice, "m-gated")
        if history == "late_dispatcher":
            with transaction(world.store.db) as conn:
                conn.execute("DROP TRIGGER metered_dispatch_owners_only_while_dispatching")
                conn.execute(
                    "INSERT INTO metered_dispatch_owners (account_id, request_id, "
                    "dispatch_id, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                    (alice.account_id, "m-gated", gated["dispatch_id"], owner, utc_now()))
    else:
        assert (await run(world, alice, "m-1"))["state"] == "settled"
    if history.endswith("_dispatching"):
        await metered_grant(world, bob)

        async def crash(row):
            raise RuntimeError("synthetic: the coordinator died right after the claim")
        world.metered._begin_dispatch = crash
        with pytest.raises(RuntimeError):
            await run(world, bob, "b-1")
        del world.metered._begin_dispatch
        b1 = row_of(world, bob, "b-1")
        with transaction(world.store.db) as conn:           # another writer's dispatch
            if history == "attributed_dispatching":
                # As this build dispatches: the transition names the store,
                # and the database records it in that same statement.
                conn.execute("UPDATE metered_requests SET state = 'dispatching', "
                             "dispatched_to = ?, updated_at = ? WHERE account_id = ? "
                             "AND request_id = ? AND state = 'claimed'",
                             (owner, utc_now(), bob.account_id, "b-1"))
            else:
                as_earlier_build(conn)                       # an earlier build's dispatch
                conn.execute("UPDATE metered_requests SET state = 'dispatching', "
                             "updated_at = ? WHERE account_id = ? AND request_id = ? "
                             "AND state = 'claimed'", (utc_now(), bob.account_id, "b-1"))
            if history in ("unknown_dispatching", "another_dispatching"):
                dispatcher = {"unknown_dispatching": None, "another_dispatching": other}[history]
                conn.execute("INSERT INTO metered_dispatch_owners (account_id, request_id, "
                             "dispatch_id, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                             (bob.account_id, "b-1", b1["dispatch_id"], dispatcher,
                              utc_now()))
    if history == "absent_settled":
        close_world(world)
        forget_dispatchers(world, reopen=False)
        world.store = BalanceStore(world.db_path)            # the upgrade's backfill
        live = False

    expected = {
        "compatible": (False, True), "absent_dispatching": (True, True),
        "unknown_dispatching": (True, True), "another_dispatching": (True, True),
        "attributed_dispatching": (False, True), "gated": (False, True),
        "late_dispatcher": (True, True), "absent_settled": (True, True),
    }[history]
    checker = BalanceMetered(world.store, world.cfg, authority=world.authority, services={})

    def answers():
        db = world.store.db
        found = tuple(checker._unclaimed_conflict_in(db, SVC, store) for store in (owner, other))
        assert found == tuple(_history_refuses(db, SVC, store) for store in (owner, other))
        return found

    if live:
        assert answers() == expected                        # kept by the writers
    world.store.close()
    world.service.close()
    world.other_service.close()
    drop_service_owners(world)
    raw = sqlite3.connect(world.db_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            drop_history_indicator(conn)                    # a store without it
    finally:
        raw.close()
    world.store = BalanceStore(world.db_path)               # the upgrade's backfill
    checker = BalanceMetered(world.store, world.cfg, authority=world.authority, services={})
    world.metered = checker
    assert service_owners(world) == {}
    assert answers() == expected
    world.store.close()
    world.store = BalanceStore(world.db_path)               # reopened: kept as it is
    checker = BalanceMetered(world.store, world.cfg, authority=world.authority, services={})
    world.metered = checker
    assert answers() == expected


@pytest.mark.parametrize("history", ["conflicting", "compatible"])
async def test_persisted_overrun_waits_for_a_registered_owner_even_with_compatible_history(
        world, history):
    """`m-1` ran on the world's store (its dispatcher, recorded with the
    transition) and overran; its verified evidence was persisted but the
    capture failed, so it is still dispatching with the hold open. The id
    is then unclaimed (a store from a build without ownership records), and
    (`conflicting`) another store dispatched `b-1` under it, a history that
    refuses every registration and Auth finalization. A coordinator that
    serves nothing reconciles. Neither history authorizes a capture until
    the owner has actually registered, including across restart."""
    alice, bob = world.alice, world.bob
    if history == "conflicting":
        # b-1 is authorized while the gate is still open (m-1's overrun
        # below closes it to new work); it is dispatched after that.
        await metered_grant(world, bob)

        async def crash(row):
            raise RuntimeError("synthetic: the coordinator died right after the claim")
        world.metered._begin_dispatch = crash
        with pytest.raises(RuntimeError):
            await run(world, bob, "b-1")
        del world.metered._begin_dispatch
        b1 = row_of(world, bob, "b-1")
        assert b1["state"] == "claimed"
    fail_captures(world, "store_refusal")
    assert (await run(world, alice, "m-1", ref="q-over"))["state"] == "dispatching"
    [inc] = list_incidents(world.store, CORRECTOR)
    assert (inc["kind"], inc["charged_amount"]) == ("overrun", None)
    m1 = row_of(world, alice, "m-1")
    if history == "conflicting":
        with transaction(world.store.db) as conn:           # an earlier build's dispatch
            as_earlier_build(conn)
            conn.execute("UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
                         "WHERE account_id = ? AND request_id = ? AND state = 'claimed'",
                         (utc_now(), bob.account_id, "b-1"))
            conn.execute("INSERT INTO metered_dispatch_owners (account_id, request_id, "
                         "dispatch_id, owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                         (bob.account_id, "b-1", b1["dispatch_id"], "another-store",
                          utc_now()))
    for attempt in range(2):
        idle = _reopen_unclaimed(world)
        ledger = (count(world.store, "operations"), count(world.store, "postings"),
                  count(world.store, "audit_outbox"), bal(world, "wallet-a"))
        await idle.reconcile()
        await idle._drive(alice.account_id, "m-1", recovery=True)
        assert tuple(row_of(world, alice, "m-1")) == tuple(m1)
        assert (count(world.store, "operations"), count(world.store, "postings"),
                count(world.store, "audit_outbox"), bal(world, "wallet-a")) == ledger
        assert world.store.db.execute(
            "SELECT status FROM holds WHERE hold_id = ?", (m1["hold_id"],)
        ).fetchone()["status"] == "open"
        [still] = list_incidents(world.store, CORRECTOR)
        assert (still["incident_id"], still["charged_amount"]) == (inc["incident_id"], None)
        assert auth_row(world, alice, "m-1")["state"] == "claimed"

    if history == "compatible":
        owner_meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                     services={SVC: world.service})
        # The owner alone is insufficient while its evidence store is closed.
        await owner_meter.reconcile()
        assert ops(world, "capture") == 0
        assert tuple(row_of(world, alice, "m-1")) == tuple(m1)

        # Reopen the original durable source, as a running owner would.
        world.service = SyntheticMeteringService(
            world.svc_path, service_id=SVC,
            quotes=world.service.quotes, catalog=world.service.catalog,
        )
        owner_meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                                     services={SVC: world.service})
        await owner_meter.reconcile()
        await owner_meter.reconcile()
        assert ops(world, "capture") == 1
        assert row_of(world, alice, "m-1")["charged_amount"] == MAX


class _EarlierCandidate(BalanceMetered):
    """A coordinator of the candidate before this one, on this build's
    schema: its settlement from persisted evidence did not revalidate an
    unclaimed id's history in the settling transaction (everything else as
    this build). It names the dispatcher and supplies its provenance."""

    def _reviewable_dispatch_in(self, conn, row):
        return True


@pytest.mark.parametrize("history", ["conflicting", "compatible"])
async def test_a_running_earlier_candidate_never_settles_an_unclaimed_ids_conflicting_dispatch(
        world, history):
    """`m-1` ran on the world's store (its recorded dispatcher) and overran;
    its verified evidence was persisted but the capture failed, so it is
    still dispatching with the hold open. The id is then unclaimed. A
    coordinator of the earlier candidate is already running when
    (`conflicting`) another store's dispatch of `b-1` is recorded under the
    same id: a history that refuses every registration of the id. That
    coordinator's settlement from the persisted evidence is refused by the
    database in the settling transaction, whatever it checked: nothing is
    captured, released, finalized or recorded, by its reconcile or a direct
    drive, before and after a restart. The hold, evidence and incident stay
    for an owner decision even with compatible history."""
    alice, bob = world.alice, world.bob
    if history == "conflicting":
        await metered_grant(world, bob)

        async def crash(row):
            raise RuntimeError("synthetic: the coordinator died right after the claim")
        world.metered._begin_dispatch = crash
        with pytest.raises(RuntimeError):
            await run(world, bob, "b-1")
        del world.metered._begin_dispatch
        assert row_of(world, bob, "b-1")["state"] == "claimed"
    fail_captures(world, "store_refusal")
    assert (await run(world, alice, "m-1", ref="q-over"))["state"] == "dispatching"
    [inc] = list_incidents(world.store, CORRECTOR)
    assert (inc["kind"], inc["charged_amount"]) == ("overrun", None)
    m1 = row_of(world, alice, "m-1")
    owner = world.service.recovery_owner()
    assert dispatcher_of(world, alice, "m-1") == (True, owner)

    for attempt in range(2):
        _reopen_unclaimed(world)                 # the second time, a restart
        running = _EarlierCandidate(world.store, world.cfg, authority=world.authority,
                                    services={})
        if history == "conflicting" and attempt == 0:
            # Another store's dispatch, recorded while it runs (as any
            # writer of this build records one: the transition names it).
            with transaction(world.store.db) as conn:
                conn.execute("UPDATE metered_requests SET state = 'dispatching', "
                             "dispatched_to = ?, updated_at = ? WHERE account_id = ? "
                             "AND request_id = ? AND state = 'claimed'",
                             ("another-store", utc_now(), bob.account_id, "b-1"))
            assert dispatcher_of(world, bob, "b-1") == (True, "another-store")
        assert running._unclaimed_conflict_in(world.store.db, SVC, owner) == (history == "conflicting")
        ledger = (count(world.store, "operations"), count(world.store, "postings"),
                  count(world.store, "audit_outbox"), bal(world, "wallet-a"))
        assert (await running.reconcile())["resolved"] == 0
        with pytest.raises(sqlite3.DatabaseError, match="unclaimed service"):
            await running._drive(alice.account_id, "m-1", recovery=True)
        assert tuple(row_of(world, alice, "m-1")) == tuple(m1)
        assert (count(world.store, "operations"), count(world.store, "postings"),
                count(world.store, "audit_outbox"), bal(world, "wallet-a")) == ledger
        assert world.store.db.execute(
            "SELECT status FROM holds WHERE hold_id = ?", (m1["hold_id"],)
        ).fetchone()["status"] == "open"
        [still] = list_incidents(world.store, CORRECTOR)
        assert (still["incident_id"], still["charged_amount"]) == (inc["incident_id"], None)
        assert auth_row(world, alice, "m-1")["state"] == "claimed"


#: Records read per review call with limit=1 (see BalanceMetered).
_OWNED_SCAN = 4


@pytest.mark.parametrize("identity", ["absent", "unknown"])
async def test_no_provenance_can_be_written_for_an_unresolved_unverifiable_dispatch(
        world, identity):
    """An earlier build dispatched the request and recorded no dispatcher
    (`absent`) or an unknown one (`unknown`); it is still unresolved. Like
    a settled one, it can never be given pre-dispatch provenance by a
    direct write (only a record still `claimed`, which no dispatch has
    left, can have it, and that record is then never dispatched), across
    restarts. It stays held, unchanged, for an owner decision."""
    alice = world.alice
    world.service.faults["dispatch"] = ["telemetry_delayed"]
    assert (await run(world, alice, "m-1"))["state"] == "dispatching"
    row = row_of(world, alice, "m-1")
    close_world(world)
    forget_dispatchers(world, unidentified=(
        ((alice, "m-1"),) if identity == "unknown" else ()))
    pending = tuple(row_of(world, alice, "m-1"))
    ledger = snapshot_balance(world.store)
    for _ in range(2):
        with pytest.raises(sqlite3.DatabaseError, match="only by a claimed -> settled"):
            with transaction(world.store.db) as conn:
                set_provenance(conn, alice, "m-1")
        assert not predispatch_provenance(world, alice, "m-1")
        assert (await world.metered.reconcile())["unresolved"] == 1
        close_world(world)
        open_world(world)
    assert tuple(row_of(world, alice, "m-1")) == pending
    assert snapshot_balance(world.store) == ledger
    assert bal(world, "wallet-a")[1] == MAX
    assert_consistent(world)


# --------------------------------------------------------------------------
# Schema migration and the shared intent
# --------------------------------------------------------------------------


@pytest.mark.parametrize("table", ["metered_service_owners", "metered_review_blocks"])
def test_metered_records_refuse_a_row_below_rowid_1_under_their_own_guard(tmp_path, table):
    """Ownership and indicator records refuse a row stored below rowid 1
    (which every ordinary insert's NEW.rowid, -1, would collide with),
    from any writer, with nothing stored. The guard has a metered name:
    `*_rowid_positive` are the external guards, which a refused open of an
    earlier version 7 database must leave absent."""
    store = BalanceStore(tmp_path / "balance.db")
    try:
        names = {r[0] for r in store.db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'")}
        assert f"{table}_rowid_from_1" in names
        assert f"{table}_rowid_positive" not in names
        columns = [r[1] for r in store.db.execute(f"PRAGMA table_info({table})")]
        with pytest.raises(sqlite3.DatabaseError, match="rowids start from 1"):
            with transaction(store.db) as conn:
                conn.execute(f"INSERT INTO {table} (rowid, {', '.join(columns)}) "
                             f"VALUES (-1, {', '.join('?' for _ in columns)})",
                             tuple(f"x-{c}" for c in columns))
        assert store.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
    finally:
        store.close()


def test_metered_tables_and_funds_survive_current_restart(tmp_path):
    path = tmp_path / "balance.db"
    store = BalanceStore(path)
    store.define_asset(ADMIN, ASSET)
    store.open_account(ADMIN, "wallet-x", asset_code=ASSET, owner_ref="someone")
    store.issue(FUNDER, "fund-x", asset_code=ASSET, amount=UNIT,
                to_account_id="wallet-x", funding_ref="funding-x")
    before = [tuple(r) for r in store.db.execute("SELECT * FROM operations ORDER BY seq")]
    store.close()

    reopened = BalanceStore(path)
    try:
        assert reopened.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 7
        for table in ("metered_quotes", "metered_requests", "metered_incidents"):
            assert reopened.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        assert [tuple(r) for r in reopened.db.execute(
            "SELECT * FROM operations ORDER BY seq")] == before
        assert reopened.get_balance(SYSTEM, "wallet-x")["posted"] == UNIT
        assert reopened.verify()["ok"] is True
    finally:
        reopened.close()
    BalanceStore.open_read_only(path).close()


async def test_non_gateway_owner_prefix_does_not_require_a_ledger_pin(world, monkeypatch):
    close_world(world)
    drop_service_owners(world)
    # The store's own local identity carries the prefix (what registration
    # verifies), so `recovery_owner` names it too.
    opened = SyntheticMeteringService.__init__

    def init(service, *args, **kwargs):
        opened(service, *args, **kwargs)
        if service.service_id == SVC:
            service.store_id = "gws_runner"

    monkeypatch.setattr(SyntheticMeteringService, "__init__", init)
    open_world(world)
    assert world.service.recovery_owner() == "gws_runner"
    assert service_owners(world)[SVC] == "gws_runner"
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    close_world(world)
    open_world(world)
    assert (await world.metered.reconcile(limit=1))["resolved"] == 1
    assert (await world.metered.review_evidence(row_of(world, world.alice, "m-1")["dispatch_id"]))["consistent"] == 1
    assert ops(world, "capture") == 1


def test_retired_objects_are_not_created_and_existing_baseline_stays_protected(tmp_path):
    path = tmp_path / "balance.db"
    store = BalanceStore(path)
    try:
        names = {r[0] for r in store.db.execute("SELECT name FROM sqlite_master")}
        assert not {"metered_reconcile_cursor", "metered_ownership_baseline",
                    "ix_metered_requests_finalizing_service"} & names
        with transaction(store.db) as conn:
            conn.execute("CREATE TABLE metered_ownership_baseline "
                         "(singleton INTEGER PRIMARY KEY, last_rowid INTEGER NOT NULL)")
            conn.execute("INSERT INTO metered_ownership_baseline VALUES (1, 17)")
    finally:
        store.close()
    for _ in range(2):
        reopened = BalanceStore(path)
        try:
            assert reopened.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
            for sql in ("UPDATE metered_ownership_baseline SET last_rowid=0",
                        "DELETE FROM metered_ownership_baseline",
                        "INSERT OR REPLACE INTO metered_ownership_baseline VALUES (1, 0)"):
                with pytest.raises(sqlite3.IntegrityError):
                    reopened.db.execute(sql)
            assert list(map(tuple, reopened.db.execute(
                "SELECT singleton, last_rowid FROM metered_ownership_baseline"))) == [(1, 17)]
        finally:
            reopened.close()


async def test_missing_admission_key_is_refused_before_any_hold_changes(world):
    world.authority.faults["metered_claim"] = ["lost"]
    assert (await run(world, world.alice, "pending"))["state"] == "held"
    db = world.store.db
    with transaction(db) as conn:
        guards = conn.execute(
            "SELECT type, name FROM sqlite_master WHERE type IN ('trigger', 'index') "
            "AND sql LIKE '%admission_key%'"
        ).fetchall()
        for kind, name in guards:
            conn.execute(f'DROP {kind} "{name}"')
        conn.execute("ALTER TABLE metered_requests DROP COLUMN admission_key")
    before = list(db.iterdump())
    for opener in (BalanceStore, BalanceStore.open_read_only):
        with pytest.raises(SchemaError, match="unsupported metered request"):
            opener(world.db_path)
    assert list(db.iterdump()) == before
    assert bal(world, world.alice.wallet)[1] == MAX


def test_metered_digest_binds_every_field_and_differs_from_purchases():
    intent = {
        "account_id": "acct-1", "execution_id": "exec-1", "request_id": "r-1",
        "payer_account_id": "wallet-a", "service_id": SVC, "quote_id": "quote-1",
        "request_ref": "q-1", "asset_code": ASSET, "max_amount": 5,
        "beneficiary_account_id": "svc-revenue",
    }
    digest = metered_digest(intent)
    assert metered_digest(dict(intent)) == digest
    for key, value in (("account_id", "acct-2"), ("execution_id", "exec-2"),
                       ("request_id", "r-2"), ("payer_account_id", "wallet-c"),
                       ("service_id", OTHER_SVC), ("quote_id", "quote-2"),
                       ("request_ref", "q-2"), ("asset_code", OTHER_ASSET),
                       ("max_amount", 6), ("beneficiary_account_id", "other-revenue")):
        assert metered_digest({**intent, key: value}) != digest, key
    for bad in ({"max_amount": 5.0}, {"max_amount": True}, {"max_amount": 0}, {"extra": 1},
                {"beneficiary_account_id": "wallet-a"}, {"service_id": "Bad Svc"}):
        with pytest.raises(ValueError):
            metered_digest({**intent, **bad})
    purchase = {k: v for k, v in intent.items() if k not in ("quote_id", "max_amount")}
    assert purchase_digest({**purchase, "offer_id": "quote-1", "amount": 5}) != digest
    assert dispatch_id(intent).startswith("dsp_")
    assert dispatch_id(intent) != dispatch_id({**intent, "request_ref": "q-2"})

    d = {"dispatch_id": dispatch_id(intent), "service_id": SVC, "quote_id": "quote-1",
         "request_ref": "q-1", "asset_code": ASSET, "max_amount": 5,
         "beneficiary_account_id": "svc-revenue"}
    assert set(d) == set(DISPATCH_FIELDS)
    dd = dispatch_digest(d)
    for key in DISPATCH_FIELDS:
        changed = {**d, key: d[key] + 1 if key == "max_amount" else d[key] + "x"}
        assert dispatch_digest(changed) != dd, key
    with pytest.raises(InvalidMeteredIntent):
        dispatch_digest({**d, "extra": 1})

    good = {"statement_id": "use_1", "kind": "final", "actual_cost": 0,
            "action_outcome": "failed"}
    assert check_statements([good]) == [good]
    for bad in ([], [{**good, "kind": "amendment"}], [good, good],
                [good, {**good, "statement_id": "use_2"}],
                [{**good, "actual_cost": 1.0}], [{**good, "actual_cost": -1}],
                [{**good, "action_outcome": "ok"}], [{**good, "extra": 1}], None):
        with pytest.raises(InvalidMeteredIntent):
            check_statements(bad)


# --------------------------------------------------------------------------
# Real sockets (development config: plumbing, not isolation)
# --------------------------------------------------------------------------


async def test_metered_over_real_sockets_in_development(config, tmp_path):
    cfg = enable(config)  # every role is the current uid here
    auth = AuthService(cfg)
    auth_server = auth.build_server()
    await auth_server.start()
    store = BalanceStore(tmp_path / "balance" / "balance.db")
    service = SyntheticMeteringService(
        tmp_path / "svc" / "meter.db", service_id=SVC,
        quotes={"quote-basic": (ASSET, MAX, "svc-revenue")}, catalog=CATALOG,
    )
    server = None
    try:
        rpc = RpcClient(cfg.paths.auth_socket)
        account = (await rpc.call("create_account"))["account_id"]
        execution = (await rpc.call(
            "create_execution", account_id=account, resource_id=RESOURCE_ID,
        ))["execution_id"]
        token = (await rpc.call(
            "issue_token", capability=BALANCE_METERED_CAPABILITY, account_id=account,
            execution_id=execution, bound_ip=IP,
        ))["token"]
        await rpc.call("create_grant", capability=BALANCE_METERED_CAPABILITY,
                       account_id=account, asset_code=ASSET, service_id=SVC)
        store.define_asset(ADMIN, ASSET)
        store.open_account(ADMIN, "wallet-p", asset_code=ASSET, owner_ref=account)
        store.open_account(ADMIN, "svc-revenue", asset_code=ASSET, owner_ref=SVC, kind="system")
        define_quote(store, ADMIN, "quote-basic", service_id=SVC, asset_code=ASSET,
                     max_cost=MAX, beneficiary_account_id="svc-revenue")
        store.issue(FUNDER, "fund-p", asset_code=ASSET, amount=3 * UNIT,
                    to_account_id="wallet-p", funding_ref="funding-p")

        metered = BalanceMetered(store, cfg, services={SVC: service})  # real AuthClient
        socket_path = cfg.paths.run_dir / "balance-metered.sock"
        server = build_metered_server(metered, socket_path, caller_roles=(Role.DASH,))
        await server.start()
        client = RpcClient(socket_path)
        args = dict(token=token, source_ip=IP, request_id="s-1", from_account_id="wallet-p",
                    quote_id="quote-basic", request_ref="q-fail-cost")
        view = await client.call("metered_submit", **args)
        assert (view["state"], view["charged_amount"], view["action_outcome"]) == (
            "settled", FAIL_COST, "failed",
        )
        assert await client.call("metered_submit", **args) == view
        got = await client.call("metered_receipt", token=token, source_ip=IP, request_id="s-1")
        assert got["operation"]["amount"] == FAIL_COST
        with pytest.raises(RpcError) as excinfo:
            await client.call("purchase_submit", token=token, source_ip=IP)
        assert excinfo.value.code == "denied"
        assert set(METERED_VERBS) == {"metered_submit", "metered_status",
                                      "metered_cancel", "metered_receipt"}
        assert store.verify()["ok"] is True
        assert metered.verify_metered()["ok"] is True
    finally:
        if server is not None:
            await server.stop()
        store.close()
        service.close()
        await auth_server.stop()
        auth.store.db.close()


async def test_old_settlement_proof_alone_cannot_charge_a_claimed_service(world):
    class OldWriter(_EarlierCandidate):
        def _dispatcher_proof_in(self, conn, current):
            return {"dispatcher_settled": 1}

    stale = OldWriter(world.store, world.cfg, authority=world.authority, services={})
    restore = fail_captures(world, "store_refusal")
    assert (await run(world, world.alice, "m-1", ref="q-over"))["state"] == "dispatching"
    restore()
    before = snapshot_balance(world.store)
    with pytest.raises(sqlite3.DatabaseError, match="registered store"):
        await stale._drive(world.alice.account_id, "m-1", recovery=True)
    assert snapshot_balance(world.store) == before
    assert ops(world, "capture") == 0
    assert (await world.metered.reconcile())["resolved"] == 1
    assert ops(world, "capture") == 1
    assert row_of(world, world.alice, "m-1")["settled_by"] == world.service.recovery_owner()

async def test_three_executions_share_one_available_wallet(world):
    a = world.alice
    # Leave exactly two holds available for three different executions.
    world.store.transfer(TrustedCaller(a.account_id), "prepare", from_account_id=a.wallet,
                         to_account_id=world.bob.wallet, amount=10 * UNIT - 2 * MAX)
    tokens = [a.token]
    for _ in range(2):
        with transaction(world.auth.store.db) as db:
            execution = create_execution(db, account_id=a.account_id, resource_id=RESOURCE_ID)
        tokens.append(await issue(world.auth, world.cfg, a.account_id, execution, BALANCE_METERED_CAPABILITY))
    world.authority.faults["metered_claim"] = ["down", "down", "down"]
    views = await asyncio.gather(*(run(world, a, f"hold-{i}", token=token)
                                   for i, token in enumerate(tokens)), return_exceptions=True)
    held = [v for v in views if isinstance(v, dict) and v["state"] == "held"]
    assert len(held) == 2 and len({v["hold_id"] for v in held}) == 2
    assert sum((isinstance(v, RpcError) and v.code == "insufficient_funds") or
               (isinstance(v, dict) and v["state"] == "cancelled" and v["reason"] == "insufficient_funds")
               for v in views) == 1
    assert bal(world, a.wallet) == (2 * MAX, 2 * MAX, 0)
    assert not world.service.work_runs
    assert_consistent(world)


async def test_wallet_scope_is_immutable_and_does_not_cross_actions(world):
    db = world.auth.store.db
    for sql in ("UPDATE wallet_permissions SET service_id='new'",
                "DELETE FROM wallet_permissions",
                "INSERT OR REPLACE INTO wallet_permissions SELECT grant_id, account_id, "
                "capability, asset_code, 'new' FROM wallet_permissions"):
        with pytest.raises(sqlite3.IntegrityError):
            with transaction(db) as conn:
                conn.execute(sql)
    g = world.grant["grant_id"]
    assert world.auth.store.transfer_limits(g) is None
    assert world.auth.store.purchase_limits(g) is None
    scope = world.auth.store.metered_limits(g)
    assert scope["service_id"] == SVC and scope["asset_code"] == ASSET
    assert "max_total_subunits" not in scope and "remaining_subunits" not in scope
    assert (await run(world, world.alice, "ok"))["state"] == "settled"
    assert_consistent(world)


async def test_mixed_spending_shares_the_same_funds(world, tmp_path):
    from services.balance_service.purchases import define_offer
    from services.synthetic_service.fulfillment import SyntheticFulfillmentService

    a, store = world.alice, world.store
    dash = ctx(world.cfg, Role.DASH)
    store.transfer(TrustedCaller(a.account_id), "prepare", from_account_id=a.wallet,
                   to_account_id=world.bob.wallet, amount=10 * UNIT - 2 * MAX)
    tokens = {}
    for cap, extra in ((BALANCE_TRANSFER_CAPABILITY, {}),
                       (BALANCE_PURCHASE_CAPABILITY, {"service_id": SVC})):
        with transaction(world.auth.store.db) as db:
            execution = create_execution(db, account_id=a.account_id, resource_id=RESOURCE_ID)
        tokens[cap] = await issue(world.auth, world.cfg, a.account_id, execution, cap)
        await world.auth.create_grant(dash, {
            "capability": cap, "account_id": a.account_id, "asset_code": ASSET, **extra,
        })
    define_offer(store, ADMIN, "mixed-offer", service_id=SVC, asset_code=ASSET,
                 price=MAX, beneficiary_account_id="svc-revenue")
    service = SyntheticFulfillmentService(tmp_path / "mix" / "buy.db", service_id=SVC,
                                          offers={"mixed-offer": (ASSET, MAX)}, catalog={"q": "ok"})
    try:
        moves = BalanceTransfers(store, world.cfg, authority=world.authority)
        buys = BalancePurchases(store, world.cfg, authority=world.authority, services={SVC: service})
        for action in ("metered", "transfer", "purchase"):
            world.authority.faults[action + "_claim"] = ["down"]
        args = {"from_account_id": a.wallet, "source_ip": IP}
        results = await asyncio.gather(
            run(world, a, "meter"),
            moves.transfer_submit(dash, {**args, "request_id": "send", "asset_code": ASSET,
                "to_account_id": world.bob.wallet, "amount": MAX, "token": tokens[BALANCE_TRANSFER_CAPABILITY]}),
            buys.purchase_submit(dash, {**args, "request_id": "buy", "offer_id": "mixed-offer",
                "request_ref": "q", "token": tokens[BALANCE_PURCHASE_CAPABILITY]}),
            return_exceptions=True,
        )
        assert sum(isinstance(v, dict) and v["state"] == "held" for v in results) == 2, results
        assert sum((isinstance(v, RpcError) and v.code == "insufficient_funds") or
                   (isinstance(v, dict) and v["state"] == "cancelled" and v["reason"] == "insufficient_funds")
                   for v in results) == 1
        assert bal(world, a.wallet) == (2 * MAX, 2 * MAX, 0)
        assert not world.service.work_runs
        assert_consistent(world)
    finally:
        service.close()


def check_totals(store, grant_id):
    # Test-only aggregation of original authorization facts. No Auth budget.
    fields = store.metered_limits(grant_id)
    if fields is None:
        return None
    rows = store.db.execute("SELECT * FROM metered_authorizations WHERE grant_id=?", (grant_id,))
    fields["committed_subunits"] = sum(
        row["charged_amount"] if row["state"] == "settled" else row["max_amount"]
        for row in rows if row["state"] in ("reserved", "claimed", "completed", "settled")
    )
    return fields


async def test_active_wallet_grants_keep_other_permissions_separate(world):
    auth, bob = world.auth, world.bob
    dash = ctx(world.cfg, Role.DASH)
    args = {"account_id": bob.account_id}
    grant = await metered_grant(world, bob, max_invocations=2)
    auth.store.create_grant(capability="publish", account_id=bob.account_id,
                            scope={"service_id": "informational"}, created_by="OWNER")
    before = snapshot_auth(auth)
    [row] = await auth.grants(dash, {**args, "capability": BALANCE_METERED_CAPABILITY})
    assert row["grant_id"] == grant["grant_id"] and row["invocations_remaining"] == 2
    assert snapshot_auth(auth) == before
    assert auth.store.revoke_grant(grant["grant_id"], "test")
    [other] = await auth.grants(dash, args)
    assert other["scope"] == {"service_id": "informational"}
    assert "asset_code" not in other and "service_id" not in other


async def test_active_wallet_grants_show_effective_bindings(world):
    auth, account = world.auth, world.alice.account_id
    dash = ctx(world.cfg, Role.DASH)
    for cap, extra in ((BALANCE_TRANSFER_CAPABILITY, {}),
                       (BALANCE_PURCHASE_CAPABILITY, {"service_id": OTHER_SVC})):
        await auth.create_grant(dash, {
            "capability": cap, "account_id": account, "asset_code": OTHER_ASSET, **extra,
        })
    rows = await auth.grants(dash, {"account_id": account})
    assert len(rows) == 3
    assert {r["capability"]: (r["asset_code"], r.get("service_id")) for r in rows} == {
        BALANCE_METERED_CAPABILITY: (ASSET, SVC),
        BALANCE_PURCHASE_CAPABILITY: (OTHER_ASSET, OTHER_SVC),
        BALANCE_TRANSFER_CAPABILITY: (OTHER_ASSET, None),
    }
    assert all(r["scope"] == {} and r["account_id"] == account for r in rows)


async def test_recheck_block_after_late_status_before_capture(world):
    w = world
    assert (await run(w, w.alice, "late", ref="q-late"))["state"] == "dispatching"
    dispatch = row_of(w, w.alice, "late")["dispatch_id"]
    w.service.report_usage(dispatch, PARTIAL, "succeeded")
    original = w.service.status

    async def status(key):
        answer = await original(key)
        w.metered._review_blocked_in = lambda *args: True
        return answer

    w.service.status = status
    await w.metered.reconcile(limit=1)
    assert row_of(w, w.alice, "late")["state"] == "dispatching"
    assert ops(w, "capture", "void") == 0
    del w.metered._review_blocked_in
    w.service.status = original
    assert (await w.metered.reconcile(limit=1))["resolved"] == 1
    assert_consistent(w)


async def test_recheck_block_before_auth_finalization(world):
    w = world
    w.authority.faults["metered_settle"] = ["down"]
    await run(w, w.alice, "paid")
    assert not row_of(w, w.alice, "paid")["auth_finalized"]
    w.metered._review_blocked_in = lambda *args: True
    w.authority.calls.clear()
    await w.metered.reconcile()
    assert not w.authority.calls and not row_of(w, w.alice, "paid")["auth_finalized"]
    del w.metered._review_blocked_in
    assert (await w.metered.reconcile())["resolved"] == 1
    assert ops(w, "capture") == 1
    assert_consistent(w)


async def test_recheck_block_during_evidence_review(world):
    w = world
    await run(w, w.alice, "paid")
    original = w.service.status

    async def status(key):
        answer = await original(key)
        w.metered._review_blocked_in = lambda *args: True
        return answer

    w.service.status = status
    report = await w.metered.review_evidence(row_of(w, w.alice, "paid")["dispatch_id"])
    assert report["consistent"] == report["flagged"] == 0
    assert report["blocked"] == 1


async def test_recheck_block_on_cancel_retry(world):
    w = world
    w.authority.faults["metered_claim"] = ["down"]
    assert (await run(w, w.alice, "held"))["state"] == "held"
    w.authority.faults["metered_cancel"] = ["down"]
    assert (await verb(w, "metered_cancel", w.alice, "held"))["state"] == "cancelling"
    w.metered._review_blocked_in = lambda *args: True
    w.authority.calls.clear()
    await w.metered.reconcile()
    assert not w.authority.calls and ops(w, "void") == 0
    del w.metered._review_blocked_in
    await w.metered.reconcile()
    assert ops(w, "void") == 1
    assert_consistent(w)


async def test_dispatch_attribution_matches_id_and_destination(world):
    w = world
    await run(w, w.alice, "paid")
    row = dict(row_of(w, w.alice, "paid"))
    lookup = w.metered._dispatched_by_in
    assert lookup(w.store.db, row) == (True, w.service.recovery_owner())
    for field in ("dispatch_id", "dispatched_to"):
        stale = {**row, field: "inconsistent"}
        assert lookup(w.store.db, stale) == (True, None)


async def test_service_rotation_one_store_two_bindings(world):
    w = world
    sid = "orphan-meter"
    await metered_grant(w, w.alice, service=sid)
    other = SyntheticMeteringService(
        w.svc_path, service_id=sid, quotes={"quote-orphan": (ASSET, UNIT, "orphan-revenue")},
        catalog={"q-partial": ("succeeded", 5)})
    try:
        assert other.recovery_owner() == w.service.recovery_owner()
        for service in (w.service, other):
            service.binds_dispatch = lambda d, s=service: d["service_id"] == s.service_id
        w.metered = BalanceMetered(w.store, w.cfg, services={SVC: w.service, sid: other},
                                   authority=w.authority)
        w.authority.faults["metered_reserve"] = ["down"]
        assert (await run(w, w.alice, "other", quote="quote-orphan"))["state"] == "reserving"
        assert sum([(await w.metered.reconcile(limit=1))["resolved"] for _ in range(4)]) == 1
        assert len(other.work_runs) == 1 and not w.service.work_runs
        assert row_of(w, w.alice, "other")["charged_amount"] == 5
        assert_consistent(w)
    finally:
        other.close()


async def test_named_review_survives_registration_growth(world, tmp_path):
    """Each new coordinator registers one more service. The amended receipt
    is audited through every one of them without being blocked, recorded
    once; every new service's work settles once."""
    w = world
    await metered_grant(w, w.alice, service=OTHER_SVC)
    for rid, quote in [("second", "quote-basic"), ("first", "quote-other")]:
        assert (await run(w, w.alice, rid, quote=quote))["state"] == "settled"
    amended = row_of(w, w.alice, "second")["dispatch_id"]
    w.service.amend_usage(amended, 3, "succeeded")
    services = dict(w.metered.services)
    added = []
    flags = 0
    try:
        for i in range(6):
            name = f"a-extra-{i}"
            quote, revenue = "quote-" + name, name + "-revenue"
            w.store.open_account(ADMIN, revenue, asset_code=ASSET, owner_ref=name, kind="system")
            define_quote(w.store, ADMIN, quote, service_id=name, asset_code=ASSET,
                         max_cost=UNIT, beneficiary_account_id=revenue)
            await metered_grant(w, w.alice, service=name)
            services[name] = SyntheticMeteringService(
                tmp_path / (name + ".db"), service_id=name,
                quotes={quote: (ASSET, UNIT, revenue)}, catalog={"q-partial": ("succeeded", 5)})
            added.append(services[name])
            w.metered = BalanceMetered(w.store, w.cfg, services=services, authority=w.authority)
            assert (await run(w, w.alice, name, quote=quote))["state"] == "settled"
            result = await w.metered.review_evidence(amended)
            assert result["blocked"] == result["unavailable"] == 0, result
            flags += result["flagged"]
        assert flags == 6 and len(list_incidents(w.store, CORRECTOR, state=None)) == 1
        assert ops(w, "capture") == 8
        assert_consistent(w)
    finally:
        for service in added:
            service.close()


async def test_outside_cancel_survives_registration_growth(world, tmp_path):
    """Restart with one more unrelated service on every limit-one pass."""
    w = world
    w.authority.faults["metered_reserve"] = ["down"]
    assert (await run(w, w.alice, "waiting"))["state"] == "reserving"
    w.authority.faults["metered_claim"] = ["down"]
    assert (await run(w, w.alice, "release"))["state"] == "held"
    w.authority.faults["metered_cancel"] = ["down"]
    assert (await verb(w, "metered_cancel", w.alice, "release"))["state"] == "cancelling"
    services = {}
    try:
        for i in range(3):
            sid = f"added-{i}"
            services[sid] = SyntheticMeteringService(
                tmp_path / (sid + ".db"), service_id=sid,
                quotes={f"q-{i}": (ASSET, UNIT, sid + "-revenue")}, catalog={})
            reader = BalanceMetered(w.store, w.cfg, services=services, authority=w.authority)
            report = await reader.reconcile(limit=1)
            assert report["examined"] == 1
        assert row_of(w, w.alice, "release")["state"] == "cancelled"
        assert row_of(w, w.alice, "waiting")["state"] == "reserving"
        assert ops(w, "void") == 1 and ops(w, "capture") == 0
        assert not w.service.work_runs
        assert_consistent(w)
    finally:
        for service in services.values():
            service.close()


@pytest.mark.parametrize("destination", [None, "recorded-store"])
async def test_zero_receipt_classification_agrees_across_history_checks(world, destination):
    """Project a receipt into an isolated history. The live ledger stays intact."""
    from services.balance_service import metered_schema as schema
    w = world
    receipt = dict(await _settle_gated_before_dispatch(w, w.alice, "gated"))
    receipt["dispatched_to"] = destination
    owner = w.service.recovery_owner()
    db = sqlite3.connect(":memory:")
    db.row_factory = sqlite3.Row
    try:
        fields = ", ".join(f":{k} AS {k}" for k in receipt)
        db.execute(f"CREATE TABLE metered_requests AS SELECT {fields}", receipt)
        db.execute("CREATE TABLE metered_dispatch_owners "
                   "(account_id TEXT, request_id TEXT, dispatch_id TEXT, owner_id TEXT)")
        conflict = w.metered._history_conflict_in(db, SVC, w.service, owner)
        checks = db.execute(
            f"SELECT {schema._unattributable('r', '?')}, "
            f"{schema._unverifiable_undispatched('r')} FROM metered_requests r",
            (owner,)).fetchone()
        expected = destination is not None
        assert w.metered._dispatched_by_in(db, receipt) == (expected, None)
        assert (conflict is not None, *checks) == (expected,) * 3
    finally:
        db.close()

async def test_cutover_records_prior_amendments_once_and_restarts_keep_them(world):
    """A source created before notices existed gains them on its first open
    with this build, once, for amendments already committed. Later
    restarts neither repeat nor remove them, and a later amendment adds its
    own notice in its own transaction. Nothing consumes them; the named
    audit records the evidence once."""
    await run(world, world.alice, "a")
    await run(world, world.alice, "b")
    ref, other = (row_of(world, world.alice, r)["dispatch_id"] for r in "ab")
    # Model the source immediately before installation.
    world.service.db.execute("DROP TRIGGER notify_evidence")
    world.service.db.execute("DROP TABLE evidence_pending")
    statement = world.service.amend_usage(ref, 3, "succeeded")
    for _ in range(2):
        close_world(world)
        open_world(world)
        assert [n[1:] for n in world.service.evidence_notices()] == [(ref, statement)]
    later = world.service.amend_usage(other, 4, "succeeded")
    close_world(world)
    open_world(world)
    assert [n[1:] for n in world.service.evidence_notices()] == [(ref, statement), (other, later)]
    assert (await world.metered.reconcile())["examined"] == 0
    assert (await world.metered.review_evidence(ref))["flagged"] == 1
    assert len(list_incidents(world.store, CORRECTOR, state=None)) == 1
    assert len(world.service.evidence_notices()) == 2
    assert ops(world, "capture") == 2


async def test_without_a_notice_only_explicit_review_checks_a_changed_answer(world):
    await run(world, world.alice, "a")
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["status"] = [_never_received]
    before = snapshot_balance(world.store)
    await world.metered.reconcile()
    assert snapshot_balance(world.store) == before
    assert world.service.evidence_notices() == []
    ref = row_of(world, world.alice, "a")["dispatch_id"]
    assert (await world.metered.review_evidence(ref))["flagged"] == 1
    assert ops(world, "capture") == 1


async def test_manual_review_requires_a_dispatch_id(world):
    import inspect

    await run(world, world.alice, "paid")
    before = snapshot_balance(world.store)
    check = world.metered.review_evidence
    signature = inspect.signature(check)
    assert list(signature.parameters) == ["dispatch_id"]
    with pytest.raises(TypeError):
        signature.bind()
    with pytest.raises(TypeError):
        signature.bind(limit=1)
    for invalid in (None, "", 42):
        with pytest.raises(ValueError):
            await check(invalid)
    with pytest.raises(RpcError) as missing:
        await check("not-created")
    assert missing.value.code == "not_found"
    assert snapshot_balance(world.store) == before


@pytest.mark.parametrize("failure", ["rpc", "timeout", "blocked_before", "blocked_during"])
async def test_a_failed_named_audit_is_reported_and_retried_without_recharging(
        world, monkeypatch, caplog, failure):
    """A named audit whose answer is unavailable (an outage, a timeout) or
    whose registration is lost before or during `status` reports it as such,
    never as a clean check, records nothing and keeps the notice. Retried
    later, it records the amendment once, without recharging. Running
    automatic recovery meanwhile reviews nothing."""
    import logging

    assert (await run(world, world.alice, "a"))["state"] == "settled"
    dispatch = row_of(world, world.alice, "a")["dispatch_id"]
    world.service.amend_usage(dispatch, 3, "succeeded")
    notices = world.service.evidence_notices()
    before = snapshot_balance(world.store)
    meter = _svc_reviewer(world)
    meter.RECOVERY_INTERVAL = 0.01
    meter.RECOVERY_ITEM_TIMEOUT = 0.05
    caplog.set_level(logging.WARNING)
    status, registered = world.service.status, meter._registered
    blocked = failure == "blocked_before"

    async def answering(d):
        nonlocal blocked
        if failure == "timeout":
            await asyncio.Event().wait()
        answer = await status(d)
        blocked = failure == "blocked_during"
        return answer

    if failure == "rpc":
        world.service.faults["status"] = ["down", "down"]
    monkeypatch.setattr(world.service, "status", answering)
    monkeypatch.setattr(meter, "_registered", lambda db, sid: None if blocked else registered(db, sid))

    meter.start_recovery()
    try:
        reason = "blocked" if failure.startswith("blocked") else "unavailable"
        for _ in range(2):
            result = await meter.review_evidence(dispatch)
            assert result[reason] == 1 and result["flagged"] == result["consistent"] == 0
            assert dispatch not in caplog.text and "synthetic service outage" not in caplog.text
            assert world.service.evidence_notices() == notices
            assert snapshot_balance(world.store) == before
            await asyncio.sleep(0.03)                     # recovery ticks meanwhile
            assert list_incidents(world.store, CORRECTOR, state=None) == []

        blocked = False
        monkeypatch.setattr(world.service, "status", status)
        assert (await meter.review_evidence(dispatch))["flagged"] == 1
        assert world.service.evidence_notices() == notices
        assert len(list_incidents(world.store, CORRECTOR, state=None)) == 1
        assert ops(world, "capture") == len(world.service.work_runs) == 1
        assert_consistent(world)
    finally:
        await meter.stop_recovery()


class _Unconnected(GatedService):
    """Forwards dispatch and status (it can settle work) over the genuine
    store it names as `bound_source`, with no change notification interface
    at all (the regression configuration)."""


class _Unbound(GatedService):
    """Forwards dispatch and status but names no actual source: its store
    cannot be verified (it holds no store identity of its own)."""

    bound_source = None


class _PartialSource:
    """An object that names a store but holds no opened store identity."""

    def __init__(self, inner):
        self.inner = inner

    def recovery_owner(self):
        return self.inner.recovery_owner()


def _bound_to(target):
    """A forwarding registration whose `bound_source` is `target(inner)`."""
    class Bound(GatedService):
        @property
        def bound_source(self):
            return target(self.inner)
    return Bound


def _broken_binding(inner):
    raise sqlite3.OperationalError("synthetic: binding unreadable")


async def _amended(world):
    assert (await run(world, world.alice, "a"))["state"] == "settled"
    dispatch = row_of(world, world.alice, "a")["dispatch_id"]
    world.service.amend_usage(dispatch, 3, "succeeded")
    return dispatch


@pytest.mark.parametrize("wrapper", [
    _Unbound,
    _bound_to(_PartialSource),
    _bound_to(_broken_binding),
    "another-store",
])
async def test_a_registration_without_a_verifiable_actual_store_is_refused(world, wrapper):
    """A registration that can settle work must name a verifiable actual
    store: be its source, or name it as `bound_source`, holding the local
    identity of its opened store equal to its declared and claimed owner.
    Otherwise (none, a partial object, an unreadable binding, another store)
    the coordinator is refused, before anything is claimed or changed. The
    amendment stays durable and visible, and a valid registration audits it."""
    dispatch = await _amended(world)
    if wrapper == "another-store":
        other = world.other_service
        wrapper = _bound_to(lambda inner: other)
    ledger, owners = snapshot_balance(world.store), service_owners(world)
    notices = world.service.evidence_notices()
    with pytest.raises(ConfigError, match="verifiable local store identity"):
        BalanceMetered(world.store, world.cfg, authority=world.authority,
                       services={SVC: wrapper(world.service)})
    # The same holds alongside a valid registration of another store.
    with pytest.raises(ConfigError, match="verifiable local store identity"):
        BalanceMetered(world.store, world.cfg, authority=world.authority,
                       services={SVC: wrapper(world.service), OTHER_SVC: world.other_service})
    assert snapshot_balance(world.store) == ledger
    assert service_owners(world) == owners
    assert world.service.evidence_notices() == notices
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert (await _svc_reviewer(world).review_evidence(dispatch))["flagged"] == 1
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    assert ops(world, "capture") == 1
    assert_consistent(world)


async def test_a_forwarder_without_notification_interface_settles_and_is_audited(world):
    """The regression configuration: a forwarding registration of
    a genuine store, with `dispatch`, `status`, `recovery_owner` and its
    `bound_source`, but no change notification interface at all. It is
    accepted (no notification coverage is required any more), its work
    settles once, and its store's later evidence is not lost: it stays
    durable and visible at the store until a named audit records it once
    through the forwarder's own `status`, without recharging. Background
    recovery never reviews it."""
    forwarder = _Unconnected(world.service)
    assert not any(hasattr(forwarder, name) for name in (
        "next_change", "finish_change", "review_turn", "wake_review", "change_listeners",
        "change_source"))
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: forwarder})
    world.metered = meter
    assert (await run(world, world.alice, "a"))["state"] == "settled"
    dispatch = row_of(world, world.alice, "a")["dispatch_id"]
    statement = world.service.amend_usage(dispatch, 3, "succeeded")
    ledger = snapshot_balance(world.store)
    forwarder.calls.clear()
    for _ in range(2):
        assert (await meter.reconcile())["examined"] == 0
    assert forwarder.calls == [] and list_incidents(world.store, CORRECTOR, state=None) == []
    assert [n[1:] for n in world.service.evidence_notices()] == [(dispatch, statement)]
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert forwarder.calls == ["status"]
    assert [(i["kind"], i["evidence_ref"]) for i in list_incidents(
        world.store, CORRECTOR, state=None)] == [("additional_evidence", statement)]
    for table in LEDGER_TABLES:
        assert snapshot_balance(world.store)[table] == ledger[table], table
    assert ops(world, "capture") == len(world.service.work_runs) == 1
    assert_consistent(world)


class _Flaky(GatedService):
    """A consistently bound forwarding registration whose former identity
    hook (`recovery_owner`) is intermittently unreadable: call `i` of the
    hook (after construction) fails when `fails(i)`. Construction always
    sees a readable configuration. Its `bound_source` stays readable."""

    def __init__(self, inner, hooks=("recovery_owner",)):
        super().__init__(inner)
        self.hooks, self.fails, self.counts = hooks, (lambda i: False), dict.fromkeys(hooks, 0)

    def _maybe_fail(self, hook):
        if hook in self.hooks:
            index = self.counts[hook]
            self.counts[hook] += 1
            if self.fails(index):
                raise sqlite3.OperationalError(f"synthetic: {hook} unreadable")

    def recovery_owner(self):
        self._maybe_fail("recovery_owner")
        return super().recovery_owner()


#: Intermittent failure patterns of a hook: call `i` (after construction)
#: fails when `fails(i)`. Each eventually reads successfully.
_INTERMITTENT = [
    lambda i: i == 0,
    lambda i: i % 2 == 0,
    lambda i: i % 2 == 1,
    lambda i: i % 3 == 0,
    lambda i: i % 3 != 2,
    lambda i: i % 4 == 1,
]
_INTERMITTENT_IDS = ["first", "even", "odd", "mod3", "two-of-three", "mod4-1"]


async def _until(predicate, timeout: float = 5.0) -> None:
    async def poll():
        while not predicate():
            await asyncio.sleep(0.005)
    await asyncio.wait_for(poll(), timeout)


@pytest.mark.parametrize("fails", [*_INTERMITTENT, lambda i: True],
                         ids=[*_INTERMITTENT_IDS, "always"])
async def test_a_failing_former_identity_hook_never_gates_audit_or_recovery(world, fails):
    """A verified forwarder is never rediscovered: its former identity hook
    failing on any pattern after construction is no input of a named audit
    or of pending recovery. The amendment is recorded once on the first
    audit, a pending dispatch settles once, nothing is charged twice."""
    dispatch = await _amended(world)
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "d-1"))["state"] == "dispatching"
    flaky = _Flaky(world.service)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: flaky})
    flaky.counts = {"recovery_owner": 0}
    flaky.fails = fails
    ledger = snapshot_balance(world.store)
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    for table in LEDGER_TABLES:
        assert snapshot_balance(world.store)[table] == ledger[table], table
    assert (await meter.reconcile(limit=1))["resolved"] == 1
    row = row_of(world, world.alice, "d-1")
    assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
        "settled", PARTIAL, 1)
    assert flaky.counts == {"recovery_owner": 0}
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    assert ops(world, "capture") == len(world.service.work_runs) == 2
    assert_consistent(world)


async def test_an_idle_reconcile_reads_no_registration_hook(world):
    """Neither idle nor pending recovery rediscover a forwarding connection. Actual source identity and financial checks still apply."""
    await _amended(world)
    assert row_of(world, world.alice, "a")["auth_finalized"] == 1     # nothing pending
    flaky = _Flaky(world.service, ("recovery_owner",))
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: flaky})
    queue = meter._queue(flaky)
    flaky.counts = {"recovery_owner": 0}
    assert await meter.reconcile(limit=10) == {"examined": 0, "resolved": 0, "unresolved": 0}
    assert flaky.counts["recovery_owner"] == 0
    assert meter._queue(flaky, idle=True) == queue
    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, world.alice, "p-1"))["state"] == "reserving"
    flaky.fails = lambda i: True
    assert (await meter.reconcile(limit=10))["resolved"] == 1
    assert flaky.counts["recovery_owner"] == 0
    assert row_of(world, world.alice, "p-1")["state"] == "settled"
    assert ops(world, "capture") == 2
    assert_consistent(world)


async def test_a_pending_reconcile_reads_hooks_independently_of_their_outcome(world):
    """Pending work and the named audit use the same fixed registration.
    Neither consumes a reading of the former identity hook."""
    dispatch = await _amended(world)
    world.authority.faults["metered_reserve"] = ["down"] * 100_000
    assert (await run(world, world.alice, "p-1"))["state"] == "reserving"
    hooks = ("recovery_owner",)
    flaky = _Flaky(world.service, hooks)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: flaky})
    flaky.counts = dict.fromkeys(hooks, 0)
    for readable in (False, True):
        flaky.fails = lambda i, r=readable: not r
        before = dict(flaky.counts)
        await meter.reconcile(limit=10)
        assert {h: flaky.counts[h] - before[h] for h in hooks} == {"recovery_owner": 0}, readable
        assert row_of(world, world.alice, "p-1")["state"] == "reserving"
    assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
    flaky.counts = dict.fromkeys(hooks, 0)
    flaky.fails = lambda i: i % 2 == 0
    for _ in range(2):
        await meter.reconcile(limit=10)
        await meter.review_evidence(dispatch)
    assert flaky.counts == {"recovery_owner": 0}
    assert [n[1] for n in world.service.evidence_notices()] == [dispatch]   # never consumed
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    pending = row_of(world, world.alice, "p-1")
    assert (pending["state"], pending["hold_id"]) == ("reserving", None)
    assert ops(world, "capture") == len(world.service.work_runs) == 1
    world.authority.faults["metered_reserve"] = []
    assert_consistent(world)


async def _mixed_load_world(world, monkeypatch, *, pending_down):
    """Mixed load for the recovery task: an amended settled receipt of the
    forwarding registration (its former identity hook failing on a
    pattern), a pending reservation of the same service, and a second,
    genuine source whose own amended receipt can never be audited because
    its `status` never answers. The unavailable service stays unavailable
    for the whole test."""
    await metered_grant(world, world.alice, service=OTHER_SVC)
    dispatch = await _amended(world)
    assert (await run(world, world.alice, "o-1", quote="quote-other"))["state"] == "settled"
    other = row_of(world, world.alice, "o-1")["dispatch_id"]
    world.other_service.amend_usage(other, 3, "succeeded")
    world.authority.faults["metered_reserve"] = ["down"] * (100_000 if pending_down else 1)
    assert (await run(world, world.alice, "p-1"))["state"] == "reserving"
    world.authority.faults["metered_reserve"] = ["down"] * (100_000 if pending_down else 0)

    async def never_answers(d):
        await asyncio.Event().wait()

    monkeypatch.setattr(world.other_service, "status", never_answers)
    flaky = _Flaky(world.service)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: flaky, OTHER_SVC: world.other_service})
    meter.RECOVERY_INTERVAL = 0.02
    meter.RECOVERY_ITEM_TIMEOUT = 0.03
    flaky.counts = {"recovery_owner": 0}
    schedule: list[str] = []
    reconcile = meter.reconcile

    async def counted_reconcile(*, limit):
        schedule.append("reconcile")
        return await reconcile(limit=limit)

    monkeypatch.setattr(meter, "reconcile", counted_reconcile)
    return meter, flaky, schedule, dispatch, other


@pytest.mark.parametrize("pending_down", [True, False], ids=["auth-down", "auth-up"])
@pytest.mark.parametrize("fails", _INTERMITTENT, ids=_INTERMITTENT_IDS)
async def test_recovery_and_named_audits_progress_independently_under_mixed_load(
        world, monkeypatch, caplog, fails, pending_down):
    """The recovery task runs only pending settlement recovery; named
    audits run while it runs. The unanswering source's audit is reported
    unavailable (never a clean check) and leaves its notice; it never
    stalls recovery. The other source's audit records its amendment and
    closes its gate. The pending reservation then reaches the right final
    state: kept while Auth is down; otherwise unclaimed work cancels,
    claimed but unsent work settles at zero, and already dispatched work
    settles normally. The automatic task itself reviews nothing."""
    import logging

    caplog.set_level(logging.WARNING)
    meter, flaky, schedule, dispatch, other = await _mixed_load_world(
        world, monkeypatch, pending_down=pending_down)
    flaky.fails = fails
    other_notices = world.other_service.evidence_notices()
    reviewed = []
    original = BalanceMetered._review_one

    async def recording(self, row, service):
        reviewed.append(row["request_id"])
        return await original(self, row, service)

    monkeypatch.setattr(BalanceMetered, "_review_one", recording)

    meter.start_recovery()
    try:
        await _until(lambda: schedule.count("reconcile") >= 2)
        assert reviewed == []                              # the task reviews nothing
        result = await meter.review_evidence(other)
        assert (result["unavailable"], result["flagged"]) == (1, 0)
        assert world.other_service.evidence_notices() == other_notices
        assert (await meter.review_evidence(dispatch))["flagged"] == 1
        assert reviewed == ["o-1", "a"]

        def done():
            pending = row_of(world, world.alice, "p-1")
            if pending_down:
                return schedule.count("reconcile") >= 4
            return ((pending["state"] == "cancelled" or
                     (pending["state"] == "settled" and pending["auth_finalized"]))
                    and schedule.count("reconcile") >= 3)

        await _until(done)
    finally:
        await meter.stop_recovery()
    assert reviewed == ["o-1", "a"]
    assert flaky.counts == {"recovery_owner": 0}
    assert [(i["service_id"], i["kind"]) for i in list_incidents(
        world.store, CORRECTOR, state=None)] == [(SVC, "additional_evidence")]
    if pending_down:
        pending = row_of(world, world.alice, "p-1")
        assert (pending["state"], pending["hold_id"]) == ("reserving", None)
        assert ops(world, "capture") == 2                     # a and o-1, once each
        assert len(world.service.work_runs) == 1
        world.authority.faults["metered_reserve"] = []
        assert_consistent(world)
        return
    pending = row_of(world, world.alice, "p-1")
    auth = auth_row(world, world.alice, "p-1")
    original_dispatch = row_of(world, world.alice, "a")["dispatch_id"]
    assert not gate_open(world.store, SVC)
    if pending["state"] == "cancelled":
        assert pending["reason"] == "service_gated"
        assert auth["state"] == "cancelled"
        assert dispatcher_of(world, world.alice, "p-1") == (False, None)
        assert pending["charged_amount"] is None
        assert ops(world, "capture") == 2
        assert world.service.work_runs == [original_dispatch]
        assert bal(world, "wallet-a") == (10 * UNIT - PARTIAL - 5, 0, 10 * UNIT - PARTIAL - 5)
    elif pending["settlement_basis"] == "not_dispatched":
        assert (pending["state"], pending["reason"], pending["charged_amount"]) == (
            "settled", "service_gated", 0)
        assert (auth["state"], auth["charged_amount"]) == ("settled", 0)
        assert predispatch_provenance(world, world.alice, "p-1")
        assert dispatcher_of(world, world.alice, "p-1") == (False, None)
        assert ops(world, "capture") == 2
        assert world.service.work_runs == [original_dispatch]
        assert bal(world, "wallet-a") == (10 * UNIT - PARTIAL - 5, 0, 10 * UNIT - PARTIAL - 5)
    else:
        assert (pending["state"], pending["settlement_basis"], pending["charged_amount"]) == (
            "settled", "usage_evidence", PARTIAL)
        assert (auth["state"], auth["charged_amount"]) == ("settled", PARTIAL)
        assert ops(world, "capture") == 3
        assert world.service.work_runs == [original_dispatch, pending["dispatch_id"]]
        assert bal(world, "wallet-a") == (10 * UNIT - 2 * PARTIAL - 5, 0, 10 * UNIT - 2 * PARTIAL - 5)
    assert schedule.count("reconcile") >= 3
    assert_consistent(world)


async def test_actual_source_identity_is_revalidated_after_registration(world, monkeypatch):
    """The forwarding registration is fixed, but missing actual source identity
    must still prevent any protected use or confirmation."""
    dispatch = await _amended(world)
    ledger = snapshot_balance(world.store)
    flaky = _Flaky(world.service, ("recovery_owner",))
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: flaky})
    owner = world.service.store_id
    flaky.fails = lambda i: True
    monkeypatch.delattr(world.service, "store_id")      # the actual identity is gone
    assert meter._registered(world.store.db, SVC) is None
    assert (await meter.review_evidence(dispatch))["blocked"] == 1
    assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
    assert snapshot_balance(world.store) == ledger
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    monkeypatch.setattr(world.service, "store_id", owner, raising=False)
    assert meter._registered(world.store.db, SVC) is flaky
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert ops(world, "capture") == 1
    assert_consistent(world)


async def test_a_forwarder_cannot_change_its_registered_source(world):
    wrapper = GatedService(world.service)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: wrapper, OTHER_SVC: world.other_service})
    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, world.alice, "p-1"))["state"] == "reserving"
    before = tuple(row_of(world, world.alice, "p-1"))
    wrapper.inner = world.other_service
    assert meter._registered(world.store.db, SVC) is None
    await meter.reconcile(limit=10)
    assert tuple(row_of(world, world.alice, "p-1")) == before
    assert not world.service.work_runs and not world.other_service.work_runs
    assert ops(world, "capture") == 0
    wrapper.inner = world.service
    assert meter._registered(world.store.db, SVC) is wrapper
    assert (await meter.reconcile(limit=10))["resolved"] == 1
    assert row_of(world, world.alice, "p-1")["charged_amount"] == PARTIAL
    assert_consistent(world)


async def test_a_registration_replaced_after_construction_is_reported_and_kept(world, caplog):
    """An earlier build may swap in a registration without checks. It is
    never served: a named audit reports it blocked (never a clean check),
    pending recovery takes no step through it, nothing is reviewed or
    charged, and the store's notice stays. A freshly validated coordinator
    audits the receipt."""
    import logging

    caplog.set_level(logging.WARNING)
    dispatch = await _amended(world)
    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, world.alice, "p-1"))["state"] == "reserving"
    pending = tuple(row_of(world, world.alice, "p-1"))
    ledger = snapshot_balance(world.store)
    meter = _svc_reviewer(world)
    meter.services = {SVC: _Unconnected(world.service)}     # an earlier build: unchecked
    for _ in range(2):
        caplog.clear()
        assert (await meter.review_evidence(dispatch))["blocked"] == 1
        assert f"service {SVC} names no verifiable store" in caplog.text
        await meter.reconcile(limit=10)
        assert tuple(row_of(world, world.alice, "p-1")) == pending
        assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert snapshot_balance(world.store) == ledger
    assert (await _svc_reviewer(world).review_evidence(dispatch))["flagged"] == 1
    assert ops(world, "capture") == 1
    assert_consistent(world)


async def test_notices_name_each_amended_dispatch_once_and_audits_record_every_statement(world):
    """Diagnostics after retirement: one durable notice per amended
    dispatch, naming its latest statement; the source keeps every
    statement. A named audit records each differing statement once, the
    notices are unchanged by it, and nothing is charged again."""
    w = world
    for rid in "ab":
        assert (await run(w, w.alice, rid))["state"] == "settled"
    a, b = [row_of(w, w.alice, rid)["dispatch_id"] for rid in "ab"]
    first = w.service.amend_usage(a, 3, "succeeded")
    w.service.amend_usage(b, 3, "succeeded")
    latest = w.service.amend_usage(a, 4, "succeeded")
    notices = w.service.evidence_notices()
    assert [n[1] for n in notices] == [a, b]
    assert dict((n[1], n[2]) for n in notices)[a] == latest
    assert (await w.metered.review_evidence(a))["flagged"] == 1
    assert sorted(i["evidence_ref"] for i in list_incidents(w.store, CORRECTOR, state=None)) == \
        sorted([first, latest])
    assert w.service.evidence_notices() == notices
    assert ops(w, "capture") == 2
    assert_consistent(w)


# --------------------------------------------------------------------------
# Issue 60 (owner decision): a supported local source's identity is fixed
# metadata bound to its durable store, separate from the store's fallible
# operations. It is still read and checked at every protected use.
# --------------------------------------------------------------------------


class _store_outage:
    """A real outage of the SAME opened store connection: every statement on
    it is refused when prepared (`sqlite3.DatabaseError: not authorized`)
    until the context exits. The connection object, the store binding, is
    never replaced."""

    def __init__(self, db):
        self.db = db

    def __enter__(self):
        self.db.set_authorizer(lambda *args: sqlite3.SQLITE_DENY)
        return self

    def __exit__(self, *exc):
        try:
            self.db.set_authorizer(None)
        except TypeError:                     # Python < 3.11: allow everything again
            self.db.set_authorizer(lambda *args: sqlite3.SQLITE_OK)


def _registration(world, kind):
    """The single designated reader of the world's store: the store itself,
    or a forwarding registration bound to it."""
    return world.service if kind == "direct" else GatedService(world.service)


class _UnreadableIdentity:
    """A held identity value that is not an identity and must never be coerced."""

    def __eq__(self, other):
        raise sqlite3.OperationalError("synthetic: identity unreadable")

    __hash__ = None

    def __str__(self):
        raise sqlite3.OperationalError("synthetic: identity unreadable")


def _corrupt_identity(service, change, other):
    """Apply one identity or binding failure to the ACTUAL source's own
    local metadata (`store_id`, `db`); return its undo."""
    owner, db = service.store_id, service.db
    if change == "absent":
        del service.store_id
    elif change == "rebound":
        # A replacement connection, even to the same file, is not the store
        # connection verified at registration.
        from common.dbutil import connect
        service.db = connect(Path(db.execute("PRAGMA database_list").fetchone()["file"]))
    else:
        service.store_id = {"replaced": "mts_" + "0" * 32, "another-store": other.store_id,
                            "malformed": "", "unreadable": _UnreadableIdentity()}[change]

    def undo():
        if service.db is not db:
            service.db.close()
        service.store_id, service.db = owner, db
    return undo


class _IdentityReads:
    """Counts every read of the actual source's local identity by the
    coordinator (`BalanceMetered._local_identity`); read `i` is
    unverifiable when `fails(i)` (an identity failure, not an outage)."""

    def __init__(self, service, monkeypatch):
        self.count, self.fails = 0, (lambda i: False)
        read = BalanceMetered._local_identity

        def counted(source):
            if source is not service:
                return read(source)
            i, self.count = self.count, self.count + 1
            return None if self.fails(i) else read(source)

        monkeypatch.setattr(BalanceMetered, "_local_identity", staticmethod(counted))


class _HookFailures:
    """The former post-registration identity hook (`recovery_owner`) of the
    ACTUAL source fails on call `i` when `fails(i)`, for the whole test;
    its local identity and store binding stay valid."""

    def __init__(self, service, monkeypatch, fails):
        self.count, self.failed, self.fails = 0, 0, fails
        read = service.recovery_owner

        def flaky():
            i, self.count = self.count, self.count + 1
            if self.fails(i):
                self.failed += 1
                raise sqlite3.OperationalError("synthetic: recovery_owner unreadable")
            return read()

        monkeypatch.setattr(service, "recovery_owner", flaky)


async def test_the_local_identity_is_fixed_metadata_of_its_durable_store(
        world, monkeypatch, caplog):
    """The identity is the record the durable store was created with, read
    once when the instance opened that store. The store refuses to change,
    remove or replace it. Reading it does no I/O, so a real outage of the
    store is reported as unavailability of its operations, never as an
    identity failure. The coordinator still reads it at every use."""
    import logging

    caplog.set_level(logging.WARNING)
    dispatch = await _amended(world)
    ledger = snapshot_balance(world.store)
    owner = world.service.recovery_owner()
    assert service_owners(world)[SVC] == owner == world.service.store_id
    assert dispatcher_of(world, world.alice, "a") == (True, owner)
    db = sqlite3.connect(str(world.svc_path), timeout=5)
    try:
        assert db.execute("SELECT store_id FROM metering_store_identity").fetchall() == [(owner,)]
        for statement in (
                "UPDATE metering_store_identity SET store_id = 'mts_other'",
                "DELETE FROM metering_store_identity",
                "INSERT OR REPLACE INTO metering_store_identity (singleton, store_id, created_at) "
                "VALUES (1, 'mts_other', 'now')"):
            with pytest.raises(sqlite3.DatabaseError):
                db.execute(statement)
            db.rollback()
        assert db.execute("SELECT store_id FROM metering_store_identity").fetchall() == [(owner,)]
    finally:
        db.close()

    meter = _svc_reviewer(world)
    reads = _IdentityReads(world.service, monkeypatch)
    with _store_outage(world.service.db):
        with pytest.raises(sqlite3.DatabaseError):
            world.service.evidence_notices()
        assert world.service.recovery_owner() == owner          # no I/O
        before = reads.count
        assert meter._registered(world.store.db, SVC) is world.service
        assert reads.count >= before + 1                         # read at each use
        for _ in range(2):
            caplog.clear()
            before = reads.count
            result = await meter.review_evidence(dispatch)
            assert result["unavailable"] == 1 and result["flagged"] == 0
            assert reads.count > before
            assert f"evidence unavailable for {SVC}" in caplog.text
            assert "names no verifiable store" not in caplog.text
            assert "binding or store identity" not in caplog.text
    assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
    assert snapshot_balance(world.store) == ledger
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    assert ops(world, "capture") == 1
    assert_consistent(world)


@pytest.mark.parametrize("registration", ["direct", "forwarding"])
@pytest.mark.parametrize("change", ["replaced", "another-store", "malformed", "unreadable",
                                    "absent", "rebound"])
async def test_a_changed_or_unverifiable_source_identity_is_refused_at_every_use(
        world, monkeypatch, caplog, registration, change):
    """Replacement, attribution to another store and an unverifiable or
    absent identity of the actual source each refuse every protected use:
    no review, poll, reservation, claim, dispatch or charge, all visibly
    reported. Records, holds and queued notices are kept and retried. With
    the identity intact again, each item completes exactly once."""
    import logging

    caplog.set_level(logging.WARNING)
    dispatch = await _amended(world)
    owner = world.service.recovery_owner()
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "d-1"))["state"] == "dispatching"
    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, world.alice, "p-1"))["state"] == "reserving"
    service = _registration(world, registration)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: service})
    asked = []
    status = world.service.status

    async def counted_status(d):
        asked.append(d["dispatch_id"])
        return await status(d)

    monkeypatch.setattr(world.service, "status", counted_status)
    undo = _corrupt_identity(world.service, change, world.other_service)
    ledger, calls = snapshot_balance(world.store), list(world.authority.calls)
    try:
        for _ in range(2):
            caplog.clear()
            assert meter._registered(world.store.db, SVC) is None
            assert meter.dispatcher_service(world.alice.account_id, "d-1") is None
            assert (await meter.review_evidence(dispatch))["blocked"] == 1
            assert f"evidence review of service {SVC} is blocked" in caplog.text
            assert f"service {SVC} names no verifiable store" in caplog.text
            await meter.reconcile(limit=10)
            assert snapshot_balance(world.store) == ledger
            assert world.authority.calls == calls
            assert asked == []
            assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
            assert dispatcher_of(world, world.alice, "d-1") == (True, owner)
    finally:
        undo()
    assert world.service.recovery_owner() == owner
    for _ in range(2):
        await meter.reconcile(limit=10)
    for rid in ("d-1", "p-1"):
        row = row_of(world, world.alice, rid)
        assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
            "settled", PARTIAL, 1), rid
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    assert ops(world, "capture") == len(world.service.work_runs) == 3
    assert_consistent(world)


@pytest.mark.parametrize("registration", ["direct", "forwarding"])
@pytest.mark.parametrize("change", ["replaced", "another-store", "unreadable", "absent",
                                    "rebound"])
@pytest.mark.parametrize("op", ["dispatch", "poll", "review"])
async def test_an_identity_change_during_an_awaited_operation_is_refused(
        world, monkeypatch, caplog, registration, change, op):
    """The identity is checked again after every awaited operation and
    inside the transaction that would record its result. If it changes
    while `dispatch` or `status` is awaited, nothing is settled, charged or
    recorded as reviewed. The recorded dispatcher, the hold and the notice
    are kept. With the identity intact again, the work completes once,
    without a second execution."""
    import logging

    caplog.set_level(logging.WARNING)
    owner = world.service.recovery_owner()
    dispatch = None
    if op == "dispatch":
        world.authority.faults["metered_claim"] = ["down"]
        assert (await run(world, world.alice, "m-1"))["state"] == "held"
    elif op == "poll":
        world.service.faults["dispatch"] = ["lost"]
        assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    else:
        dispatch = await _amended(world)
    service = _registration(world, registration)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: service})
    verb = "dispatch" if op == "dispatch" else "status"
    original = getattr(world.service, verb)
    undo, fired = [], []

    async def changing(d):
        if not fired:                     # once, while this call is awaited
            fired.append(d["dispatch_id"])
            undo.append(_corrupt_identity(world.service, change, world.other_service))
        return await original(d)

    monkeypatch.setattr(world.service, verb, changing)
    ledger = snapshot_balance(world.store)
    try:
        if op == "review":
            caplog.clear()
            result = await meter.review_evidence(dispatch)      # attempted, not clean
            assert (result["blocked"], result["flagged"], result["consistent"]) == (1, 0, 0)
            assert fired == [dispatch]
            assert f"service {SVC} names no verifiable store" in caplog.text
            assert snapshot_balance(world.store) == ledger
            assert list_incidents(world.store, CORRECTOR, state=None) == []
            assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
        else:
            await meter.reconcile(limit=10)
            assert fired == [row_of(world, world.alice, "m-1")["dispatch_id"]]
            row = row_of(world, world.alice, "m-1")
            assert (row["state"], row["charged_amount"]) == ("dispatching", None)
            assert row["hold_id"] is not None
            assert dispatcher_of(world, world.alice, "m-1") == (True, owner)
            assert ops(world, "capture") == 0
            assert list_incidents(world.store, CORRECTOR, state=None) == []
            assert len(world.service.work_runs) == 1
        assert meter._registered(world.store.db, SVC) is None
    finally:
        undo.pop()()
    assert world.service.recovery_owner() == owner
    if op == "review":
        assert (await meter.review_evidence(dispatch))["flagged"] == 1
        assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
            "additional_evidence"]
    else:
        await meter.reconcile(limit=10)
        row = row_of(world, world.alice, "m-1")
        assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
            "settled", PARTIAL, 1)
    assert ops(world, "capture") == len(world.service.work_runs) == 1
    assert_consistent(world)


#: Failure patterns whose runs of unverifiable reads are shorter than
#: `BalanceMetered.IDENTITY_READS`: every protected use can verify afresh.
_VERIFIABLE = [lambda i: i % 2 == 1, lambda i: i % 2 == 0, lambda i: i % 3 != 2,
               lambda i: i % 3 == 0]
_VERIFIABLE_IDS = ["odd", "even", "two-of-three", "mod3"]
#: (what fails, registration): the actual source's local identity, the
#: forwarder's binding to it, or both, on independent read counters.
_FAILING_READS = [("identity", "direct"), ("identity", "forwarding"),
                  ("binding", "forwarding"), ("both", "forwarding")]


class _ReadFailures:
    """The failing reads of one test, on the given pattern, armed after
    each construction (a construction itself reads strictly, once)."""

    def __init__(self, world, monkeypatch, kind):
        self.counters = []
        self.binding = _FlakyBinding(world.service) if kind in ("binding", "both") else None
        if kind in ("identity", "both"):
            self.counters.append(_IdentityReads(world.service, monkeypatch))
        if self.binding is not None:
            self.counters.append(self.binding)

    def arm(self, fails):
        for counter in self.counters:
            counter.fails = fails


async def _pending_mix(world):
    """An amended settled receipt `a`, a dispatched record `d-1` whose
    dispatch reply was lost, and a reservation `p-1` whose Auth reply was
    lost: each still needs protected uses of the registration."""
    dispatch = await _amended(world)
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "d-1"))["state"] == "dispatching"
    world.authority.faults["metered_reserve"] = ["down"]
    assert (await run(world, world.alice, "p-1"))["state"] == "reserving"
    return dispatch


@pytest.mark.parametrize("kind,registration", _FAILING_READS,
                         ids=[f"{k}-{r}" for k, r in _FAILING_READS])
@pytest.mark.parametrize("fails", _VERIFIABLE, ids=_VERIFIABLE_IDS)
async def test_verified_uses_progress_while_identity_and_binding_failures_stay_active(
        world, monkeypatch, caplog, kind, registration, fails):
    """The regression case, on every retained path. The actual
    source's identity and/or the forwarder's binding is unverifiable on
    the given pattern, which is never switched off. Every protected use
    still reads afresh (never an earlier read), and each unverifiable read
    is reported. Because a use re-reads (boundedly) instead of failing a
    whole step on one unreadable read, recovery is not phase-locked:
    within a bounded number of limit-one passes, across coordinator
    restarts (whose strict construction may itself be refused, visibly,
    with nothing written), the dispatched record is asked once and settles
    once, the reservation is reserved, held, claimed, dispatched once and
    settled once, and the named audit records the amendment once."""
    import logging

    caplog.set_level(logging.WARNING)
    dispatch = await _pending_mix(world)
    owner = world.service.recovery_owner()
    failures = _ReadFailures(world, monkeypatch, kind)
    service = failures.binding or _registration(world, registration)
    asked = []
    status = world.service.status

    async def counted_status(d):
        asked.append(d["dispatch_id"])
        return await status(d)

    monkeypatch.setattr(world.service, "status", counted_status)

    def construct():
        # A restart under the active pattern: construction reads strictly
        # once, so it may be refused (visibly, writing nothing) and retried.
        for _ in range(12):
            failures.arm(fails)
            before = (snapshot_balance(world.store), service_owners(world))
            try:
                return BalanceMetered(world.store, world.cfg, authority=world.authority,
                                      services={SVC: service})
            except ConfigError as exc:
                assert "verifiable local store identity" in str(exc)
                assert (snapshot_balance(world.store), service_owners(world)) == before
        raise AssertionError("construction never verified")

    failures.arm(lambda i: False)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: service})
    failures.arm(fails)

    def done(rid):
        row = row_of(world, world.alice, rid)
        return (row["state"], row["charged_amount"], row["auth_finalized"]) == (
            "settled", PARTIAL, 1)

    passes = 0
    while not (done("d-1") and done("p-1")):
        assert passes < 8, "recovery made no progress under the pattern"
        before = sum(c.count for c in failures.counters)
        await meter.reconcile(limit=1)
        assert sum(c.count for c in failures.counters) > before     # read at this use
        passes += 1
        if passes % 2 == 0:
            meter = construct()                                       # restart
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    d1 = row_of(world, world.alice, "d-1")["dispatch_id"]
    assert asked == [d1, dispatch]                    # once each: no re-ask, no re-run
    assert "unverifiable at this use" in caplog.text   # live throughout, each read reported
    assert "names no verifiable store" not in caplog.text
    assert "names another source or store" not in caplog.text
    assert dispatcher_of(world, world.alice, "d-1") == (True, owner)
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    assert ops(world, "capture") == len(world.service.work_runs) == 3
    assert len(set(world.service.work_runs)) == 3
    assert_consistent(world)


@pytest.mark.parametrize("kind,registration", _FAILING_READS,
                         ids=[f"{k}-{r}" for k, r in _FAILING_READS])
async def test_a_persistently_unverifiable_identity_or_binding_is_refused_visibly(
        world, monkeypatch, caplog, kind, registration):
    """Every read unverifiable: every protected use is refused and reported,
    on every pass and across restarts of recovery. Nothing is asked,
    reserved, claimed, dispatched, charged or reviewed; holds, the
    recorded dispatcher and the notice are kept. Then the failures do not
    stop but become intermittent: the same work completes once."""
    import logging

    caplog.set_level(logging.WARNING)
    dispatch = await _pending_mix(world)
    owner = world.service.recovery_owner()
    failures = _ReadFailures(world, monkeypatch, kind)
    service = failures.binding or _registration(world, registration)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: service})
    asked = []
    status = world.service.status

    async def counted_status(d):
        asked.append(d["dispatch_id"])
        return await status(d)

    monkeypatch.setattr(world.service, "status", counted_status)
    failures.arm(lambda i: True)
    ledger, calls = snapshot_balance(world.store), list(world.authority.calls)
    held = row_of(world, world.alice, "d-1")["hold_id"]
    for _ in range(3):
        caplog.clear()
        await meter.reconcile(limit=10)
        assert (await meter.review_evidence(dispatch))["blocked"] == 1
        assert f"service {SVC} names no verifiable store" in caplog.text
        assert f"(read {BalanceMetered.IDENTITY_READS} of {BalanceMetered.IDENTITY_READS})" \
            in caplog.text
        assert snapshot_balance(world.store) == ledger
        assert world.authority.calls == calls
        assert asked == []
        assert row_of(world, world.alice, "d-1")["hold_id"] == held
        assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
    assert dispatcher_of(world, world.alice, "d-1") == (True, owner)
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    failures.arm(lambda i: i % 2 == 0)                 # still failing, now intermittently
    for _ in range(4):
        await meter.reconcile(limit=10)
    for rid in ("d-1", "p-1"):
        row = row_of(world, world.alice, rid)
        assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
            "settled", PARTIAL, 1), rid
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert ops(world, "capture") == len(world.service.work_runs) == 3
    assert_consistent(world)


@pytest.mark.parametrize("kind,registration", _FAILING_READS,
                         ids=[f"{k}-{r}" for k, r in _FAILING_READS])
@pytest.mark.parametrize("fails", [lambda i: i % 4 != 3, lambda i: i % 5 < 3],
                         ids=["three-of-four", "runs-of-three"])
async def test_longer_unverifiable_runs_stay_safe_whatever_the_progress(
        world, monkeypatch, kind, registration, fails):
    """Runs of unverifiable reads as long as `IDENTITY_READS` can refuse a
    use; progress is then not promised, but safety is: across passes and
    audits, nothing runs or is charged twice, a hold is only released by
    settlement, an incident is never duplicated and the ledger stays
    consistent."""
    dispatch = await _pending_mix(world)
    failures = _ReadFailures(world, monkeypatch, kind)
    service = failures.binding or _registration(world, registration)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: service})
    failures.arm(fails)
    for _ in range(6):
        await meter.reconcile(limit=1)
        result = await meter.review_evidence(dispatch)
        assert result["consistent"] == 0                   # never a clean check
        assert len(list_incidents(world.store, CORRECTOR, state=None)) <= 1
        assert len(set(world.service.work_runs)) == len(world.service.work_runs)
        assert ops(world, "capture") <= len(world.service.work_runs)
        for rid in ("d-1", "p-1"):
            row = row_of(world, world.alice, rid)
            if row["state"] == "settled":
                assert row["charged_amount"] == PARTIAL
            elif row["hold_id"] is not None:
                hold = world.store.db.execute("SELECT status FROM holds WHERE hold_id = ?",
                                              (row["hold_id"],)).fetchone()
                assert hold["status"] == "open", rid
        assert_consistent(world)


class _FlakyBinding(GatedService):
    """A forwarding registration whose binding to its actual source
    (`bound_source`) is unverifiable on read `i` when `fails(i)`, set after
    construction. The actual source's identity and connection stay valid."""

    def __init__(self, inner):
        super().__init__(inner)
        self.count, self.fails = 0, (lambda i: False)

    @property
    def bound_source(self):
        i, self.count = self.count, self.count + 1
        if self.fails(i):
            raise sqlite3.OperationalError("synthetic: forwarding binding unreadable")
        return self.inner


@pytest.mark.parametrize("registration", ["direct", "forwarding"])
@pytest.mark.parametrize("fails", [*_INTERMITTENT, lambda i: True],
                         ids=[*_INTERMITTENT_IDS, "always"])
async def test_former_identity_hook_failures_cannot_lockstep_valid_work(
        world, monkeypatch, caplog, registration, fails):
    """The regression case through the supported fixed registration:
    after registration, the ACTUAL source's former identity hook
    (`recovery_owner`) fails on the given pattern, for the whole test, while
    its local identity and store binding stay valid. One reader, limit=1.
    The hook is never consulted for a protected use, so it cannot phase-lock
    the work: the queued amendment is reviewed once and the dispatched
    record is asked about and settled once, while the actual identity is
    still read and checked at every use."""
    import logging

    caplog.set_level(logging.WARNING)
    dispatch = await _amended(world)
    owner = world.service.recovery_owner()
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "d-1"))["state"] == "dispatching"
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: _registration(world, registration)})
    asked = []
    status = world.service.status

    async def counted_status(d):
        asked.append(d["dispatch_id"])
        return await status(d)

    monkeypatch.setattr(world.service, "status", counted_status)
    hook = _HookFailures(world.service, monkeypatch, fails)
    reads = _IdentityReads(world.service, monkeypatch)
    # The failure pattern is live: the hook itself fails as configured.
    if fails(0):
        with pytest.raises(sqlite3.OperationalError):
            world.service.recovery_owner()
    else:
        assert world.service.recovery_owner() == owner
    called = hook.count
    before = reads.count
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert reads.count > before                               # checked at this use
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    before = reads.count
    await meter.reconcile(limit=1)
    assert reads.count > before                               # pending work: checked
    await meter.reconcile(limit=1)                            # bounded: at most two ticks
    row = row_of(world, world.alice, "d-1")
    assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
        "settled", PARTIAL, 1)
    # Review asks about the amended dispatch once; reconciliation asks about
    # the dispatched record once. Nothing else, nothing twice.
    assert asked == [dispatch, row["dispatch_id"]]
    assert dispatcher_of(world, world.alice, "d-1") == (True, owner)
    # Still under the pattern: nothing more to do, nothing done twice.
    for _ in range(3):
        await meter.reconcile(limit=1)
    assert asked == [dispatch, row["dispatch_id"]]
    assert hook.count == called                               # never a protected-use input
    assert "names no verifiable store" not in caplog.text
    assert "unverifiable at this use" not in caplog.text
    assert len(list_incidents(world.store, CORRECTOR, state=None)) == 1
    assert ops(world, "capture") == len(world.service.work_runs) == 2
    assert_consistent(world)


@pytest.mark.parametrize("registration", ["direct", "forwarding"])
@pytest.mark.parametrize("fails", _INTERMITTENT, ids=_INTERMITTENT_IDS)
async def test_fair_progress_under_real_intermittent_source_failures(
        world, monkeypatch, caplog, registration, fails):
    """Mixed load with real intermittent source failures, never restored.
    The actual source's `status` fails on the pattern; a dispatched record
    awaits it, a reservation's Auth is down for the whole test, and a second
    source can never answer `status` for its own amended receipt. The
    recovery loop (pending reconciliation only) and operator-directed named
    audits running alongside it both progress. Each failure is reported and
    retried. The identity, stable throughout, is read again at every use.
    Nothing is executed, charged or flagged twice, and every durable notice
    stays visible, consumed by nothing."""
    import logging

    caplog.set_level(logging.WARNING)
    await metered_grant(world, world.alice, service=OTHER_SVC)
    dispatch = await _amended(world)
    owner = world.service.recovery_owner()
    assert (await run(world, world.alice, "o-1", quote="quote-other"))["state"] == "settled"
    other = row_of(world, world.alice, "o-1")["dispatch_id"]
    world.other_service.amend_usage(other, 3, "succeeded")
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "d-1"))["state"] == "dispatching"
    world.authority.faults["metered_reserve"] = ["down"] * 100_000
    assert (await run(world, world.alice, "p-1"))["state"] == "reserving"

    async def never_answers(d):
        await asyncio.Event().wait()

    monkeypatch.setattr(world.other_service, "status", never_answers)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: _registration(world, registration),
                                     OTHER_SVC: world.other_service})
    meter.RECOVERY_INTERVAL = 0.02
    meter.RECOVERY_ITEM_TIMEOUT = 0.03

    def noticed(service):
        return {n[1] for n in service.evidence_notices()}

    assert dispatch in noticed(world.service)
    assert other in noticed(world.other_service)

    # Real intermittent failures of the source's operation, never restored.
    counts = {"status": 0}
    failed = {"status": 0}
    status = world.service.status

    def failing(op):
        i = counts[op]
        counts[op] += 1
        if fails(i):
            failed[op] += 1
            return True
        return False

    async def flaky_status(d):
        if failing("status"):
            raise RpcError("unavailable", "synthetic: source unavailable")
        return await status(d)

    monkeypatch.setattr(world.service, "status", flaky_status)
    # The former identity hook fails on the same pattern, never restored:
    # it is no input of any protected use, so it cannot phase-lock the loop.
    hook = _HookFailures(world.service, monkeypatch, fails)
    reads = _IdentityReads(world.service, monkeypatch)

    schedule: list[str] = []
    work: list[tuple[int, int]] = []                # (examined, limit) of each pass
    reconcile = meter.reconcile

    async def counted_reconcile(*, limit):
        schedule.append("reconcile")
        result = await reconcile(limit=limit)
        work.append((result["examined"], limit))
        return result

    monkeypatch.setattr(meter, "reconcile", counted_reconcile)

    def incidents():
        return list_incidents(world.store, CORRECTOR, state=None)

    audits: list[dict] = []

    async def audit_until_flagged():
        # The operator-directed audit, retried by name; no reader, no queue.
        while True:
            result = await meter.review_evidence(dispatch)
            audits.append(result)
            assert result["consistent"] == 0 and result["blocked"] == 0, result
            if result["flagged"]:
                return
            await asyncio.sleep(0.005)

    def done():
        row = row_of(world, world.alice, "d-1")
        return (incidents() != [] and row["state"] == "settled" and row["auth_finalized"]
                and schedule.count("reconcile") >= 3)

    meter.start_recovery()
    try:
        auditor = asyncio.create_task(audit_until_flagged())
        await _until(done)
        await asyncio.wait_for(auditor, 5.0)
        # The source that never answers: refused visibly as unavailable, kept.
        assert (await meter.review_evidence(other))["unavailable"] == 1
    finally:
        await meter.stop_recovery()
    # Asserted under the failure pattern: nothing restored first.
    assert [(i["service_id"], i["kind"]) for i in incidents()] == [(SVC, "additional_evidence")]
    assert sum(a["flagged"] for a in audits) == 1
    assert dispatch in noticed(world.service)                 # visible, never consumed
    assert other in noticed(world.other_service)
    if failed["status"]:
        assert ("status unknown" in caplog.text
                or any(a["unavailable"] for a in audits)), caplog.text
    assert "names no verifiable store" not in caplog.text
    assert "names another source or store" not in caplog.text
    assert reads.count >= len(audits)                         # read again at every use
    assert work and all(done <= limit for done, limit in work), work   # bounded passes
    assert world.service.store_id == owner
    assert hook.count == 0                    # the failing hook was never a protected-use input
    d1 = row_of(world, world.alice, "d-1")
    assert (d1["charged_amount"], dispatcher_of(world, world.alice, "d-1")) == (
        PARTIAL, (True, owner))
    pending = row_of(world, world.alice, "p-1")
    assert (pending["state"], pending["hold_id"]) == ("reserving", None)
    assert ops(world, "capture") == 3                         # a, o-1 and d-1, once each
    assert len(world.service.work_runs) == 2                  # a and d-1, once each
    # Repeated audits under the pattern never add an incident or a charge.
    for _ in range(3):
        result = await meter.review_evidence(dispatch)
        assert result["consistent"] == 0 and result["blocked"] == 0, result
    assert len(incidents()) == 1 and ops(world, "capture") == 3
    world.authority.faults["metered_reserve"] = []
    assert_consistent(world)


@pytest.mark.parametrize("registration", ["direct", "forwarding"])
@pytest.mark.parametrize("change", ["absent", "malformed", "unreadable", "another-store",
                                    "unbound"])
async def test_registration_requires_the_actual_source_identity_and_binding(
        world, monkeypatch, registration, change):
    """At registration the reader's ACTUAL source must hold a valid local
    store identity, equal to its declared owner and the durable claim, and
    an opened store connection, or the coordinator is refused before
    anything is claimed or changed, even while its `recovery_owner` hook
    still names the right store. Durable notices are kept throughout and the
    amendment is audited by name once a valid registration exists."""
    dispatch = await _amended(world)
    owner = world.service.recovery_owner()
    monkeypatch.setattr(world.service, "recovery_owner", lambda: owner)   # declared: correct
    if change == "unbound":
        monkeypatch.setattr(world.service, "db", None)
    elif change == "absent":
        monkeypatch.delattr(world.service, "store_id")
    else:
        monkeypatch.setattr(world.service, "store_id", {
            "malformed": "not a store id!", "unreadable": _UnreadableIdentity(),
            "another-store": world.other_service.store_id}[change])
    ledger, owners = snapshot_balance(world.store), service_owners(world)
    with pytest.raises(ConfigError, match="verifiable local store identity"):
        BalanceMetered(world.store, world.cfg, authority=world.authority,
                       services={SVC: _registration(world, registration)})
    assert (snapshot_balance(world.store), service_owners(world)) == (ledger, owners)
    monkeypatch.undo()
    notices = world.service.evidence_notices()
    assert dispatch in {n[1] for n in notices}
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: _registration(world, registration)})
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert world.service.evidence_notices() == notices        # consumed by nothing
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    assert ops(world, "capture") == 1
    assert_consistent(world)


@pytest.mark.parametrize("pattern", [
    "source-first", "absent-first", "missing-first", "raise-then-absent", "absent-then-raise",
])
async def test_alternating_absent_binding_progresses_on_both_retained_paths(
        world, monkeypatch, caplog, pattern):
    """After registration, the forwarder's `bound_source` alternates
    between the registered source and an ABSENT reference (None, or the
    attribute missing), in both starting orders, optionally interleaved
    with a raising read. The fault is never switched off. An absent
    reference names no source: it is unverifiable at that read (reported,
    read again, boundedly), never a positively changed binding. So the
    consecutive ownership checks of pending recovery and of an explicit
    `review_evidence(dispatch_id)` each verify, and both paths reach
    status: the amendment is flagged once, the dispatched record is asked
    once and settles once, the reservation completes once, and another
    healthy source's work progresses alongside."""
    import logging

    caplog.set_level(logging.WARNING)

    missing, broken = "missing", "broken"

    class AlternatingBinding(GatedService):
        def __init__(self, inner):
            super().__init__(inner)
            self.count, self.absent_reads, self.reads = 0, 0, (lambda i: inner)

        @property
        def bound_source(self):
            i, self.count = self.count, self.count + 1
            value = self.reads(i)
            if value is None or value is missing:
                self.absent_reads += 1
            if value is missing:
                raise AttributeError("synthetic: bound_source absent")
            if value is broken:
                raise sqlite3.OperationalError("synthetic: bound_source unreadable")
            return value

    src = world.service
    reads = {
        "source-first": lambda i: None if i % 2 else src,
        "absent-first": lambda i: src if i % 2 else None,
        "missing-first": lambda i: src if i % 2 else missing,
        "raise-then-absent": lambda i: (broken, None, src)[i % 3],
        "absent-then-raise": lambda i: (None, broken, src)[i % 3],
    }[pattern]

    await metered_grant(world, world.alice, service=OTHER_SVC)
    world.other_service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "o-1", quote="quote-other"))["state"] == "dispatching"
    dispatch = await _pending_mix(world)
    owner = world.service.recovery_owner()
    binding = AlternatingBinding(world.service)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: binding, OTHER_SVC: world.other_service})
    asked = []
    status = world.service.status

    async def counted_status(d):
        asked.append(d["dispatch_id"])
        return await status(d)

    monkeypatch.setattr(world.service, "status", counted_status)
    binding.reads = reads                                   # active from here on, never off
    # Each check verifies, reading the binding afresh and boundedly.
    for _ in range(4):
        before = binding.count
        assert meter._registered(world.store.db, SVC) is binding
        assert 1 <= binding.count - before <= BalanceMetered.IDENTITY_READS
    # Recover unclaimed work while the service can still accept it.
    assert gate_open(world.store, SVC)
    assert row_of(world, world.alice, "p-1")["state"] == "reserving"
    # The pending-recovery path reaches status and completes, bounded.

    def done(rid, charged):
        row = row_of(world, world.alice, rid)
        return (row["state"], row["charged_amount"], row["auth_finalized"]) == (
            "settled", charged, 1)

    passes = 0
    while not (done("d-1", PARTIAL) and done("p-1", PARTIAL) and done("o-1", 5)):
        assert passes < 12, "recovery made no progress under the alternating binding"
        await meter.reconcile(limit=1)
        passes += 1
    d1 = row_of(world, world.alice, "d-1")["dispatch_id"]
    assert asked == [d1]
    # Named review opens an incident. No new claim may cross this gate.
    before = binding.count
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert binding.count > before
    assert asked == [d1, dispatch]
    assert not gate_open(world.store, SVC)
    assert gate_open(world.store, OTHER_SVC)
    snapshots = snapshot_balance(world.store), snapshot_auth(world.auth)
    assert (await run_error(world, world.alice, "m-2")).code == "service_gated"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == snapshots
    # Still under the pattern: nothing more to do, nothing done twice.
    for audit_index in range(3):
        await meter.reconcile(limit=1)
        assert asked == [d1] + [dispatch] * (audit_index + 1)
        result = await meter.review_evidence(dispatch)
        assert asked == [d1] + [dispatch] * (audit_index + 2)
        assert result["blocked"] == 0 and result["consistent"] == 0, result
    assert binding.absent_reads > 0                            # the fault was live
    assert "unverifiable at this use" in caplog.text           # each absent read reported
    assert "names another source or store" not in caplog.text  # never taken as a change
    assert "names no verifiable store" not in caplog.text
    assert dispatcher_of(world, world.alice, "d-1") == (True, owner)
    assert [(i["service_id"], i["kind"]) for i in list_incidents(
        world.store, CORRECTOR, state=None)] == [(SVC, "additional_evidence")]
    assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
    assert len(world.service.work_runs) == len(set(world.service.work_runs)) == 3
    assert ops(world, "capture") == 4                          # a, d-1, p-1, o-1 once each
    assert not gate_open(world.store, SVC)
    assert_consistent(world)


@pytest.mark.parametrize("absence", ["none", "missing"])
async def test_permanently_absent_binding_is_refused_visibly_on_both_paths(
        world, monkeypatch, caplog, absence):
    """A binding that STAYS absent is still nothing verifiable. Every
    check reads it afresh exactly `IDENTITY_READS` times, reports each read
    and refuses visibly, as unverifiable, not as a changed binding. Neither
    retained path asks, reserves, claims, dispatches, charges or reviews
    anything for it; the hold, recorded dispatcher, immutable receipt and
    notice are kept. Another healthy source progresses meanwhile. When the
    binding is readable again, the same work completes once."""
    import logging

    caplog.set_level(logging.WARNING)

    class AbsentBinding(GatedService):
        def __init__(self, inner):
            super().__init__(inner)
            self.count, self.absent = 0, False

        @property
        def bound_source(self):
            self.count += 1
            if not self.absent:
                return self.inner
            if absence == "missing":
                raise AttributeError("synthetic: bound_source absent")
            return None

    await metered_grant(world, world.alice, service=OTHER_SVC)
    world.other_service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "o-1", quote="quote-other"))["state"] == "dispatching"
    dispatch = await _pending_mix(world)
    owner = world.service.recovery_owner()
    binding = AbsentBinding(world.service)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: binding, OTHER_SVC: world.other_service})
    asked = []
    status = world.service.status

    async def counted_status(d):
        asked.append(d["dispatch_id"])
        return await status(d)

    monkeypatch.setattr(world.service, "status", counted_status)
    binding.absent = True
    rows = {rid: tuple(row_of(world, world.alice, rid)) for rid in ("a", "d-1", "p-1")}
    held = row_of(world, world.alice, "d-1")["hold_id"]
    runs = list(world.service.work_runs)
    for _ in range(3):
        caplog.clear()
        before = binding.count
        assert meter._registered(world.store.db, SVC) is None
        assert binding.count - before == BalanceMetered.IDENTITY_READS   # bounded re-reads
        assert meter.dispatcher_service(world.alice.account_id, "d-1") is None
        assert (await meter.review_evidence(dispatch))["blocked"] == 1
        await meter.reconcile(limit=10)
        assert f"service {SVC} names no verifiable store" in caplog.text
        assert f"(read {BalanceMetered.IDENTITY_READS} of {BalanceMetered.IDENTITY_READS})" \
            in caplog.text
        assert "names another source or store" not in caplog.text
        assert asked == []
        assert {rid: tuple(row_of(world, world.alice, rid)) for rid in rows} == rows
        assert world.service.work_runs == runs
        hold = world.store.db.execute("SELECT status FROM holds WHERE hold_id = ?",
                                      (held,)).fetchone()
        assert hold["status"] == "open"
        assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
        assert dispatcher_of(world, world.alice, "d-1") == (True, owner)
        assert list_incidents(world.store, CORRECTOR, state=None) == []
    other = row_of(world, world.alice, "o-1")                  # a healthy source: progressed
    assert (other["state"], other["charged_amount"], other["auth_finalized"]) == (
        "settled", 5, 1)
    binding.absent = False
    for _ in range(3):
        await meter.reconcile(limit=10)
    for rid in ("d-1", "p-1"):
        row = row_of(world, world.alice, rid)
        assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
            "settled", PARTIAL, 1), rid
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert asked == [row_of(world, world.alice, "d-1")["dispatch_id"], dispatch]
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    assert len(world.service.work_runs) == len(set(world.service.work_runs)) == 3
    assert ops(world, "capture") == 4
    assert_consistent(world)


@pytest.mark.parametrize("pattern", [
    "always-other-store", "always-foreign-object", "absent-then-other", "other-then-absent",
])
async def test_a_positively_changed_binding_is_still_refused_at_once(
        world, monkeypatch, caplog, pattern):
    """Binding boundary: only ABSENCE is unverifiable. A present reference to
    any other object (another genuine store, or a foreign object) is a
    changed binding, refused at once without a further read, even when it
    alternates with an absent reference in either order. Neither retained
    path reaches status; holds, the recorded dispatcher and notices are
    kept. No stale identity is used. Restored, the work completes once."""
    import logging

    caplog.set_level(logging.WARNING)
    other_store, foreign = world.other_service, object()

    class ChangedBinding(GatedService):
        def __init__(self, inner):
            super().__init__(inner)
            self.count, self.reads = 0, (lambda i: inner)

        @property
        def bound_source(self):
            i, self.count = self.count, self.count + 1
            return self.reads(i)

    reads = {
        "always-other-store": lambda i: other_store,
        "always-foreign-object": lambda i: foreign,
        "absent-then-other": lambda i: other_store if i % 2 else None,
        "other-then-absent": lambda i: None if i % 2 else other_store,
    }[pattern]
    dispatch = await _pending_mix(world)
    owner = world.service.recovery_owner()
    binding = ChangedBinding(world.service)
    meter = BalanceMetered(world.store, world.cfg, authority=world.authority,
                           services={SVC: binding})
    asked = []
    status = world.service.status

    async def counted_status(d):
        asked.append(d["dispatch_id"])
        return await status(d)

    monkeypatch.setattr(world.service, "status", counted_status)
    binding.reads = reads
    ledger, calls = snapshot_balance(world.store), list(world.authority.calls)
    held = row_of(world, world.alice, "d-1")["hold_id"]
    for _ in range(3):
        caplog.clear()
        before = binding.count
        assert meter._registered(world.store.db, SVC) is None
        # Refused at the first present mismatch: at most one absent read first.
        expected = (1,) if pattern.startswith("always") else (1, 2)
        assert binding.count - before in expected
        assert (await meter.review_evidence(dispatch))["blocked"] == 1
        await meter.reconcile(limit=10)
        assert "names another source or store" in caplog.text
        assert f"service {SVC} names no verifiable store" in caplog.text
        assert snapshot_balance(world.store) == ledger
        assert world.authority.calls == calls
        assert asked == []
        assert not other_store.work_runs
        assert row_of(world, world.alice, "d-1")["hold_id"] == held
        assert [n[1] for n in world.service.evidence_notices()] == [dispatch]
        assert dispatcher_of(world, world.alice, "d-1") == (True, owner)
        assert list_incidents(world.store, CORRECTOR, state=None) == []
    binding.reads = lambda i: world.service
    for _ in range(3):
        await meter.reconcile(limit=10)
    for rid in ("d-1", "p-1"):
        row = row_of(world, world.alice, rid)
        assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
            "settled", PARTIAL, 1), rid
    assert (await meter.review_evidence(dispatch))["flagged"] == 1
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR, state=None)] == [
        "additional_evidence"]
    assert ops(world, "capture") == len(world.service.work_runs) == 3
    assert_consistent(world)
