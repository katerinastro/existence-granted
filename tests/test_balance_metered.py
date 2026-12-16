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
import sqlite3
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
from common.metered_intent import (
    DISPATCH_FIELDS,
    InvalidMeteredIntent,
    check_statements,
    dispatch_digest,
    dispatch_id,
    metered_digest,
)
from common.purchase_intent import purchase_digest
from common.redact import PLACEHOLDER, default_redactor
from common.sockrpc import CallContext, RpcClient, RpcError
from services.auth_service.accounts import create_account, create_execution
from services.auth_service.service import AuthService
from services.balance_service.errors import InvalidRequest, NotAuthorized, SetupConflict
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
from services.balance_service.metered_schema import METERED_TABLES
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
from services.log_service.service import BALANCE_EVENT_TYPES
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


async def metered_grant(w, who: Payer, max_total: int, *, service=SVC, **extra) -> dict:
    return await w.auth.create_grant(ctx(w.cfg, Role.DASH), {
        "capability": BALANCE_METERED_CAPABILITY, "account_id": who.account_id,
        "asset_code": ASSET, "service_id": service, "max_total_subunits": max_total, **extra,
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
        for t in ("grants", "metered_authorizations", "metered_grant_limits")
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
    return w.auth.store.metered_limits((grant or w.grant)["grant_id"])["committed_subunits"]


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
    w.grant = await metered_grant(w, alice, 5 * UNIT)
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
                              "asset_code": ASSET, "service_id": SVC,
                              "max_total_subunits": UNIT}),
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
    limits = world.auth.store.metered_limits(world.grant["grant_id"])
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
    limits = world.auth.store.metered_limits(world.grant["grant_id"])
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
    await metered_grant(world, world.alice, 100 * UNIT)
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
    # The verified cost is recorded in full, separately from the charge.
    assert (inc["max_amount"], inc["actual_cost"], inc["charged_amount"],
            inc["unfunded_amount"]) == (MAX, OVER, MAX, OVER - MAX)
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
                "DELETE FROM metered_incidents"):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(store.db) as conn:
                conn.execute(sql)

    # Every event Balance wrote is an existing type: the Trusted Log's
    # Balance allowlist is unchanged and accepts all of them.
    types = {r[0] for r in store.db.execute("SELECT event_type FROM audit_outbox")}
    assert types <= BALANCE_EVENT_TYPES
    assert len(BALANCE_EVENT_TYPES) == 8


async def test_open_incident_blocks_new_risky_dispatch_until_resolved(world):
    alice, bob, store = world.alice, world.bob, world.store
    await metered_grant(world, bob, 10 * UNIT)
    assert (await run(world, alice, "m-1", ref="q-over"))["state"] == "settled"
    assert not gate_open(store, SVC)
    before = snapshot_balance(store), snapshot_auth(world.auth)
    # Scope: the whole service, every account; nothing is recorded.
    for who, rid in ((alice, "m-2"), (bob, "b-1")):
        assert (await run_error(world, who, rid)).code == "service_gated"
    assert (snapshot_balance(store), snapshot_auth(world.auth)) == before
    # Another service is not affected.
    await metered_grant(world, alice, UNIT, service=OTHER_SVC)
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
    big = await metered_grant(world, alice, 100 * UNIT)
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
    assert await world.metered.review_evidence() == {
        "examined": 1, "consistent": 1, "flagged": 0, "unavailable": 0,
    }
    ledger = snapshot_balance(store)

    # Genuine late telemetry: appended by the service after settlement.
    late = world.service.amend_usage(row["dispatch_id"], 11, "succeeded")
    for _ in range(2):
        assert (await world.metered.review_evidence())["flagged"] == 1
    incidents = list_incidents(store, CORRECTOR)
    assert [(i["kind"], i["evidence_ref"], i["actual_cost"]) for i in incidents] == [
        ("additional_evidence", late, 11),
    ]

    # A different final statement than the one settled on (tampered answer).
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["status"] = [_first_statement(actual_cost=PARTIAL + 1)]
    assert (await world.metered.review_evidence())["flagged"] == 1
    kinds = sorted(i["kind"] for i in list_incidents(store, CORRECTOR))
    assert kinds == ["additional_evidence", "conflicting_evidence"]

    # Nothing was charged again, and the original receipt is untouched.
    after = snapshot_balance(store)
    for table in ("balances", "operations", "holds", "postings", "audit_outbox"):
        assert after[table] == ledger[table], table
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
    await metered_grant(world, world.bob, 3 * UNIT)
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


async def test_concurrent_activity_respects_limits_and_funds(world):
    views = await asyncio.gather(*(run(world, world.alice, f"m-{i}", ref="q-full")
                                   for i in range(4)))
    assert sorted(v["state"] for v in views) == ["denied", "denied", "settled", "settled"]
    assert committed(world) == 2 * MAX                       # 3 * MAX > 5 UNIT

    await metered_grant(world, world.bob, 100 * UNIT)
    results = await asyncio.gather(
        *(run(world, world.bob, f"b-{i}", ref="q-full") for i in range(3)),
        return_exceptions=True,
    )
    settled = [r for r in results if isinstance(r, dict) and r["state"] == "settled"]
    assert len(settled) == 1                                 # 3 UNIT funds cover one maximum
    assert bal(world, "wallet-b")[0] == 3 * UNIT - MAX
    assert_consistent(world)


async def test_settlement_releases_unused_authority_and_invocations_bind(world):
    # 3 * MAX > 5 UNIT, but each settles at PARTIAL, releasing the rest.
    for rid in ("m-1", "m-2", "m-3"):
        assert (await run(world, world.alice, rid))["charged_amount"] == PARTIAL
    assert committed(world) == 3 * PARTIAL
    view = await run(world, world.alice, "m-4", ref="q-full")    # 3 PARTIAL + MAX > 5 UNIT
    assert (view["state"], view["reason"]) == ("denied", "grant_exhausted")
    limits = world.auth.store.metered_limits(world.grant["grant_id"])
    assert (limits["invocations_used"], limits["remaining_subunits"]) == (
        3, 5 * UNIT - 3 * PARTIAL,
    )
    # One invocation per reservation, never returned, even at zero cost.
    await metered_grant(world, world.bob, 10 * UNIT, max_invocations=1)
    assert (await run(world, world.bob, "b-1", ref="q-zero"))["charged_amount"] == 0
    view = await run(world, world.bob, "b-2")
    assert (view["state"], view["reason"]) == ("denied", "grant_exhausted")
    assert bal(world, "wallet-b") == (3 * UNIT, 0, 3 * UNIT)
    assert_consistent(world)


async def test_funds_are_checked_before_authority_and_at_the_hold(world):
    await metered_grant(world, world.bob, 10 * UNIT)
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
            "max_total_subunits": 10 * UNIT, **extra,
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
            "asset_code": ASSET, "service_id": SVC, "max_total_subunits": UNIT}
    for extra in ({"max_spend_usd": 5.0}, {"delegatable": True}, {"scope": {"x": 1}},
                  {"max_total_subunits": 1.5}, {"max_total_subunits": 0},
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
    await metered_grant(world, bob, 3 * UNIT)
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
        "UPDATE metered_grant_limits SET max_total_subunits = 1",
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
# Schema migration and the shared intent
# --------------------------------------------------------------------------


def test_version_4_balance_database_gains_metered_settlement(tmp_path):
    path = tmp_path / "balance.db"
    store = BalanceStore(path)
    store.define_asset(ADMIN, ASSET)
    store.open_account(ADMIN, "wallet-x", asset_code=ASSET, owner_ref="someone")
    store.issue(FUNDER, "fund-x", asset_code=ASSET, amount=UNIT,
                to_account_id="wallet-x", funding_ref="funding-x")
    with transaction(store.db) as conn:
        for table in METERED_TABLES:
            conn.execute(f"DROP TABLE {table}")
        conn.execute("PRAGMA user_version = 4")
    before = [tuple(r) for r in store.db.execute("SELECT * FROM operations ORDER BY seq")]
    store.close()

    reopened = BalanceStore(path)
    try:
        assert reopened.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 5
        for table in METERED_TABLES:
            assert reopened.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        assert [tuple(r) for r in reopened.db.execute(
            "SELECT * FROM operations ORDER BY seq")] == before
        assert reopened.get_balance(SYSTEM, "wallet-x")["posted"] == UNIT
        assert reopened.verify()["ok"] is True
    finally:
        reopened.close()
    BalanceStore.open_read_only(path).close()


def test_metered_migration_is_all_or_nothing(tmp_path):
    path = tmp_path / "balance.db"
    store = BalanceStore(path)
    store.define_asset(ADMIN, ASSET)
    with transaction(store.db) as conn:
        for table in METERED_TABLES[:-1]:
            conn.execute(f"DROP TABLE {table}")
        # metered_quotes is left in place: creating it again must fail and
        # roll the whole migration back.
        conn.execute("PRAGMA user_version = 4")
    store.close()
    with pytest.raises(sqlite3.OperationalError):
        BalanceStore(path)
    probe = sqlite3.connect(path)
    try:
        assert probe.execute("PRAGMA user_version").fetchone()[0] == 4
        names = {r[0] for r in probe.execute("SELECT name FROM sqlite_master")}
        assert not {"metered_requests", "metered_incidents", "metered_reconcile_cursor"} & names
    finally:
        probe.close()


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
                       account_id=account, asset_code=ASSET, service_id=SVC,
                       max_total_subunits=5 * UNIT)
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
