"""Fixed-price purchases: Auth authorization + Balance funds + a synthetic service.

Everything is synthetic: generated Auth account ids, a fictional asset code,
invented wallet, offer and service ids, synthetic uids, loopback IPs and a
synthetic trusted service with an in-memory catalog of opaque answers. No real
funds, provider, external API, deployment or configuration activation.

Harness, as in tests/test_balance_transfers.py: Auth's handlers are called
in-process with a kernel-shaped CallContext and Auth's own uid policy applied
first (DirectAuth), with fault injection ("down": never reaches Auth; "lost":
Auth commits, the reply is lost). The synthetic service has its own durable
store and its own fault injection (see services/synthetic_service).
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
    BALANCE_PURCHASE_CAPABILITY,
    BALANCE_READ_CAPABILITY,
    BALANCE_TRANSFER_CAPABILITY,
    ConfigError,
    Mode,
    Role,
    balance_account_purchases_enabled,
)
from common.dbutil import transaction, utc_now
from common.purchase_intent import (
    ORDER_FIELDS,
    InvalidPurchaseIntent,
    fulfillment_id,
    order_digest,
    purchase_digest,
)
from common.redact import PLACEHOLDER, default_redactor
from common.sockrpc import CallContext, RpcClient, RpcError
from common.transfer_intent import intent_digest
from services.auth_service.accounts import create_account, create_execution
from services.auth_service.service import AuthService
from services.balance_service.errors import InvalidRequest, NotAuthorized, SetupConflict
from services.balance_service.purchases import (
    PURCHASE_VERBS,
    BalancePurchases,
    build_purchase_server,
    check_account_purchases_config,
    define_offer,
    retire_offer,
)
from services.balance_service.store import (
    CAP_ISSUE,
    CAP_SETUP,
    CAP_SYSTEM,
    SCHEMA_VERSION,
    BalanceStore,
    TrustedCaller,
)
from services.balance_service.transfers import BalanceTransfers
from services.synthetic_service.fulfillment import SyntheticFulfillmentService

ROOT = Path(__file__).resolve().parent.parent
RESOURCE_ID = "synthetic-host-1"
ASSET = "SYNTH"
OTHER_ASSET = "SYNTHB"
UNIT = 10**9
PRICE = 2 * UNIT + 7
IP = "127.0.0.1"
SVC = "synthetic-svc"
OTHER_SVC = "other-svc"
ANSWER = "synthetic answer 42"

ADMIN = TrustedCaller("synthetic-owner", capabilities=frozenset({CAP_SETUP}))
FUNDER = TrustedCaller(
    "synthetic-funding-system", actor="synthetic-owner", capabilities=frozenset({CAP_ISSUE}),
)
SYSTEM = TrustedCaller("synthetic-auditor", capabilities=frozenset({CAP_SYSTEM}))

AUTH_PURCHASE_VERBS = (
    "purchase_reserve", "purchase_claim", "purchase_cancel",
    "purchase_complete", "purchase_release",
)
FORBIDDEN_KEYS = frozenset({
    "account_id", "execution_id", "token", "token_id", "reservation_id",
    "intent_digest", "owner_ref", "initiator", "grant_id", "fulfillment_id", "content",
})


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def distinct_uids() -> dict[Role, int]:
    return {role: 23_000 + i for i, role in enumerate(Role)}


def enable(cfg, **balance):
    raw = dict(cfg.raw)
    raw["resources"] = {RESOURCE_ID: {"type": "agent_host"}}
    raw["balance"] = {"account_purchases": True, **balance}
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

    async def purchase_call(self, verb, **args):
        return await self._call(verb, args)

    async def transfer_call(self, verb, **args):
        return await self._call(verb, args)


class GatedService:
    """Wraps the synthetic service; the next `fulfill` call can be held at
    the door (before reaching the service) for deterministic interleaving."""

    def __init__(self, inner: SyntheticFulfillmentService) -> None:
        self.inner = inner
        self.service_id = inner.service_id
        self.gates: list[tuple[asyncio.Event, asyncio.Event]] = []

    def gate(self):
        pair = (asyncio.Event(), asyncio.Event())
        self.gates.append(pair)
        return pair

    async def fulfill(self, order):
        if self.gates:
            reached, release = self.gates.pop(0)
            reached.set()
            await release.wait()
        return await self.inner.fulfill(order)

    async def result(self, order):
        return await self.inner.result(order)


class TamperingService:
    """Wraps the synthetic service, which still runs for real; each queued
    rewrite replaces the next genuine answer of that verb (deterministic)."""

    def __init__(self, inner: SyntheticFulfillmentService) -> None:
        self.inner = inner
        self.service_id = inner.service_id
        self.rewrites: dict[str, list] = {"fulfill": [], "result": []}

    async def _call(self, name, order):
        answer = await getattr(self.inner, name)(order)
        pending = self.rewrites[name]
        return pending.pop(0)(answer) if pending else answer

    async def fulfill(self, order):
        return await self._call("fulfill", order)

    async def result(self, order):
        return await self._call("result", order)


OTHER_FID = "ful_" + "0" * 40
OTHER_DIGEST = "0" * 64


def _without(key):
    return lambda answer: {k: v for k, v in answer.items() if k != key}


def _with(**values):
    return lambda answer: {**answer, **values}


#: Malformed or uncorrelated variants of a genuine service answer.
ANSWER_REWRITES = {
    "no_fulfillment_id": _without("fulfillment_id"),
    "no_order_digest": _without("order_digest"),
    "other_fulfillment_id": _with(fulfillment_id=OTHER_FID),
    "other_order_digest": _with(order_digest=OTHER_DIGEST),
    "fulfillment_id_not_text": _with(fulfillment_id=None),
    "extra_field": _with(amount=1),
    "outcome_not_text": _with(outcome=["succeeded"]),
    "unknown_outcome": _with(outcome="done"),
    "not_an_object": lambda answer: [answer],
    "nothing": lambda answer: None,
}


@dataclass
class Buyer:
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


async def new_buyer(auth: AuthService, cfg, wallet: str) -> Buyer:
    with transaction(auth.store.db) as conn:
        account_id = create_account(conn, created_by="OWNER")
        execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
    token = await issue(auth, cfg, account_id, execution_id, BALANCE_PURCHASE_CAPABILITY)
    return Buyer(account_id, execution_id, token, wallet)


async def purchase_grant(w, who: Buyer, *, service=SVC, **extra) -> dict:
    return await w.auth.create_grant(ctx(w.cfg, Role.DASH), {
        "capability": BALANCE_PURCHASE_CAPABILITY, "account_id": who.account_id,
        "asset_code": ASSET, "service_id": service, **extra,
    })


def snapshot_balance(store: BalanceStore) -> dict[str, list[tuple]]:
    tables = ("accounts", "balances", "operations", "postings", "posting_lines", "holds",
              "audit_outbox", "purchase_offers", "purchase_requests", "transfer_requests")
    return {
        t: [tuple(r) for r in store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in tables
    }


def snapshot_auth(auth: AuthService) -> dict[str, list[tuple]]:
    return {
        t: [tuple(r) for r in auth.store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in ("grants", "purchase_authorizations", "wallet_permissions",
                  "transfer_authorizations")
    }


def snapshot_service(svc: SyntheticFulfillmentService) -> dict[str, list[tuple]]:
    return {
        t: [tuple(r) for r in svc.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in ("fulfillments", "results")
    }


def bal(w, wallet: str) -> tuple[int, int, int]:
    b = w.store.get_balance(SYSTEM, wallet)
    return b["posted"], b["held"], b["available"]


def auth_row(w, who: Buyer, request_id: str):
    return w.auth.store.db.execute(
        "SELECT * FROM purchase_authorizations WHERE account_id = ? AND request_id = ?",
        (who.account_id, request_id),
    ).fetchone()


def count(store: BalanceStore, table: str) -> int:
    return store.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


async def buy(w, who, request_id, *, offer="offer-basic", ref="q-known", source=None,
              token=None, **extra):
    return await w.purchases.purchase_submit(ctx(w.cfg, Role.DASH), {
        "token": token if token is not None else who.token, "source_ip": IP,
        "request_id": request_id, "from_account_id": source or who.wallet,
        "offer_id": offer, "request_ref": ref, **extra,
    })


async def buy_error(w, *args, **kwargs) -> RpcError:
    with pytest.raises(RpcError) as excinfo:
        await buy(w, *args, **kwargs)
    return excinfo.value


async def verb(w, name, who, request_id, token=None):
    return await getattr(w.purchases, name)(ctx(w.cfg, Role.DASH), {
        "token": token if token is not None else who.token, "source_ip": IP,
        "request_id": request_id,
    })


async def verb_error(w, name, who, request_id, token=None) -> RpcError:
    with pytest.raises(RpcError) as excinfo:
        await verb(w, name, who, request_id, token=token)
    return excinfo.value


def assert_consistent(w) -> None:
    result = w.store.verify()
    assert result["ok"], result["problems"]
    checked = w.purchases.verify_purchases()
    assert checked["ok"], checked["problems"]
    # Conservation: agent and system balances add up to the issued supply.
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


def open_world(w) -> None:
    w.store = BalanceStore(w.db_path)
    w.service = SyntheticFulfillmentService(
        w.svc_path, service_id=SVC,
        offers={"offer-basic": (ASSET, PRICE), "offer-mispriced": (ASSET, PRICE + 1)},
        catalog={"q-known": ANSWER, "q-other": "another synthetic answer", "q-empty": None},
    )
    w.other_service = SyntheticFulfillmentService(
        w.other_svc_path, service_id=OTHER_SVC,
        offers={"offer-other": (ASSET, UNIT)}, catalog={"q-known": "other answer"},
    )
    w.authority = DirectAuth(w.auth, ctx(w.cfg, Role.BALANCE))
    use_services(w, w.service)


def use_services(w, service) -> None:
    w.purchases = BalancePurchases(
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
                 account_transfers=True, account_reads=True)
    auth = AuthService(cfg)
    alice = await new_buyer(auth, cfg, "wallet-a")
    bob = await new_buyer(auth, cfg, "wallet-b")
    w = SimpleNamespace(
        cfg=cfg, auth=auth, alice=alice, bob=bob,
        db_path=tmp_path / "balance" / "balance.db",
        svc_path=tmp_path / "svc" / "svc.db",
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
    store.open_account(ADMIN, "orphan-revenue", asset_code=ASSET, owner_ref="orphan-svc",
                       kind="system")
    define_offer(store, ADMIN, "offer-basic", service_id=SVC, asset_code=ASSET,
                 price=PRICE, beneficiary_account_id="svc-revenue")
    # Balance's offer says PRICE; the service itself sells it at PRICE + 1.
    define_offer(store, ADMIN, "offer-mispriced", service_id=SVC, asset_code=ASSET,
                 price=PRICE, beneficiary_account_id="svc-revenue")
    define_offer(store, ADMIN, "offer-other", service_id=OTHER_SVC, asset_code=ASSET,
                 price=UNIT, beneficiary_account_id="other-revenue")
    define_offer(store, ADMIN, "offer-orphan", service_id="orphan-svc", asset_code=ASSET,
                 price=UNIT, beneficiary_account_id="orphan-revenue")
    store.issue(FUNDER, "fund-a", asset_code=ASSET, amount=10 * UNIT,
                to_account_id="wallet-a", funding_ref="funding-a")
    store.issue(FUNDER, "fund-b", asset_code=ASSET, amount=3 * UNIT,
                to_account_id="wallet-b", funding_ref="funding-b")
    w.supply = 13 * UNIT
    w.grant = await purchase_grant(w, alice)
    yield w
    close_world(w)
    w.auth.store.db.close()


# --------------------------------------------------------------------------
# Off by default; enabling adds exactly the purchase surface
# --------------------------------------------------------------------------


async def test_shipped_config_does_not_enable_purchases(config, tmp_path):
    raw = yaml.safe_load((ROOT / "control-plane/policy/control_plane.yaml").read_text())
    assert "balance" not in raw
    assert not balance_account_purchases_enabled(config)
    with pytest.raises(ConfigError):
        check_account_purchases_config(config)
    store = BalanceStore(tmp_path / "b.db")
    try:
        with pytest.raises(ConfigError):
            BalancePurchases(store, config, services={})
    finally:
        store.close()

    cfg = dataclasses.replace(config, service_uids=distinct_uids())
    cfg = dataclasses.replace(cfg, raw={**cfg.raw, "resources": {RESOURCE_ID: {"type": "agent_host"}}})
    auth = AuthService(cfg)
    try:
        assert auth.balance_purchases_enabled is False
        policy = auth.build_server().policy
        for name in AUTH_PURCHASE_VERBS:
            assert not policy.known_verb(name)
        with transaction(auth.store.db) as conn:
            account_id = create_account(conn, created_by="OWNER")
            execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
        for name, args in (
            ("issue_token", {"capability": BALANCE_PURCHASE_CAPABILITY, "account_id": account_id,
                             "execution_id": execution_id, "bound_ip": IP}),
            ("create_grant", {"capability": BALANCE_PURCHASE_CAPABILITY, "account_id": account_id,
                              "asset_code": ASSET, "service_id": SVC}),
        ):
            with pytest.raises(RpcError) as excinfo:
                await getattr(auth, name)(ctx(cfg, Role.DASH), args)
            assert excinfo.value.code == "bad_request"
        for name in AUTH_PURCHASE_VERBS:
            with pytest.raises(RpcError) as excinfo:
                await getattr(auth, name)(ctx(cfg, Role.BALANCE), {})
            assert excinfo.value.code == "denied"
        assert auth.store.db.execute(
            "SELECT COUNT(*) FROM grants WHERE capability = ?", (BALANCE_PURCHASE_CAPABILITY,)
        ).fetchone()[0] == 0
    finally:
        auth.store.db.close()


async def test_enabling_adds_only_the_purchase_surface(config):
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
        assert enabled.optional_token_capabilities == frozenset({BALANCE_PURCHASE_CAPABILITY})
        assert enabled.balance_transfers_enabled is False
        policy = enabled.build_server().policy
        assert set(policy.verb_uids) == set(before) | set(AUTH_PURCHASE_VERBS)
        for name, allowed in policy.verb_uids.items():
            if name in AUTH_PURCHASE_VERBS:
                assert allowed == {uids[Role.BALANCE]}
            elif name == "introspect":
                assert allowed == before[name] | {uids[Role.BALANCE]}
            else:
                assert allowed == before[name], name
        buyer = await new_buyer(enabled, cfg, "unused")
        for capability in (BALANCE_READ_CAPABILITY, BALANCE_TRANSFER_CAPABILITY, "infer", None):
            result = await enabled.introspect(ctx(cfg, Role.BALANCE), {
                "token": buyer.token, "capability": capability, "source_ip": IP,
            })
            assert result["valid"] is False
    finally:
        enabled.store.db.close()


@pytest.mark.parametrize("value", ["true", 1, None, False, [True]])
def test_enablement_requires_the_boolean_true(config, value):
    cfg = dataclasses.replace(config, raw={**config.raw, "balance": {"account_purchases": value}})
    assert not balance_account_purchases_enabled(cfg)
    with pytest.raises(ConfigError):
        check_account_purchases_config(cfg)
    auth = AuthService(cfg)
    try:
        assert auth.balance_purchases_enabled is False
        assert BALANCE_PURCHASE_CAPABILITY not in auth.optional_token_capabilities
    finally:
        auth.store.db.close()


def test_production_requires_an_exclusive_balance_uid(config):
    uids = distinct_uids()
    prod = enable(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    assert check_account_purchases_config(prod, process_uid=uids[Role.BALANCE]) == uids[Role.BALANCE]
    with pytest.raises(ConfigError):
        check_account_purchases_config(prod, process_uid=uids[Role.CAP])
    shared = dict(uids)
    shared[Role.BALANCE] = uids[Role.DASH]
    shared_cfg = dataclasses.replace(prod, service_uids=shared)
    with pytest.raises(ConfigError):
        check_account_purchases_config(shared_cfg, process_uid=uids[Role.DASH])
    auth = AuthService(shared_cfg)
    try:
        assert auth.balance_purchases_enabled is False
        assert not auth.build_server().policy.known_verb("purchase_reserve")
    finally:
        auth.store.db.close()


async def test_purchase_tokens_are_owner_issued_and_redacted(world):
    assert world.alice.token.startswith("cpbpu_")
    assert default_redactor.scrub_text(world.alice.token) == PLACEHOLDER
    store = world.auth.store
    cred = store.issue_refresh_credential(
        agent_id=world.alice.account_id, label="supervisor",
        account_id=world.alice.account_id, execution_id=world.alice.execution_id,
    )
    with pytest.raises(ValueError):
        store.refresh_access_tokens(
            credential=cred["credential"], capabilities=[BALANCE_PURCHASE_CAPABILITY],
            bound_ip=IP,
        )


# --------------------------------------------------------------------------
# The contract: exact price, one charge, one fulfillment, free retrieval
# --------------------------------------------------------------------------


async def test_purchase_settles_exactly_once_and_result_is_free(world):
    ops, events = count(world.store, "operations"), count(world.store, "audit_outbox")
    view = await buy(world, world.alice, "p-1")

    assert (view["state"], view["final"], view["charged"]) == ("completed", True, True)
    assert (view["amount"], view["precision"], view["asset_code"]) == (PRICE, 9, ASSET)
    assert type(view["amount"]) is int
    assert (view["service_id"], view["offer_id"], view["beneficiary_account_id"]) == (
        SVC, "offer-basic", "svc-revenue",
    )
    assert view["result_ref"].startswith("res_")
    assert not FORBIDDEN_KEYS & set(view)
    assert world.alice.token not in json.dumps(view)

    assert bal(world, "wallet-a") == (10 * UNIT - PRICE, 0, 10 * UNIT - PRICE)
    assert bal(world, "svc-revenue") == (PRICE, 0, PRICE)
    assert count(world.store, "operations") == ops + 2     # one hold, one capture
    assert count(world.store, "audit_outbox") == events + 2
    capture = world.store.get_operation(SYSTEM, view["operation_id"])
    assert (capture["op_type"], capture["amount"], capture["category"]) == (
        "capture", PRICE, "purchase",
    )
    row = world.purchases._row(world.alice.account_id, "p-1")
    assert capture["refs"] == {
        "fulfillment": row["fulfillment_id"], "offer": "offer-basic",
        "purchase_request": "p-1", "result": view["result_ref"],
    }
    assert row["fulfillment_id"] == fulfillment_id(world.purchases._intent(row))
    assert world.service.work_runs == [row["fulfillment_id"]]

    arow = auth_row(world, world.alice, "p-1")
    assert (arow["state"], arow["operation_id"], arow["grant_id"]) == (
        "completed", view["operation_id"], world.grant["grant_id"],
    )
    limits = check_totals(world.auth.store, world.grant["grant_id"])
    assert limits["committed_subunits"] == PRICE
    assert limits["invocations_used"] == 1
    assert_consistent(world)

    # Replay and status: the same answer, nothing new anywhere.
    calls = list(world.authority.calls)
    before = (snapshot_balance(world.store), snapshot_auth(world.auth),
              snapshot_service(world.service))
    assert await buy(world, world.alice, "p-1") == view
    assert await verb(world, "purchase_status", world.alice, "p-1") == view
    # Retrieval: free, repeatable, no ledger or authority change.
    for _ in range(2):
        got = await verb(world, "purchase_result", world.alice, "p-1")
        assert got == {"request_id": "p-1", "result_ref": view["result_ref"], "content": ANSWER}
    assert (snapshot_balance(world.store), snapshot_auth(world.auth),
            snapshot_service(world.service)) == before
    assert world.authority.calls == calls


async def test_price_beneficiary_and_service_come_from_the_offer_only(world):
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    for extra in ({"amount": 1}, {"price": 1}, {"to_account_id": "wallet-b"},
                  {"beneficiary_account_id": "wallet-b"}, {"asset_code": ASSET},
                  {"service_id": SVC}, {"account_id": world.bob.account_id}):
        err = await buy_error(world, world.alice, "p-1", **extra)
        assert err.code == "bad_request"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    assert world.authority.calls == []


async def test_offers_are_setup_only_bound_to_the_service_and_immutable(world):
    store = world.store
    payer = TrustedCaller(world.alice.account_id)
    with pytest.raises(NotAuthorized):
        define_offer(store, payer, "offer-x", service_id=SVC, asset_code=ASSET,
                     price=1, beneficiary_account_id="svc-revenue")
    # The beneficiary must be the service's own system wallet.
    for beneficiary in ("wallet-b", "other-revenue"):
        with pytest.raises(InvalidRequest):
            define_offer(store, ADMIN, "offer-x", service_id=SVC, asset_code=ASSET,
                         price=1, beneficiary_account_id=beneficiary)
    for bad_price in (0, -1, 1.0, True, "1"):
        with pytest.raises(InvalidRequest):
            define_offer(store, ADMIN, "offer-x", service_id=SVC, asset_code=ASSET,
                         price=bad_price, beneficiary_account_id="svc-revenue")
    assert define_offer(store, ADMIN, "offer-basic", service_id=SVC, asset_code=ASSET,
                        price=PRICE, beneficiary_account_id="svc-revenue")["created"] is False
    with pytest.raises(SetupConflict):
        define_offer(store, ADMIN, "offer-basic", service_id=SVC, asset_code=ASSET,
                     price=PRICE - 1, beneficiary_account_id="svc-revenue")
    for sql in ("UPDATE purchase_offers SET price = 1",
                "UPDATE purchase_offers SET beneficiary_account_id = 'wallet-b'",
                "DELETE FROM purchase_offers"):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(store.db) as conn:
                conn.execute(sql)

    # Unknown, unregistered-service and retired offers look the same.
    for offer in ("offer-none", "offer-orphan"):
        assert (await buy_error(world, world.alice, "p-x", offer=offer)).code == "not_found"
    world.authority.faults["purchase_claim"] = ["down"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "held"
    with pytest.raises(NotAuthorized):
        retire_offer(store, payer, "offer-basic")
    assert retire_offer(store, ADMIN, "offer-basic") is True
    assert retire_offer(store, ADMIN, "offer-basic") is False
    assert (await buy_error(world, world.alice, "p-2")).code == "not_found"
    # A purchase recorded before retirement still completes.
    assert (await buy(world, world.alice, "p-1"))["state"] == "completed"
    assert count(store, "purchase_requests") == 1
    assert_consistent(world)


async def test_service_refuses_an_offer_it_does_not_sell_at_that_price(world):
    view = await buy(world, world.alice, "p-1", offer="offer-mispriced")
    assert (view["state"], view["reason"], view["charged"]) == (
        "failed", "unsupported_offer", False,
    )
    assert view["result_ref"] is None and view["void_operation_id"]
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert bal(world, "svc-revenue") == (0, 0, 0)
    assert world.service.work_runs == []
    assert auth_row(world, world.alice, "p-1")["state"] == "released"
    assert check_totals(world.auth.store, world.grant["grant_id"])["committed_subunits"] == 0
    assert (await verb_error(world, "purchase_result", world.alice, "p-1")).code == "not_settled"
    assert_consistent(world)


async def test_conflicting_requests_are_refused_and_change_nothing(world):
    view = await buy(world, world.alice, "p-1")
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    for kwargs in ({"ref": "q-other"}, {"offer": "offer-mispriced"}):
        assert (await buy_error(world, world.alice, "p-1", **kwargs)).code == "conflict"
    # Another execution of the same account is another intent.
    with transaction(world.auth.store.db) as conn:
        execution_id = create_execution(conn, account_id=world.alice.account_id,
                                        resource_id=RESOURCE_ID)
    other_exec_token = await issue(world.auth, world.cfg, world.alice.account_id,
                                   execution_id, BALANCE_PURCHASE_CAPABILITY)
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    assert (await buy_error(world, world.alice, "p-1", token=other_exec_token)).code == "conflict"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    # The same request id of another account is unrelated.
    await purchase_grant(world, world.bob)
    assert (await buy(world, world.bob, "p-1"))["state"] == "completed"
    assert view == await verb(world, "purchase_status", world.alice, "p-1")
    assert_consistent(world)


async def test_purchase_and_transfer_namespaces_and_authority_are_separate(world):
    alice = world.alice
    transfer_token = await issue(world.auth, world.cfg, alice.account_id, alice.execution_id,
                                 BALANCE_TRANSFER_CAPABILITY)
    read_token = await issue(world.auth, world.cfg, alice.account_id, alice.execution_id,
                             BALANCE_READ_CAPABILITY)
    # Neither a read nor a transfer token can buy.
    for token in (read_token, transfer_token, "cpbpu_" + "x" * 43, ""):
        assert (await buy_error(world, alice, "p-1", token=token)).code == "unauthorized"
    assert count(world.store, "purchase_requests") == 0

    # A purchase token cannot transfer.
    transfers = BalanceTransfers(world.store, world.cfg, authority=world.authority)
    with pytest.raises(RpcError) as excinfo:
        await transfers.transfer_submit(ctx(world.cfg, Role.DASH), {
            "token": alice.token, "source_ip": IP, "request_id": "x-1",
            "from_account_id": "wallet-a", "to_account_id": "wallet-b",
            "asset_code": ASSET, "amount": 1,
        })
    assert excinfo.value.code == "unauthorized"

    # A transfer grant does not authorize a purchase (bob has only that).
    await world.auth.create_grant(ctx(world.cfg, Role.DASH), {
        "capability": BALANCE_TRANSFER_CAPABILITY, "account_id": world.bob.account_id,
        "asset_code": ASSET,
    })
    view = await buy(world, world.bob, "p-1")
    assert (view["state"], view["reason"]) == ("denied", "no_active_grant")

    # A purchase grant does not authorize a transfer (alice has only that).
    view = await transfers.transfer_submit(ctx(world.cfg, Role.DASH), {
        "token": transfer_token, "source_ip": IP, "request_id": "same-id",
        "from_account_id": "wallet-a", "to_account_id": "wallet-b",
        "asset_code": ASSET, "amount": 1,
    })
    assert (view["state"], view["reason"]) == ("denied", "no_active_grant")
    # The same request id as a purchase is a separate purchase, with its own
    # ledger request ids and category.
    view = await buy(world, alice, "same-id")
    assert view["state"] == "completed"
    ops = world.store.db.execute(
        "SELECT request_id, category FROM operations WHERE initiator = ? ORDER BY seq",
        (alice.account_id,),
    ).fetchall()
    assert [(r["request_id"], r["category"]) for r in ops] == [
        ("purchase:same-id:hold", "purchase"), ("purchase:same-id:capture", "purchase"),
    ]
    # A grant for another service does not cover it.
    view = await buy(world, alice, "p-other", offer="offer-other")
    assert (view["state"], view["reason"]) == ("denied", "no_active_grant")
    assert_consistent(world)


async def test_unsupported_authority_forms_are_refused_not_ignored(world):
    dash = ctx(world.cfg, Role.DASH)
    base = {"capability": BALANCE_PURCHASE_CAPABILITY, "account_id": world.bob.account_id,
            "asset_code": ASSET, "service_id": SVC}
    for extra in ({"max_spend_usd": 5.0}, {"delegatable": True}, {"scope": {"x": 1}},
                  {"max_total_subunits": UNIT}, {"max_total_subunits": 1.5}, {"max_total_subunits": 0},
                  {"service_id": "Bad Service"}):
        with pytest.raises(RpcError) as excinfo:
            await world.auth.create_grant(dash, {**base, **extra})
        assert excinfo.value.code == "bad_request"
    missing = dict(base)
    del missing["service_id"]
    with pytest.raises(RpcError):
        await world.auth.create_grant(dash, missing)

    # A purchase-capability grant written by another path (no wallet permission).
    with transaction(world.auth.store.db) as conn:
        conn.execute(
            "INSERT INTO grants (grant_id, capability, scope, max_spend_usd, max_invocations, "
            "created_at, expires_at, created_by, account_id, delegatable, revocable) "
            "VALUES ('grant_legacy', ?, '{}', 100.0, NULL, ?, NULL, 'OWNER', ?, 0, 1)",
            (BALANCE_PURCHASE_CAPABILITY, utc_now(), world.bob.account_id),
        )
    view = await buy(world, world.bob, "p-1")
    assert (view["state"], view["reason"]) == ("denied", "unsupported_grant")

    # The legacy USD budget path never touches purchase grants.
    used = check_totals(world.auth.store, world.grant["grant_id"])["invocations_used"]
    legacy = world.auth.store.reserve(capability=BALANCE_PURCHASE_CAPABILITY, amount_usd=0.0,
                                      account_id=world.alice.account_id)
    assert (legacy["granted"], legacy["reason"]) == (False, "unsupported_grant")
    assert check_totals(world.auth.store, world.grant["grant_id"])["invocations_used"] == used


async def test_wallet_spend_and_invocations_are_separate(world):
    grant = world.grant["grant_id"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "completed"
    assert (await buy(world, world.alice, "p-2", ref="q-empty"))["state"] == "failed"
    # The failed one was released: its price no longer counts.
    limits = check_totals(world.auth.store, grant)
    assert (limits["committed_subunits"], limits["invocations_used"]) == (PRICE, 2)
    assert (await buy(world, world.alice, "p-3"))["state"] == "completed"
    assert (await buy(world, world.alice, "p-4"))["state"] == "completed"
    limits = check_totals(world.auth.store, grant)
    assert (limits["committed_subunits"], limits["invocations_used"]) == (3 * PRICE, 4)
    assert bal(world, "wallet-a")[0] == 10 * UNIT - 3 * PRICE

    # An invocation limit binds independently of money.
    await purchase_grant(world, world.bob, max_invocations=1)
    assert (await buy(world, world.bob, "b-1", ref="q-empty"))["state"] == "failed"
    view = await buy(world, world.bob, "b-2")
    assert (view["state"], view["reason"]) == ("denied", "grant_exhausted")
    assert bal(world, "wallet-b") == (3 * UNIT, 0, 3 * UNIT)
    assert_consistent(world)


async def test_funds_are_checked_before_authority_and_at_the_hold(world):
    await purchase_grant(world, world.bob)
    store = world.store
    store.hold(TrustedCaller(world.bob.account_id), "block", from_account_id="wallet-b",
               payee_account_id="svc-revenue", amount=2 * UNIT)
    before = snapshot_balance(store), snapshot_auth(world.auth)
    assert (await buy_error(world, world.bob, "b-1")).code == "insufficient_funds"
    assert (snapshot_balance(store), snapshot_auth(world.auth)) == before

    # Funds leave between the intent and the hold: nothing is held, the
    # authority reservation is cancelled, nothing is charged.
    world.authority.faults["purchase_reserve"] = ["down"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "reserving"
    store.transfer(TrustedCaller(world.alice.account_id), "drain",
                   from_account_id="wallet-a", to_account_id="wallet-b", amount=9 * UNIT)
    view = await buy(world, world.alice, "p-1")
    assert (view["state"], view["reason"], view["hold_id"]) == (
        "cancelled", "insufficient_funds", None,
    )
    assert auth_row(world, world.alice, "p-1")["state"] == "cancelled"
    assert world.service.work_runs == []
    assert_consistent(world)


# --------------------------------------------------------------------------
# Fulfillment outcomes, ambiguity and recovery
# --------------------------------------------------------------------------


@pytest.mark.parametrize("ref,reason", [("q-empty", "no_result"),
                                        ("q-unknown", "unsupported_request")])
async def test_confirmed_failure_is_not_charged_and_releases_everything(world, ref, reason):
    view = await buy(world, world.alice, "p-1", ref=ref)
    assert (view["state"], view["reason"], view["final"], view["charged"]) == (
        "failed", reason, True, False,
    )
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    hold = world.store.get_hold(SYSTEM, view["hold_id"])
    assert hold["status"] == "voided"
    void = world.store.get_operation(SYSTEM, view["void_operation_id"])
    assert (void["op_type"], void["category"]) == ("void", "purchase")
    arow = auth_row(world, world.alice, "p-1")
    assert (arow["state"], arow["reason"], arow["operation_id"]) == (
        "released", reason, view["void_operation_id"],
    )
    assert check_totals(world.auth.store, world.grant["grant_id"])["committed_subunits"] == 0
    assert (await verb_error(world, "purchase_result", world.alice, "p-1")).code == "not_settled"
    # A released purchase is never turned into a charge.
    intent = world.purchases._intent(world.purchases._row(world.alice.account_id, "p-1"))
    assert world.auth.store.purchase_complete(
        intent=intent, operation_id="op_x")["outcome"] == "conflict"
    assert_consistent(world)


async def test_unknown_fulfillment_outcome_keeps_the_hold_and_is_never_rerun(world):
    # The service is down: the claim is made, the outcome is unknown.
    world.service.faults["fulfill"] = ["down"]
    view = await buy(world, world.alice, "p-1")
    assert (view["state"], view["final"]) == ("claimed", False)
    assert bal(world, "wallet-a") == (10 * UNIT, PRICE, 10 * UNIT - PRICE)
    assert (await verb_error(world, "purchase_result", world.alice, "p-1")).code == "not_settled"
    # Cancelling after the claim changes nothing: the service decides.
    assert (await verb(world, "purchase_cancel", world.alice, "p-1"))["state"] == "completed"
    assert len(world.service.work_runs) == 1
    assert_consistent(world)


async def test_interrupted_fulfillment_without_result_is_released_after_recovery(world):
    world.service.faults["fulfill"] = ["crash_before_work"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "claimed"
    # Asking again does not re-run anything: the service only reports
    # `in_progress` for a started fulfillment without an outcome.
    for _ in range(2):
        assert (await buy(world, world.alice, "p-1"))["state"] == "claimed"
        assert (await world.purchases.reconcile())["unresolved"] == 1
    assert world.service.work_runs == []
    assert bal(world, "wallet-a") == (10 * UNIT, PRICE, 10 * UNIT - PRICE)
    # The service's own recovery finds no stored result: a confirmed failure.
    assert world.service.recover() == 1
    assert await world.purchases.reconcile() == {"examined": 1, "resolved": 1, "unresolved": 0}
    view = await verb(world, "purchase_status", world.alice, "p-1")
    assert (view["state"], view["reason"]) == ("failed", "interrupted")
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert world.service.work_runs == []
    assert auth_row(world, world.alice, "p-1")["state"] == "released"
    assert_consistent(world)


async def test_interrupted_fulfillment_with_stored_result_is_charged_once(world):
    world.service.faults["fulfill"] = ["crash_after_work"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "claimed"
    assert (await world.purchases.reconcile())["unresolved"] == 1
    assert bal(world, "svc-revenue") == (0, 0, 0)
    assert world.service.recover() == 1
    await world.purchases.reconcile()
    view = await verb(world, "purchase_status", world.alice, "p-1")
    assert view["state"] == "completed"
    assert bal(world, "svc-revenue") == (PRICE, 0, PRICE)
    assert len(world.service.work_runs) == 1
    got = await verb(world, "purchase_result", world.alice, "p-1")
    assert (got["result_ref"], got["content"]) == (view["result_ref"], ANSWER)
    assert_consistent(world)


async def test_purchase_round_survives_restart_and_continuous_arrivals(world):
    async def hold(rid):
        world.authority.faults["purchase_claim"] = ["down"]
        assert (await buy(world, world.alice, rid))["state"] == "held"

    await hold("r1")
    await hold("r2")
    world.authority.faults["purchase_claim"] = ["down"]
    assert (await world.purchases.reconcile(limit=1))["unresolved"] == 1

    # Auth recovers for retries. Each pass gets another interrupted request.
    for arrival, expected in (("r3", "r2"), ("r4", "r1")):
        await hold(arrival)
        close_world(world)
        open_world(world)
        assert await world.purchases.reconcile(limit=1) == {
            "examined": 1, "resolved": 1, "unresolved": 0,
        }
        assert world.purchases._row(world.alice.account_id, expected)["state"] == "completed"
        assert world.purchases._row(world.alice.account_id, arrival)["state"] == "held"
    assert bal(world, "svc-revenue")[0] == 2 * PRICE
    assert_consistent(world)


async def test_lost_fulfillment_reply_is_recovered_without_rerunning(world):
    world.service.faults["fulfill"] = ["lost"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "claimed"
    assert len(world.service.work_runs) == 1         # it happened; the reply was lost
    assert bal(world, "wallet-a")[1] == PRICE        # not charged, not released
    assert (await world.purchases.reconcile())["resolved"] == 1
    assert (await verb(world, "purchase_status", world.alice, "p-1"))["state"] == "completed"
    assert len(world.service.work_runs) == 1
    assert bal(world, "svc-revenue")[0] == PRICE
    assert_consistent(world)


async def test_lost_settlement_acknowledgement_moves_no_money_twice(world):
    world.authority.faults["purchase_complete"] = ["lost"]
    view = await buy(world, world.alice, "p-1")
    assert view["state"] == "completed"
    row = world.purchases._row(world.alice.account_id, "p-1")
    assert row["auth_finalized"] == 0
    ops = count(world.store, "operations")
    assert (await world.purchases.reconcile())["resolved"] == 1
    assert world.purchases._row(world.alice.account_id, "p-1")["auth_finalized"] == 1
    assert count(world.store, "operations") == ops
    assert (await world.purchases.reconcile())["examined"] == 0
    # The same for a lost release acknowledgement.
    world.authority.faults["purchase_release"] = ["down"]
    assert (await buy(world, world.alice, "p-2", ref="q-empty"))["state"] == "failed"
    assert world.purchases._row(world.alice.account_id, "p-2")["auth_finalized"] == 0
    assert auth_row(world, world.alice, "p-2")["state"] == "claimed"
    assert (await world.purchases.reconcile())["resolved"] == 1
    assert auth_row(world, world.alice, "p-2")["state"] == "released"
    assert_consistent(world)


async def test_lost_result_response_is_retrieved_again_for_free(world):
    view = await buy(world, world.alice, "p-1")
    world.service.faults["result"] = ["down"]
    err = await verb_error(world, "purchase_result", world.alice, "p-1")
    assert err.code == "service_unavailable"
    before = snapshot_balance(world.store)
    got = await verb(world, "purchase_result", world.alice, "p-1")
    assert got["content"] == ANSWER and got["result_ref"] == view["result_ref"]
    assert snapshot_balance(world.store) == before


async def test_recovery_after_restart(world):
    world.authority.faults["purchase_claim"] = ["lost"]   # claimed at Auth, reply lost
    assert (await buy(world, world.alice, "p-1"))["state"] == "held"
    world.authority.faults["purchase_reserve"] = ["down"]
    assert (await buy(world, world.alice, "p-2"))["state"] == "reserving"
    close_world(world)
    world.auth.store.db.close()

    world.auth = AuthService(world.cfg)
    open_world(world)
    summary = await world.purchases.reconcile()
    assert summary == {"examined": 2, "resolved": 2, "unresolved": 0}
    for rid in ("p-1", "p-2"):
        assert world.purchases._row(world.alice.account_id, rid)["state"] == "completed"
        assert auth_row(world, world.alice, rid)["state"] == "completed"
    assert bal(world, "svc-revenue")[0] == 2 * PRICE
    assert len(world.service.work_runs) == 2
    assert_consistent(world)


# --------------------------------------------------------------------------
# Freeze and revocation ordering
# --------------------------------------------------------------------------


async def test_freeze_before_the_claim_prevents_fulfillment(world):
    world.authority.faults["purchase_claim"] = ["down"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "held"
    world.auth.store.freeze("synthetic freeze", actor="OWNER")
    await world.purchases.reconcile()
    row = world.purchases._row(world.alice.account_id, "p-1")
    assert (row["state"], row["reason"]) == ("denied", "frozen")
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert world.service.db.execute("SELECT COUNT(*) FROM fulfillments").fetchone()[0] == 0
    # Tokens are revoked by the freeze: no new purchase, status or result.
    assert (await buy_error(world, world.alice, "p-2")).code == "unauthorized"
    assert check_totals(world.auth.store, world.grant["grant_id"])["committed_subunits"] == 0
    assert_consistent(world)


async def test_work_claimed_before_a_freeze_is_reconciled(world):
    world.service.faults["fulfill"] = ["down"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "claimed"
    world.auth.store.freeze("synthetic freeze", actor="OWNER")
    assert (await world.purchases.reconcile())["resolved"] == 1
    assert world.purchases._row(world.alice.account_id, "p-1")["state"] == "completed"
    assert auth_row(world, world.alice, "p-1")["state"] == "completed"
    assert_consistent(world)


@pytest.mark.parametrize("revoke", ["grant", "execution", "tokens"])
async def test_revocation_before_the_claim_denies(world, revoke):
    world.authority.faults["purchase_claim"] = ["down"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "held"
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
    await world.purchases.reconcile()
    row = world.purchases._row(world.alice.account_id, "p-1")
    assert (row["state"], row["reason"]) == ("denied", expected)
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert world.service.work_runs == []
    assert_consistent(world)


async def test_cancel_before_the_claim_releases_everything(world):
    world.authority.faults["purchase_claim"] = ["down"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "held"
    view = await verb(world, "purchase_cancel", world.alice, "p-1")
    assert (view["state"], view["reason"]) == ("cancelled", "cancelled_by_payer")
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert auth_row(world, world.alice, "p-1")["state"] == "cancelled"
    # A cancel tombstone before Auth ever saw the request.
    world.authority.faults["purchase_reserve"] = ["down"]
    assert (await buy(world, world.alice, "p-2"))["state"] == "reserving"
    assert (await verb(world, "purchase_cancel", world.alice, "p-2"))["state"] == "cancelled"
    arow = auth_row(world, world.alice, "p-2")
    assert (arow["state"], arow["grant_id"], arow["token_id"]) == ("cancelled", None, None)
    assert world.service.work_runs == []
    assert_consistent(world)


# --------------------------------------------------------------------------
# Concurrency
# --------------------------------------------------------------------------


async def test_concurrent_duplicates_fulfill_and_charge_once(world):
    gated = GatedService(world.service)
    use_services(world, gated)
    reached, release = gated.gate()
    first = asyncio.create_task(buy(world, world.alice, "p-1"))
    await reached.wait()                       # A holds a claim, waiting at the service
    view_b = await buy(world, world.alice, "p-1")
    assert view_b["state"] == "completed"
    release.set()
    view_a = await first
    assert view_a == view_b
    assert len(world.service.work_runs) == 1
    assert bal(world, "svc-revenue")[0] == PRICE
    captures = world.store.db.execute(
        "SELECT COUNT(*) FROM operations WHERE op_type = 'capture'").fetchone()[0]
    assert captures == 1
    assert_consistent(world)


async def test_concurrent_purchases_respect_wallet_funds(world):
    views = await asyncio.gather(*(buy(world, world.alice, f"p-{i}") for i in range(4)))
    states = sorted(v["state"] for v in views)
    assert states == ["completed"] * 4
    assert check_totals(world.auth.store, world.grant["grant_id"])["committed_subunits"] == 4 * PRICE
    assert bal(world, "wallet-a")[0] == 10 * UNIT - 4 * PRICE

    await purchase_grant(world, world.bob)
    results = await asyncio.gather(
        *(buy(world, world.bob, f"b-{i}") for i in range(3)), return_exceptions=True,
    )
    completed = [r for r in results if isinstance(r, dict) and r["state"] == "completed"]
    assert len(completed) == 1                 # 3 UNIT funds cover one price
    assert bal(world, "wallet-b")[0] == 3 * UNIT - PRICE
    assert_consistent(world)


# --------------------------------------------------------------------------
# Privacy, durable records, migration
# --------------------------------------------------------------------------


async def test_other_accounts_learn_nothing(world):
    await buy(world, world.alice, "p-1")
    bob = world.bob
    for name in ("purchase_status", "purchase_result", "purchase_cancel"):
        assert (await verb_error(world, name, bob, "p-1")).code == "not_found"
    # Paying from someone else's wallet looks like an unknown wallet.
    await purchase_grant(world, bob)
    assert (await buy_error(world, bob, "b-1", source="wallet-a")).code == "not_found"
    rows = world.auth.store.db.execute(
        "SELECT event_type, payload FROM audit_outbox WHERE event_type LIKE 'auth.purchase_%' "
        "ORDER BY stream_seq"
    ).fetchall()
    assert [r["event_type"] for r in rows] == [
        "auth.purchase_reserved", "auth.purchase_claimed", "auth.purchase_completed",
    ]
    for r in rows:
        text = r["payload"]
        assert str(PRICE) not in text and "wallet-" not in text and ASSET not in text
        assert world.alice.token not in text and ANSWER not in text


async def test_purchase_records_are_immutable(world):
    await buy(world, world.alice, "p-1")
    await buy(world, world.alice, "p-2", ref="q-empty")
    for sql in (
        "UPDATE purchase_requests SET amount = amount + 1",
        "UPDATE purchase_requests SET beneficiary_account_id = 'wallet-b'",
        "UPDATE purchase_requests SET state = 'failed' WHERE request_id = 'p-1'",
        "UPDATE purchase_requests SET result_ref = 'res_x' WHERE request_id = 'p-1'",
        "UPDATE purchase_requests SET state = 'completed' WHERE request_id = 'p-2'",
        "UPDATE purchase_requests SET auth_finalized = 0",
        "DELETE FROM purchase_requests",
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.store.db) as conn:
                conn.execute(sql)
    for sql in (
        "UPDATE purchase_authorizations SET amount = 1",
        "UPDATE purchase_authorizations SET state = 'completed' WHERE request_id = 'p-2'",
        "UPDATE purchase_authorizations SET state = 'released' WHERE request_id = 'p-1'",
        "DELETE FROM purchase_authorizations",
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.auth.store.db) as conn:
                conn.execute(sql)
    for sql in ("UPDATE fulfillments SET state = 'failed'", "UPDATE results SET content = 'x'",
                "DELETE FROM fulfillments"):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.service.db) as conn:
                conn.execute(sql)
    assert_consistent(world)


def test_purchase_tables_and_ledger_survive_restart(tmp_path):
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
        for table in ("purchase_offers", "purchase_requests", "purchase_reconcile_cursor"):
            assert reopened.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        assert [tuple(r) for r in reopened.db.execute(
            "SELECT * FROM operations ORDER BY seq")] == before
        assert reopened.get_balance(SYSTEM, "wallet-x")["posted"] == UNIT
        assert reopened.verify()["ok"] is True
    finally:
        reopened.close()
    BalanceStore.open_read_only(path).close()


def test_fresh_balance_initialization_is_all_or_nothing(tmp_path, monkeypatch):
    from services.balance_service import store as module

    path = tmp_path / "balance.db"
    monkeypatch.setattr(module, "EXTERNAL_SCHEMA_STATEMENTS",
                        module.EXTERNAL_SCHEMA_STATEMENTS + ("invalid statement",))
    with pytest.raises(sqlite3.OperationalError):
        BalanceStore(path)
    probe = sqlite3.connect(path)
    try:
        assert probe.execute("PRAGMA user_version").fetchone()[0] == 0
        assert probe.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] == 0
    finally:
        probe.close()
    monkeypatch.undo()
    BalanceStore(path).close()


def test_purchase_digest_binds_every_field_and_differs_from_transfers():
    intent = {
        "account_id": "acct-1", "execution_id": "exec-1", "request_id": "r-1",
        "payer_account_id": "wallet-a", "service_id": SVC, "offer_id": "offer-1",
        "request_ref": "q-1", "asset_code": ASSET, "amount": 5,
        "beneficiary_account_id": "svc-revenue",
    }
    digest = purchase_digest(intent)
    assert purchase_digest(dict(intent)) == digest
    for key, value in (("account_id", "acct-2"), ("execution_id", "exec-2"),
                       ("request_id", "r-2"), ("payer_account_id", "wallet-c"),
                       ("service_id", OTHER_SVC), ("offer_id", "offer-2"),
                       ("request_ref", "q-2"), ("asset_code", OTHER_ASSET), ("amount", 6),
                       ("beneficiary_account_id", "other-revenue")):
        assert purchase_digest({**intent, key: value}) != digest, key
    for bad in ({"amount": 5.0}, {"amount": True}, {"amount": 0}, {"extra": 1},
                {"beneficiary_account_id": "wallet-a"}, {"service_id": "Bad Svc"}):
        with pytest.raises(ValueError):
            purchase_digest({**intent, **bad})
    transfer = {
        "account_id": "acct-1", "execution_id": "exec-1", "request_id": "r-1",
        "payer_account_id": "wallet-a", "payee_account_id": "svc-revenue",
        "asset_code": ASSET, "amount": 5,
    }
    assert intent_digest(transfer) != digest
    assert fulfillment_id(intent).startswith("ful_")
    assert fulfillment_id(intent) != fulfillment_id({**intent, "request_ref": "q-2"})


def test_order_digest_binds_every_order_field_and_refuses_other_shapes():
    order = {
        "fulfillment_id": OTHER_FID, "service_id": SVC, "offer_id": "offer-1",
        "request_ref": "q-1", "asset_code": ASSET, "amount": 5,
        "beneficiary_account_id": "svc-revenue",
    }
    assert set(order) == set(ORDER_FIELDS)
    digest = order_digest(order)
    for key in ORDER_FIELDS:
        changed = {**order, key: order[key] + 1 if key == "amount" else order[key] + "x"}
        assert order_digest(changed) != digest, key
    for bad in ({**order, "extra": 1}, {k: v for k, v in order.items() if k != "amount"},
                None, [order]):
        with pytest.raises(InvalidPurchaseIntent):
            order_digest(bad)


# --------------------------------------------------------------------------
# Legacy USD reservation path: never transfer or purchase grants
# --------------------------------------------------------------------------


async def test_legacy_usd_path_never_uses_transfer_or_purchase_grants(world):
    store, alice = world.auth.store, world.alice
    # A supported transfer grant with room for exactly one invocation, and a
    # transfer-capability grant with a legacy USD ceiling (another path).
    transfer_grant = await world.auth.create_grant(ctx(world.cfg, Role.DASH), {
        "capability": BALANCE_TRANSFER_CAPABILITY, "account_id": alice.account_id,
        "asset_code": ASSET, "max_invocations": 1,
    })
    store.create_grant(capability=BALANCE_TRANSFER_CAPABILITY, scope={},
                       created_by="OWNER", account_id=alice.account_id, max_spend_usd=100.0)
    transfer_token = await issue(world.auth, world.cfg, alice.account_id, alice.execution_id,
                                 BALANCE_TRANSFER_CAPABILITY)

    def token_id(capability):
        return store.db.execute(
            "SELECT token_id FROM tokens WHERE capability = ? AND account_id = ?",
            (capability, alice.account_id),
        ).fetchone()["token_id"]

    def reservations():
        return store.db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0]

    before = snapshot_auth(world.auth), reservations()
    for capability in (BALANCE_TRANSFER_CAPABILITY, BALANCE_PURCHASE_CAPABILITY):
        for kwargs in ({"account_id": alice.account_id}, {},
                       {"token_id": token_id(capability)},
                       {"account_id": alice.account_id, "detail": {"x": 1}}):
            result = store.reserve(capability=capability, amount_usd=0.0, **kwargs)
            assert (result["granted"], result["reason"], result["reservation_id"],
                    result["grant_id"]) == (False, "unsupported_grant", None, None), kwargs
        # The grant selection refuses them too (second guard).
        with transaction(store.db) as conn:
            assert store._select_grant(conn, capability, 0.0,
                                       account_id=alice.account_id) == (None, "unsupported_grant")
    # Nothing written, nothing counted, no invocation consumed.
    assert (snapshot_auth(world.auth), reservations()) == before

    # The single invocation is still there for the transfer protocol itself.
    transfers = BalanceTransfers(world.store, world.cfg, authority=world.authority)
    view = await transfers.transfer_submit(ctx(world.cfg, Role.DASH), {
        "token": transfer_token, "source_ip": IP, "request_id": "t-1",
        "from_account_id": "wallet-a", "to_account_id": "wallet-b",
        "asset_code": ASSET, "amount": 1,
    })
    assert view["state"] == "completed"
    limits = store.transfer_limits(transfer_grant["grant_id"])
    assert limits["invocations_used"] == 1
    assert store.db.execute("SELECT amount FROM transfer_authorizations "
                            "WHERE grant_id=? AND state='completed'",
                            (transfer_grant["grant_id"],)).fetchone()[0] == 1
    assert check_totals(store, world.grant["grant_id"])["invocations_used"] == 0

    # Unrelated legacy behaviour is unchanged: a USD grant of another
    # capability is still selected, counted and consumed.
    legacy = store.create_grant(capability="synthetic_publish", scope={}, created_by="OWNER",
                                account_id=alice.account_id, max_spend_usd=1.0,
                                max_invocations=2)
    first = store.reserve(capability="synthetic_publish", amount_usd=0.5,
                          account_id=alice.account_id)
    assert (first["granted"], first["grant_id"]) == (True, legacy["grant_id"])
    second = store.reserve(capability="synthetic_publish", amount_usd=0.6,
                           account_id=alice.account_id)
    assert (second["granted"], second["reason"]) == (False, "grant_exhausted")
    used = store.db.execute("SELECT invocations_used FROM grants WHERE grant_id = ?",
                            (legacy["grant_id"],)).fetchone()[0]
    assert used == 1
    assert_consistent(world)


# --------------------------------------------------------------------------
# Fulfillment and result answers are bound to the exact purchase
# --------------------------------------------------------------------------


def _ops(w, *types) -> int:
    marks = ",".join("?" for _ in types)
    return w.store.db.execute(
        f"SELECT COUNT(*) FROM operations WHERE op_type IN ({marks})", types,
    ).fetchone()[0]


def _assert_still_claimed(w, request_id="p-1") -> None:
    row = w.purchases._row(w.alice.account_id, request_id)
    assert (row["state"], row["result_ref"], row["capture_operation_id"],
            row["void_operation_id"]) == ("claimed", None, None, None)
    assert auth_row(w, w.alice, request_id)["state"] == "claimed"


@pytest.mark.parametrize("rewrite", sorted({**ANSWER_REWRITES, "bad_result_ref": None}))
async def test_malformed_or_uncorrelated_success_is_never_charged(world, rewrite):
    rewrites = {**ANSWER_REWRITES, "bad_result_ref": _with(result_ref="not a ref")}
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["fulfill"] = [rewrites[rewrite]] * 2
    view = await buy(world, world.alice, "p-1")
    assert (view["state"], view["charged"], view["result_ref"]) == ("claimed", False, None)
    assert (await world.purchases.reconcile())["unresolved"] == 1
    _assert_still_claimed(world)
    # Neither charged nor released: the hold stays exactly as placed.
    assert bal(world, "wallet-a") == (10 * UNIT, PRICE, 10 * UNIT - PRICE)
    assert bal(world, "svc-revenue") == (0, 0, 0)
    assert _ops(world, "capture", "void") == 0
    assert (await verb_error(world, "purchase_result", world.alice, "p-1")).code == "not_settled"
    assert len(world.service.work_runs) == 1
    assert_consistent(world)

    # The genuine, correlated answer is then applied, once, without re-running.
    assert await world.purchases.reconcile() == {"examined": 1, "resolved": 1, "unresolved": 0}
    view = await verb(world, "purchase_status", world.alice, "p-1")
    assert (view["state"], view["charged"]) == ("completed", True)
    assert bal(world, "svc-revenue") == (PRICE, 0, PRICE)
    assert _ops(world, "capture") == 1 and _ops(world, "void") == 0
    assert len(world.service.work_runs) == 1
    assert_consistent(world)


@pytest.mark.parametrize("rewrite", sorted({**ANSWER_REWRITES, "bad_reason": None}))
async def test_malformed_or_uncorrelated_failure_is_never_released(world, rewrite):
    rewrites = {**ANSWER_REWRITES, "bad_reason": _with(reason="Not A Reason")}
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["fulfill"] = [rewrites[rewrite]] * 2
    view = await buy(world, world.alice, "p-1", ref="q-empty")
    assert (view["state"], view["void_operation_id"]) == ("claimed", None)
    assert (await world.purchases.reconcile())["unresolved"] == 1
    _assert_still_claimed(world)
    assert bal(world, "wallet-a") == (10 * UNIT, PRICE, 10 * UNIT - PRICE)
    assert _ops(world, "capture", "void") == 0
    assert check_totals(world.auth.store, world.grant["grant_id"])["committed_subunits"] == PRICE
    assert_consistent(world)

    assert (await world.purchases.reconcile())["resolved"] == 1
    view = await verb(world, "purchase_status", world.alice, "p-1")
    assert (view["state"], view["reason"], view["charged"]) == ("failed", "no_result", False)
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert auth_row(world, world.alice, "p-1")["state"] == "released"
    assert_consistent(world)


async def test_answers_about_another_purchase_are_never_applied(world):
    alice = world.alice
    service = TamperingService(world.service)
    use_services(world, service)
    # Two genuine, well-formed answers about OTHER purchases of the same
    # account, service and offer: one success, one failure.
    assert (await buy(world, alice, "p-2", ref="q-other"))["state"] == "completed"
    assert (await buy(world, alice, "p-3", ref="q-empty"))["state"] == "failed"
    rows = {rid: world.purchases._row(alice.account_id, rid) for rid in ("p-2", "p-3")}
    foreign = {rid: world.service._answer(world.service._row(row["fulfillment_id"]))
               for rid, row in rows.items()}
    assert foreign["p-2"]["outcome"] == "succeeded" and foreign["p-3"]["outcome"] == "failed"

    service.rewrites["fulfill"] = [lambda _: dict(foreign["p-2"]),
                                   lambda _: dict(foreign["p-3"])]
    assert (await buy(world, alice, "p-1"))["state"] == "claimed"
    assert (await world.purchases.reconcile())["unresolved"] == 1
    _assert_still_claimed(world)
    assert bal(world, "wallet-a") == (10 * UNIT - PRICE, PRICE, 10 * UNIT - 2 * PRICE)
    assert bal(world, "svc-revenue") == (PRICE, 0, PRICE)
    # The other purchases are untouched.
    for rid, row in rows.items():
        assert tuple(world.purchases._row(alice.account_id, rid)) == tuple(row)

    assert (await world.purchases.reconcile())["resolved"] == 1
    p1 = await verb(world, "purchase_status", alice, "p-1")
    assert p1["state"] == "completed"
    assert p1["result_ref"] not in (rows["p-2"]["result_ref"], None)
    assert bal(world, "svc-revenue") == (2 * PRICE, 0, 2 * PRICE)

    # Result retrieval: another purchase's stored result, or this purchase's
    # correlation with another result, is never returned.
    p2_result = await world.service.result(world.purchases._order(rows["p-2"]))
    assert p2_result["content"] == "another synthetic answer"
    for rewrite in (
        lambda _: dict(p2_result),
        lambda a: {**a, "result_ref": p2_result["result_ref"],
                   "content": p2_result["content"]},
        *ANSWER_REWRITES.values(),
        _with(content=None),
        _with(outcome="in_progress"),
    ):
        service.rewrites["result"] = [rewrite]
        before = snapshot_balance(world.store), snapshot_auth(world.auth)
        err = await verb_error(world, "purchase_result", alice, "p-1")
        assert err.code == "service_unavailable"
        assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    got = await verb(world, "purchase_result", alice, "p-1")
    assert got == {"request_id": "p-1", "result_ref": p1["result_ref"], "content": ANSWER}
    assert_consistent(world)


async def test_record_with_unbound_fulfillment_reference_is_never_settled(world):
    world.service.faults["fulfill"] = ["down"]
    assert (await buy(world, world.alice, "p-1"))["state"] == "claimed"
    # Corrupt the record (test-only: the guard is dropped in this disposable
    # database to do so).
    with transaction(world.store.db) as conn:
        conn.execute("DROP TRIGGER purchase_requests_identity_immutable")
        conn.execute("UPDATE purchase_requests SET fulfillment_id = ? WHERE request_id = 'p-1'",
                     (OTHER_FID,))
    for _ in range(2):
        assert (await world.purchases.reconcile())["unresolved"] == 1
    # The service was never asked; nothing charged or released.
    assert snapshot_service(world.service) == {"fulfillments": [], "results": []}
    assert world.service.work_runs == []
    _assert_still_claimed(world)
    assert bal(world, "wallet-a") == (10 * UNIT, PRICE, 10 * UNIT - PRICE)
    assert _ops(world, "capture", "void") == 0
    checked = world.purchases.verify_purchases()
    assert not checked["ok"]
    assert any("not bound" in p for p in checked["problems"])


# --------------------------------------------------------------------------
# Durable purchased results
# --------------------------------------------------------------------------


async def test_purchased_results_are_durable_and_bound_to_their_fulfillment(world):
    alice = world.alice
    done = await buy(world, alice, "p-1")
    assert (await buy(world, alice, "p-2", ref="q-empty"))["state"] == "failed"
    world.service.faults["fulfill"] = ["crash_before_work"]
    assert (await buy(world, alice, "p-3"))["state"] == "claimed"
    fid = {rid: world.purchases._row(alice.account_id, rid)["fulfillment_id"]
           for rid in ("p-1", "p-2", "p-3")}
    now = utc_now()
    insert_result = ("INSERT INTO results (result_ref, fulfillment_id, content, created_at) "
                     "VALUES ('res_injected', ?, 'x', ?)")
    insert_fulfillment = (
        "INSERT INTO fulfillments (fulfillment_id, order_digest, offer_id, request_ref, "
        "state, result_ref, reason, created_at, updated_at) "
        "VALUES (?, 'digest', 'offer-basic', 'q-known', ?, ?, ?, ?, ?)"
    )
    before = snapshot_service(world.service)
    for sql, params in (
        # Stored results can be neither deleted nor changed nor moved.
        ("DELETE FROM results", ()),
        ("UPDATE results SET content = 'x'", ()),
        ("UPDATE results SET fulfillment_id = ?", (fid["p-3"],)),
        ("UPDATE results SET result_ref = 'res_other'", ()),
        # A result only for a started fulfillment, one per fulfillment.
        (insert_result, (fid["p-1"], now)),
        (insert_result, (fid["p-2"], now)),
        (insert_result, (OTHER_FID, now)),
        # Success only with this fulfillment's own stored result.
        ("UPDATE fulfillments SET state = 'succeeded', result_ref = ? "
         "WHERE fulfillment_id = ?", (done["result_ref"], fid["p-3"])),
        ("UPDATE fulfillments SET state = 'succeeded', result_ref = 'res_missing' "
         "WHERE fulfillment_id = ?", (fid["p-3"],)),
        # A started fulfillment's identity and order are fixed.
        ("UPDATE fulfillments SET request_ref = 'q-other' WHERE fulfillment_id = ?",
         (fid["p-3"],)),
        ("UPDATE fulfillments SET offer_id = 'offer-other' WHERE fulfillment_id = ?",
         (fid["p-3"],)),
        ("UPDATE fulfillments SET order_digest = 'x' WHERE fulfillment_id = ?", (fid["p-3"],)),
        # A fulfillment is recorded as started first, never with an outcome.
        (insert_fulfillment, ("ful_" + "1" * 40, "succeeded", done["result_ref"], None, now, now)),
        (insert_fulfillment, ("ful_" + "2" * 40, "failed", None, "no_result", now, now)),
        # Final outcomes and records stay.
        ("UPDATE fulfillments SET result_ref = 'res_other' WHERE fulfillment_id = ?",
         (fid["p-1"],)),
        ("DELETE FROM fulfillments WHERE fulfillment_id = ?", (fid["p-3"],)),
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.service.db) as conn:
                conn.execute(sql, params)
    assert snapshot_service(world.service) == before

    # The legitimate paths are unaffected: recovery without a stored result
    # is a confirmed failure, and the paid result is still returned.
    assert world.service.recover() == 1
    assert (await world.purchases.reconcile())["resolved"] == 1
    view = await verb(world, "purchase_status", alice, "p-3")
    assert (view["state"], view["reason"]) == ("failed", "interrupted")
    got = await verb(world, "purchase_result", alice, "p-1")
    assert (got["result_ref"], got["content"]) == (done["result_ref"], ANSWER)
    assert_consistent(world)


def test_existing_service_database_gains_the_result_guards(tmp_path):
    path = tmp_path / "svc.db"
    guards = {"results_no_delete", "results_for_started_fulfillment",
              "fulfillments_start_only", "fulfillments_identity_immutable",
              "fulfillments_success_has_own_result"}

    def triggers(svc):
        return {r[0] for r in svc.db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'")}

    svc = SyntheticFulfillmentService(path, service_id=SVC, offers={}, catalog={})
    assert guards <= triggers(svc)
    with transaction(svc.db) as conn:
        for name in guards:
            conn.execute(f"DROP TRIGGER {name}")
    svc.close()
    reopened = SyntheticFulfillmentService(path, service_id=SVC, offers={}, catalog={})
    try:
        assert guards <= triggers(reopened)
    finally:
        reopened.close()


# --------------------------------------------------------------------------
# Real sockets (development config: plumbing, not isolation)
# --------------------------------------------------------------------------


async def test_purchase_over_real_sockets_in_development(config, tmp_path):
    cfg = enable(config)  # every role is the current uid here
    auth = AuthService(cfg)
    auth_server = auth.build_server()
    await auth_server.start()
    store = BalanceStore(tmp_path / "balance" / "balance.db")
    service = SyntheticFulfillmentService(
        tmp_path / "svc" / "svc.db", service_id=SVC,
        offers={"offer-basic": (ASSET, PRICE)}, catalog={"q-known": ANSWER},
    )
    server = None
    try:
        rpc = RpcClient(cfg.paths.auth_socket)
        account = (await rpc.call("create_account"))["account_id"]
        execution = (await rpc.call(
            "create_execution", account_id=account, resource_id=RESOURCE_ID,
        ))["execution_id"]
        token = (await rpc.call(
            "issue_token", capability=BALANCE_PURCHASE_CAPABILITY, account_id=account,
            execution_id=execution, bound_ip=IP,
        ))["token"]
        await rpc.call("create_grant", capability=BALANCE_PURCHASE_CAPABILITY,
                       account_id=account, asset_code=ASSET, service_id=SVC)
        store.define_asset(ADMIN, ASSET)
        store.open_account(ADMIN, "wallet-p", asset_code=ASSET, owner_ref=account)
        store.open_account(ADMIN, "svc-revenue", asset_code=ASSET, owner_ref=SVC, kind="system")
        define_offer(store, ADMIN, "offer-basic", service_id=SVC, asset_code=ASSET,
                     price=PRICE, beneficiary_account_id="svc-revenue")
        store.issue(FUNDER, "fund-p", asset_code=ASSET, amount=3 * UNIT,
                    to_account_id="wallet-p", funding_ref="funding-p")

        purchases = BalancePurchases(store, cfg, services={SVC: service})  # real AuthClient
        socket_path = cfg.paths.run_dir / "balance-purchase.sock"
        server = build_purchase_server(purchases, socket_path, caller_roles=(Role.DASH,))
        await server.start()
        client = RpcClient(socket_path)
        args = dict(token=token, source_ip=IP, request_id="s-1", from_account_id="wallet-p",
                    offer_id="offer-basic", request_ref="q-known")
        view = await client.call("purchase_submit", **args)
        assert (view["state"], view["amount"]) == ("completed", PRICE)
        assert await client.call("purchase_submit", **args) == view
        got = await client.call("purchase_result", token=token, source_ip=IP, request_id="s-1")
        assert got["content"] == ANSWER
        with pytest.raises(RpcError) as excinfo:
            await client.call("transfer_submit", token=token, source_ip=IP)
        assert excinfo.value.code == "denied"
        assert set(PURCHASE_VERBS) == {"purchase_submit", "purchase_status",
                                       "purchase_cancel", "purchase_result"}
        assert store.verify()["ok"] is True
        assert purchases.verify_purchases()["ok"] is True
    finally:
        if server is not None:
            await server.stop()
        store.close()
        service.close()
        await auth_server.stop()
        auth.store.db.close()

def check_totals(store, grant_id):
    # Test-only aggregation of original authorization facts. No Auth budget.
    fields = store.purchase_limits(grant_id)
    if fields is None:
        return None
    rows = store.db.execute("SELECT * FROM purchase_authorizations WHERE grant_id=?", (grant_id,))
    fields["committed_subunits"] = sum(
        row["amount"]
        for row in rows if row["state"] in ("reserved", "claimed", "completed", "settled")
    )
    return fields
