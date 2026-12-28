"""Universal Gateway: offline metered inference (synthetic, opt-in, in-process).

Everything is synthetic: generated Auth accounts and executions, a fictional
asset, invented wallet, quote, service, provider, model, price version and
telemetry source ids, synthetic uids, loopback IPs and an in-memory synthetic
provider. No network, real provider, credential, funds or configuration.

Harness as in tests/test_balance_metered.py: Auth's handlers are called
in-process with a kernel-shaped CallContext and Auth's own uid policy applied
first. Balance runs as the Balance uid; the Gateway as the inference uid.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import re
import sqlite3
import threading
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from common.clients import Introspection
from common.config import BALANCE_METERED_CAPABILITY, ConfigError, Mode, Role
from common.dbutil import transaction, utc_now
from common.metered_intent import dispatch_digest
from common.sockrpc import CallContext, RpcError
from common.transfer_intent import AMOUNT_MAX
from services.auth_service.accounts import create_account, create_execution
from services.auth_service.service import AuthService
from services.balance_service.metered import (
    BalanceMetered,
    build_metered_server,
    define_quote,
    gate_open,
    list_incidents,
)
from services.balance_service.store import (
    CAP_CORRECT,
    CAP_ISSUE,
    CAP_SETUP,
    CAP_SYSTEM,
    BalanceStore,
    TrustedCaller,
)
from services.gateway_service.inference import (
    MAX_INPUT_CHARS,
    MAX_RAW_INPUT_CHARS,
    TOKENS_MAX,
    InferenceAdapter,
    InferenceGateway,
    InferenceQuote,
    InvalidInferenceRequest,
    RequestOrigin,
    gateway_inference_enabled,
    normalize_request,
)
from services.synthetic_service.inference_provider import SyntheticInferenceProvider
from services.synthetic_service.metering import SyntheticMeteringService
from test_balance_metered import LARGE, SMALL, _bounded, _Work

ROOT = Path(__file__).resolve().parent.parent
RESOURCE_ID = "synthetic-host-1"
ASSET = "SYNTH"
IP = "127.0.0.1"
#: What the transport observed: the only source of the caller's address.
ORIGIN = RequestOrigin(source_ip=IP)
SVC = "synthetic-gateway"
PROVIDER = "synthetic-provider"
MODEL = "synthetic-model-1"
PRICE = "synthetic-price-v1"
SOURCE = "synthetic-telemetry"
IN_RATE, OUT_RATE = 3, 7
MAX_IN, MAX_OUT = 64, 16
MAX = 400                         # >= 64 * 3 + 16 * 7 = 304: enforceable
PROMPT = "hello synthetic world"  # 3 synthetic tokens
COST = 3 * IN_RATE + 4 * OUT_RATE  # 4 output tokens by default: 37
OVER = 3 * IN_RATE + 100 * OUT_RATE  # the provider ignored the output limit: 709

QUOTE = InferenceQuote(
    quote_id="quote-infer-1", service_id=SVC, provider_id=PROVIDER, model_id=MODEL,
    max_input_tokens=MAX_IN, max_output_tokens=MAX_OUT, price_version=PRICE,
    input_rate=IN_RATE, output_rate=OUT_RATE, asset_code=ASSET, max_cost=MAX,
    beneficiary_account_id="svc-revenue",
)

ADMIN = TrustedCaller("synthetic-owner", capabilities=frozenset({CAP_SETUP}))
FUNDER = TrustedCaller("synthetic-funding-system", actor="synthetic-owner",
                       capabilities=frozenset({CAP_ISSUE}))
SYSTEM = TrustedCaller("synthetic-auditor", capabilities=frozenset({CAP_SYSTEM}))
CORRECTOR = TrustedCaller("synthetic-reconciler", actor="synthetic-owner",
                          capabilities=frozenset({CAP_CORRECT}))

ADAPTER_TABLES = ("inference_requests", "inference_dispatches", "inference_results",
                  "usage_evidence", "evidence_rejections")


class SimulatedCrash(Exception):
    """The Gateway process dies at this point (in-process simulation)."""


# --------------------------------------------------------------------------
# Harness
# --------------------------------------------------------------------------


def ctx(cfg, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


def enabled(config, **gateway):
    uids = {role: 25_000 + i for i, role in enumerate(Role)}
    raw = dict(config.raw)
    raw["resources"] = {RESOURCE_ID: {"type": "agent_host"}}
    raw["balance"] = {"account_metered": True}
    # Standalone adapter tests have no coordinator. The world fixture
    # supplies the actual owner-provisioned pin for all registration tests.
    raw["gateway"] = {"metered_inference": True, "balance_pin": "0"*32 + ":0:0", **gateway}
    return dataclasses.replace(config, service_uids=uids, raw=raw)


class DirectAuth:
    """Auth's handlers as the given uid, Auth's uid policy first; behaves
    like AuthClient. `faults[verb]`: "down" or "lost", one per call."""

    def __init__(self, service: AuthService, caller: CallContext) -> None:
        self.service = service
        self.caller = caller
        self.faults: dict[str, list[str]] = {}
        self.calls: list[str] = []
        self.crash_on_system_state = False

    def _allows(self, verb: str) -> bool:
        return self.service.build_server().policy.allows(verb, self.caller.uid)

    def _fault(self, verb: str) -> str | None:
        pending = self.faults.get(verb) or []
        return pending.pop(0) if pending else None

    async def introspect(self, token, *, capability, source_ip):
        if not self._allows("introspect"):
            return Introspection(valid=False, reason="auth_unavailable")
        result = await self.service.introspect(
            self.caller, {"token": token, "capability": capability, "source_ip": source_ip},
        )
        return Introspection(**result)

    async def system_state(self) -> str:
        self.calls.append("system_state")
        if self.crash_on_system_state:
            raise SimulatedCrash()
        if self._fault("system_state") == "down":
            raise RpcError("unavailable", "synthetic outage")
        if not self._allows("system_state"):
            raise RpcError("denied")
        return (await self.service.system_state(self.caller, {}))["state"]

    async def metered_call(self, verb, **args):
        self.calls.append(verb)
        mode = self._fault(verb)
        if mode == "down":
            raise RpcError("unavailable", "synthetic outage")
        if not self._allows(verb):
            raise RpcError("denied")
        result = await getattr(self.service, verb)(self.caller, json.loads(json.dumps(args)))
        result = json.loads(json.dumps(result))
        if mode == "lost":
            raise RpcError("timeout", "synthetic lost reply")
        return result


@dataclass
class Payer:
    account_id: str
    execution_id: str
    infer_token: str
    metered_token: str
    wallet: str


async def issue(w, account_id, execution_id, capability) -> str:
    issued = await w.auth.issue_token(ctx(w.cfg, Role.DASH), {
        "capability": capability, "account_id": account_id,
        "execution_id": execution_id, "bound_ip": IP,
    })
    return issued["token"]


async def new_execution(w, account_id: str, wallet: str) -> Payer:
    with transaction(w.auth.store.db) as conn:
        execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
    return Payer(account_id, execution_id,
                 await issue(w, account_id, execution_id, "infer"),
                 await issue(w, account_id, execution_id, BALANCE_METERED_CAPABILITY), wallet)


async def new_payer(w, wallet: str) -> Payer:
    with transaction(w.auth.store.db) as conn:
        account_id = create_account(conn, created_by="OWNER")
    return await new_execution(w, account_id, wallet)


async def grant(w, who: Payer) -> dict:
    return await w.auth.create_grant(ctx(w.cfg, Role.DASH), {
        "capability": BALANCE_METERED_CAPABILITY, "account_id": who.account_id,
        "asset_code": ASSET, "service_id": SVC,
    })


def open_world(w, *, trusted: frozenset[str] = frozenset({SOURCE})) -> None:
    w.store = BalanceStore(w.db_path)
    w.balance_auth = DirectAuth(w.auth, ctx(w.cfg, Role.BALANCE))
    w.gateway_auth = DirectAuth(w.auth, ctx(w.cfg, Role.INFER))
    w.adapter = InferenceAdapter(
        w.gw_path, w.cfg, quote=w.quote, provider=w.provider, authority=w.gateway_auth,
        trusted_sources=trusted,
    )
    w.provider.telemetry_sink = w.adapter.ingest_usage
    w.metered = BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                               services={SVC: w.adapter})
    w.gateway = InferenceGateway(w.cfg, metered=w.metered, adapter=w.adapter,
                                 authority=w.gateway_auth)


def close_world(w) -> None:
    w.store.close()
    w.adapter.close()


def restart(w) -> None:
    """Everything of ours restarts; the external provider does not."""
    close_world(w)
    w.auth.store.db.close()
    w.auth = AuthService(w.cfg)
    open_world(w)


OTHER_SVC = "synthetic-other"
THIRD_SVC = "synthetic-third"


async def serve_service(w, svc: str, quote_id: str, *payers: Payer) -> InferenceQuote:
    """Set up another (distinct) inference service on the same Balance and
    Auth: its revenue wallet, its Balance quote and the payers' grants."""
    revenue = f"{svc}-revenue"
    w.store.open_account(ADMIN, revenue, asset_code=ASSET, owner_ref=svc, kind="system")
    define_quote(w.store, ADMIN, quote_id, service_id=svc, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id=revenue)
    for who in payers:
        await w.auth.create_grant(ctx(w.cfg, Role.DASH), {
            "capability": BALANCE_METERED_CAPABILITY, "account_id": who.account_id,
            "asset_code": ASSET, "service_id": svc,
        })
    return dataclasses.replace(QUOTE, quote_id=quote_id, service_id=svc,
                               beneficiary_account_id=revenue)


def open_gateway(w, path, quote, provider=None):
    """A Gateway with its own database, coordinator and (optionally) its own
    provider, on the same Balance and Auth. Supported only for a service no
    other Gateway database serves."""
    provider = provider or w.provider
    adapter = InferenceAdapter(path, w.cfg, quote=quote, provider=provider,
                               authority=w.gateway_auth, trusted_sources=frozenset({SOURCE}))
    try:
        if provider is not w.provider:
            provider.telemetry_sink = adapter.ingest_usage
        metered = BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                                 services={quote.service_id: adapter})
        gateway = InferenceGateway(w.cfg, metered=metered, adapter=adapter,
                                   authority=w.gateway_auth)
    except BaseException:
        adapter.close()
        raise
    return adapter, metered, gateway


def reopen_gateway(w, quote, services=None):
    """Our own Gateway database reopened with another quote of its service:
    the same store, so the same owner. `close_world` + `open_world`
    restores the configured one."""
    w.adapter.close()
    w.adapter = InferenceAdapter(w.gw_path, w.cfg, quote=quote, provider=w.provider,
                                 authority=w.gateway_auth, trusted_sources=frozenset({SOURCE}))
    w.provider.telemetry_sink = w.adapter.ingest_usage
    metered = BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                             services={quote.service_id: w.adapter, **(services or {})})
    gateway = InferenceGateway(w.cfg, metered=metered, adapter=w.adapter,
                               authority=w.gateway_auth)
    return w.adapter, metered, gateway


def _rows(db, table: str) -> list[str]:
    return sorted(repr(tuple(r)) for r in db.execute(f"SELECT * FROM {table}"))


def everything(w, *adapters, scheduling: bool = True) -> tuple:
    """Every durable effect a coordinator could have, anywhere: Balance's
    records, holds, balances, operations, owners and (unless `scheduling`
    is False) recovery scheduling, Auth's authorizations and the calls made
    to it, every Gateway database's dispatches, and what the provider
    received."""
    tables = ["metered_requests", "holds", "balances", "operations", "metered_incidents",
              "metered_service_owners", "metered_dispatch_owners"]
    if scheduling:
        tables += ["metered_reconcile_turn",
                   "metered_recovery_progress"]
    if scheduling and w.store.db.execute("SELECT 1 FROM sqlite_master WHERE name='metered_reconcile_cursor'").fetchone():
        tables.append("metered_reconcile_cursor")
    return (
        *(_rows(w.store.db, t) for t in tables),
        _rows(w.auth.store.db, "metered_authorizations"), list(w.balance_auth.calls),
        *(_rows(a.db, "inference_dispatches") for a in (w.adapter, *adapters)),
        list(w.provider.received),
    )


def assert_second_database_refused(w, path, *, quote=QUOTE, provider=None,
                                   services=None) -> None:
    """A second, independent Gateway database serving the inference service
    of `quote` on the same Balance store (with any other registrations):
    Balance's coordinator is refused at construction, before it can record,
    reserve, claim, dispatch, poll or settle anything, and nothing at all
    changes. Asserted twice (a retry is refused the same way)."""
    adapter = InferenceAdapter(path, w.cfg, quote=quote, provider=provider or w.provider,
                               authority=w.gateway_auth, trusted_sources=frozenset({SOURCE}))
    try:
        assert adapter.recovery_owner() != w.adapter.recovery_owner()
        before = everything(w, adapter)
        for _ in range(2):
            with pytest.raises(ConfigError, match="another Gateway store"):
                BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                               services={quote.service_id: adapter, **(services or {})})
            assert everything(w, adapter) == before
    finally:
        adapter.close()


@pytest.fixture
async def world(config, tmp_path):
    ledger = BalanceStore(tmp_path / "balance" / "balance.db")
    try:
        cfg = enabled(config, balance_pin=ledger.provision_gateway_ledger(ADMIN))
    finally:
        ledger.close()
    w = SimpleNamespace(
        cfg=cfg, auth=AuthService(cfg),
        db_path=tmp_path / "balance" / "balance.db",
        gw_path=tmp_path / "gateway" / "inference.db", quote=QUOTE,
        provider=SyntheticInferenceProvider(
            provider_id=PROVIDER, model_id=MODEL, price_version=PRICE,
            input_rate=IN_RATE, output_rate=OUT_RATE, telemetry_source=SOURCE,
        ),
    )
    w.alice = await new_payer(w, "wallet-a")
    w.bob = await new_payer(w, "wallet-b")
    w.carol = await new_payer(w, "wallet-c")
    open_world(w)
    store = w.store
    store.define_asset(ADMIN, ASSET)
    for who in (w.alice, w.bob, w.carol):
        store.open_account(ADMIN, who.wallet, asset_code=ASSET, owner_ref=who.account_id)
    store.open_account(ADMIN, "svc-revenue", asset_code=ASSET, owner_ref=SVC, kind="system")
    # Setup time: the Balance side of the one inference quote.
    define_quote(store, ADMIN, QUOTE.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="svc-revenue")
    store.issue(FUNDER, "fund-a", asset_code=ASSET, amount=10_000, to_account_id="wallet-a",
                funding_ref="funding-a")
    store.issue(FUNDER, "fund-b", asset_code=ASSET, amount=1_000, to_account_id="wallet-b",
                funding_ref="funding-b")
    store.issue(FUNDER, "fund-c", asset_code=ASSET, amount=100, to_account_id="wallet-c",
                funding_ref="funding-c")
    w.supply = 11_100
    w.grant_a = await grant(w, w.alice)
    w.grant_b = await grant(w, w.bob)
    yield w
    close_world(w)
    w.auth.store.db.close()


def args_for(who: Payer, request_id: str, *, prompt=PROMPT, max_out=8, model=MODEL,
             wallet=None, **extra) -> dict:
    args = {
        "infer_token": who.infer_token, "metered_token": who.metered_token,
        "request_id": request_id, "from_account_id": wallet or who.wallet,
        "request": {"model": model, "input": prompt, "max_output_tokens": max_out},
    }
    args.update(extra)
    return args


async def infer(w, who, request_id, *, origin=ORIGIN, gateway=None, **kwargs) -> dict:
    return await (gateway or w.gateway).infer(origin, args_for(who, request_id, **kwargs))


async def infer_error(w, who, request_id, **kwargs) -> RpcError:
    with pytest.raises(RpcError) as excinfo:
        await infer(w, who, request_id, **kwargs)
    return excinfo.value


def read_args(who: Payer, request_id: str) -> dict:
    return {"infer_token": who.infer_token, "metered_token": who.metered_token,
            "request_id": request_id}


def bal(w, wallet: str) -> tuple[int, int, int]:
    b = w.store.get_balance(SYSTEM, wallet)
    return b["posted"], b["held"], b["available"]


def count(db, table: str) -> int:
    return db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def ops(w, *types) -> int:
    marks = ",".join("?" for _ in types)
    return w.store.db.execute(
        f"SELECT COUNT(*) FROM operations WHERE op_type IN ({marks})", types,
    ).fetchone()[0]


def balance_row(w, who, request_id):
    return w.metered._row(who.account_id, request_id)


def auth_row(w, who, request_id):
    return w.auth.store.db.execute(
        "SELECT * FROM metered_authorizations WHERE account_id = ? AND request_id = ?",
        (who.account_id, request_id),
    ).fetchone()


def binding(w, who, request_id):
    return w.adapter.binding(who.account_id, request_id)


def dispatch_row(w, who, request_id):
    return w.adapter._row(binding(w, who, request_id)["dispatch_id"])


def recorded(w) -> tuple:
    """Everything a request could have recorded, anywhere."""
    return (
        tuple(count(w.adapter.db, t) for t in ADAPTER_TABLES),
        count(w.store.db, "metered_requests"), count(w.store.db, "holds"),
        count(w.auth.store.db, "metered_authorizations"),
        len(w.provider.received),
    )


def assert_consistent(w, other_stores: dict | None = None) -> None:
    """`other_stores` maps another service's id to its own Gateway database
    (a connection): its Balance records are checked against that database.
    A record of any service without a Gateway database here fails."""
    gateway_dbs = {w.adapter.service_id: w.adapter.db, **(other_stores or {})}
    result = w.store.verify()
    assert result["ok"], result["problems"]
    checked = w.metered.verify_metered()
    assert checked["ok"], checked["problems"]
    total = sum(r["posted"] for r in w.store.db.execute(
        "SELECT b.posted FROM balances b JOIN accounts a USING (account_id) "
        "WHERE a.kind IN ('agent', 'system')"))
    assert total == w.supply                        # conservation
    for r in w.store.db.execute("SELECT kind, posted, held FROM balances"):
        if r["kind"] != "issuance":
            assert 0 <= r["held"] <= r["posted"]    # no debt, no overdraft
    for r in w.store.db.execute("SELECT * FROM metered_requests"):
        # Every Balance record is bound to exactly one Gateway binding and
        # dispatch, of the same account and execution, in its own service's
        # Gateway database.
        gw_db = gateway_dbs.get(r["service_id"])
        assert gw_db is not None, r["service_id"]
        b = gw_db.execute(
            "SELECT * FROM inference_requests WHERE request_ref = ?", (r["request_ref"],)
        ).fetchone()
        assert b is not None
        assert (b["account_id"], b["request_id"], b["execution_id"], b["payer_account_id"],
                b["dispatch_id"]) == (r["account_id"], r["request_id"], r["execution_id"],
                                      r["payer_account_id"], r["dispatch_id"])
        if r["state"] == "settled" and r["settlement_basis"] == "usage_evidence":
            final = gw_db.execute(
                "SELECT * FROM usage_evidence WHERE dispatch_id = ? AND role = 'final'",
                (r["dispatch_id"],),
            ).fetchone()
            assert (final["statement_id"], final["actual_cost"]) == (
                r["evidence_id"], r["actual_cost"])
        if r["state"] == "settled" and r["auth_finalized"]:
            a = w.auth.store.db.execute(
                "SELECT * FROM metered_authorizations WHERE account_id = ? AND request_id = ?",
                (r["account_id"], r["request_id"]),
            ).fetchone()
            assert (a["state"], a["charged_amount"]) == ("settled", r["charged_amount"])
    # At most one provider execution per dispatch, and only for dispatches
    # the Gateway marked as sent.
    runs = w.provider.executions
    assert len(runs) == len(set(runs))
    for key in runs:
        assert w.adapter._row(key)["state"] in ("sending", "completed")


# --------------------------------------------------------------------------
# Off by default; setup-only quote
# --------------------------------------------------------------------------


def make_provider(**overrides) -> SyntheticInferenceProvider:
    values = dict(provider_id=PROVIDER, model_id=MODEL, price_version=PRICE,
                  input_rate=IN_RATE, output_rate=OUT_RATE, telemetry_source=SOURCE)
    values.update(overrides)
    return SyntheticInferenceProvider(**values)


def adapter_for(cfg, path, provider=None, quote=QUOTE):
    return InferenceAdapter(path, cfg, quote=quote, provider=provider or make_provider(),
                            authority=None, trusted_sources=frozenset({SOURCE}))


def test_shipped_config_does_not_enable_the_gateway(config, tmp_path):
    raw = yaml.safe_load((ROOT / "control-plane/policy/control_plane.yaml").read_text())
    assert "gateway" not in raw and "balance" not in raw
    assert not gateway_inference_enabled(config)
    with pytest.raises(ConfigError):
        adapter_for(config, tmp_path / "a.db")
    assert not (tmp_path / "a.db").exists()
    on = enabled(config)
    for raw_patch in ({"gateway": {"metered_inference": "true"}},
                      {"gateway": {"metered_inference": 1}},
                      {"gateway": {"metered_inference": None}},
                      {"gateway": True},
                      {"balance": {"account_metered": False}}):
        cfg = dataclasses.replace(on, raw={**on.raw, **raw_patch})
        assert not gateway_inference_enabled(cfg)
        with pytest.raises(ConfigError):
            adapter_for(cfg, tmp_path / "b.db")
    with pytest.raises(ConfigError):
        adapter_for(dataclasses.replace(on, mode=Mode.PRODUCTION), tmp_path / "c.db")
    assert gateway_inference_enabled(on)


def test_only_the_approved_synthetic_provider_is_connected(config, tmp_path):
    cfg = enabled(config)

    class RealLooking(SyntheticInferenceProvider):
        synthetic = False
    with pytest.raises(ConfigError):
        adapter_for(cfg, tmp_path / "a.db", provider=make_provider(provider_id="other-provider"))
    with pytest.raises(ConfigError):
        adapter_for(cfg, tmp_path / "a.db", provider=RealLooking(
            provider_id=PROVIDER, model_id=MODEL, price_version=PRICE, input_rate=IN_RATE,
            output_rate=OUT_RATE, telemetry_source=SOURCE))
    with pytest.raises(ConfigError):
        InferenceAdapter(tmp_path / "a.db", cfg, quote=QUOTE, provider=make_provider(),
                         authority=None, trusted_sources=frozenset())
    # The approved provider id is not enough: it must execute the quote's
    # model and price at its price version, or it would run requests whose
    # response and usage are then rejected, leaving the hold pending.
    # The same holds for the rates it states its cost at (same price version,
    # other rates: every genuine statement would be a cost mismatch) and for
    # where its usage comes from (an untrusted source: every statement
    # rejected).
    for name, overrides in (("model", {"model_id": "synthetic-model-2"}),
                            ("price", {"price_version": "synthetic-price-v0"}),
                            ("in_rate", {"input_rate": IN_RATE + 1}),
                            ("out_rate", {"output_rate": OUT_RATE - 1}),
                            ("zero_rate", {"output_rate": 0}),
                            ("float_rate", {"input_rate": float(IN_RATE)}),
                            ("bool_rate", {"input_rate": True}),
                            ("source", {"telemetry_source": "other-telemetry"})):
        path = tmp_path / f"{name}.db"
        with pytest.raises(ConfigError):
            adapter_for(cfg, path, provider=make_provider(**overrides))
        assert not path.exists()
    # Without a named idempotency scope there is no way to tell which
    # provider record received a send: refused.
    for scope in (None, "", 7, "bad scope"):
        provider = make_provider()
        provider.idempotency_scope = scope
        with pytest.raises(ConfigError):
            adapter_for(cfg, tmp_path / "scope.db", provider=provider)
        assert not (tmp_path / "scope.db").exists()

    class Undeclared:
        synthetic = True
        provider_id = PROVIDER
    with pytest.raises(ConfigError):
        adapter_for(cfg, tmp_path / "u.db", provider=Undeclared())


def test_the_quote_is_enforceable_and_immutable(config, tmp_path):
    base = dataclasses.asdict(QUOTE)
    with pytest.raises(ValueError):
        InferenceQuote(**{**base, "max_cost": 303})              # limits could cost 304
    assert InferenceQuote(**{**base, "max_cost": 304}).max_cost == 304
    for bad in ({"input_rate": 3.0}, {"input_rate": True}, {"output_rate": -1},
                {"max_output_tokens": 0}, {"max_input_tokens": 1.5}, {"max_cost": 0},
                {"model_id": "Bad Model"}, {"provider_id": "Bad Provider"},
                {"price_version": ""}, {"asset_code": "synth"}):
        with pytest.raises(ValueError):
            InferenceQuote(**{**base, **bad})

    cfg = enabled(config)
    adapter = adapter_for(cfg, tmp_path / "q.db")
    adapter.close()
    changed = InferenceQuote(**{**base, "output_rate": OUT_RATE + 1})
    with pytest.raises(ConfigError):
        adapter_for(cfg, tmp_path / "q.db", quote=changed)
    adapter = adapter_for(cfg, tmp_path / "q.db")               # the same quote again
    try:
        for sql in ("UPDATE inference_quote SET body = '{}'", "DELETE FROM inference_quote"):
            with pytest.raises(sqlite3.DatabaseError):
                with transaction(adapter.db) as conn:
                    conn.execute(sql)
    finally:
        adapter.close()


def test_every_usage_a_quote_accepts_has_a_settleable_cost():
    """Usage beyond the token limits is verified usage (an overrun), and the
    adapter accepts token counts up to TOKENS_MAX. A quote whose rates could
    price such usage beyond what Balance can represent would turn genuine
    overrun evidence into a rejection, leaving the hold pending with no
    incident: such a quote is refused at setup."""
    base = dataclasses.asdict(QUOTE)
    # The reported case: a one-token limit at 10**17 per token. Its synthetic
    # overrun (100 tokens) would cost 10**19 > AMOUNT_MAX.
    with pytest.raises(ValueError):
        InferenceQuote(**{**base, "max_output_tokens": 1, "input_rate": 0,
                          "output_rate": 10**17, "max_cost": 10**17})
    highest = AMOUNT_MAX // TOKENS_MAX
    for rates in ({"input_rate": 0, "output_rate": highest},
                  {"input_rate": highest, "output_rate": 0},
                  {"input_rate": highest // 2, "output_rate": highest - highest // 2}):
        quote = InferenceQuote(**{**base, "max_input_tokens": 1, "max_output_tokens": 1,
                                  "max_cost": highest, **rates})
        assert quote.cost(TOKENS_MAX, TOKENS_MAX) <= AMOUNT_MAX
    for rates in ({"input_rate": 0, "output_rate": highest + 1},
                  {"input_rate": highest + 1, "output_rate": 0},
                  {"input_rate": highest // 2 + 1, "output_rate": highest - highest // 2}):
        with pytest.raises(ValueError):
            InferenceQuote(**{**base, "max_input_tokens": 1, "max_output_tokens": 1,
                              "max_cost": AMOUNT_MAX, **rates})


async def test_quotes_stored_before_the_rate_bound_stay_readable(world, monkeypatch, tmp_path):
    """The bound on rates applies to quotes offered now. A quote stored
    earlier (before the bound) must still be decoded for the requests bound
    under it: the adapter reopens with its pending telemetry, representable
    usage settles, and status and receipt of its settled requests still pass
    their binding checks. Unrepresentable usage under it is rejected, and
    such a quote cannot be configured for new requests."""
    carol = world.carol
    rate = AMOUNT_MAX // TOKENS_MAX + 1
    body = {**dataclasses.asdict(QUOTE), "quote_id": "quote-legacy", "max_output_tokens": 1,
            "input_rate": 0, "output_rate": rate, "max_cost": rate}
    with pytest.raises(ValueError):
        InferenceQuote(**body)                            # not offerable now
    legacy = InferenceQuote.stored(body)
    assert legacy.cost(TOKENS_MAX, TOKENS_MAX) > AMOUNT_MAX
    for bad in ({**body, "max_cost": rate - 1}, {**body, "extra": 1}, {**body, "input_rate": -1},
                {k: v for k, v in body.items() if k != "model_id"}, [body]):
        with pytest.raises(ValueError):
            InferenceQuote.stored(bad)

    # The earlier version, which had no bound, offered it and ran requests.
    world.store.issue(FUNDER, "fund-c-legacy", asset_code=ASSET, amount=2 * rate,
                      to_account_id="wallet-c", funding_ref="funding-c-legacy")
    world.supply += 2 * rate
    await grant(world, carol)
    define_quote(world.store, ADMIN, legacy.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=rate, beneficiary_account_id="svc-revenue")
    close_world(world)
    monkeypatch.setattr(InferenceQuote, "check_offerable", lambda self: None)
    provider = world.provider
    provider.input_rate, provider.output_rate = 0, rate
    world.quote = legacy
    open_world(world)
    provider.telemetry = ["now", "delayed"]
    settled = await infer(world, carol, "r-1", max_out=1)
    assert (settled["charge"]["charged_amount"], settled["result"]["outcome"]) == (
        rate, "succeeded")
    receipt = await world.gateway.receipt(ORIGIN, read_args(carol, "r-1"))
    pending = await infer(world, carol, "r-2", max_out=1)
    assert (pending["charge"]["state"], pending["result"]["outcome"]) == (
        "dispatching", "succeeded")

    # Upgraded: reopened under the current quote with the provider restored.
    close_world(world)
    monkeypatch.undo()
    provider.input_rate, provider.output_rate = IN_RATE, OUT_RATE
    world.quote = QUOTE
    open_world(world)
    with pytest.raises(ConfigError):     # never offered to new requests again
        adapter_for(world.cfg, tmp_path / "legacy.db", quote=legacy,
                    provider=make_provider(input_rate=0, output_rate=rate))
    assert not (tmp_path / "legacy.db").exists()

    key = binding(world, carol, "r-2")["dispatch_id"]
    huge = provider.usage_record(key, input_tokens=0, output_tokens=TOKENS_MAX,
                                 outcome="succeeded", statement_ref="stmt-huge-1")
    assert world.adapter.ingest_usage(huge) == {"status": "rejected",
                                                "reason": "malformed_usage"}
    assert (await world.gateway.reconcile())["unresolved"] == 1
    provider.emit_pending()                  # priced under the stored quote
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, carol, "r-2")
    assert (row["settlement_basis"], row["actual_cost"], row["charged_amount"]) == (
        "usage_evidence", rate, rate)
    status = await world.gateway.status(ORIGIN, read_args(carol, "r-2"))
    assert status["result"] == pending["result"]
    assert await world.gateway.status(ORIGIN, read_args(carol, "r-1")) == settled
    assert await world.gateway.receipt(ORIGIN, read_args(carol, "r-1")) == receipt
    assert await infer(world, carol, "r-1", max_out=1) == settled
    assert list_incidents(world.store, CORRECTOR) == []
    assert len(provider.executions) == 2
    assert_consistent(world)


@pytest.mark.parametrize("pending", ["reserving", "held", "claimed"])
async def test_a_pending_request_under_a_quote_stored_before_the_rate_bound_keeps_the_gateway_open(
        world, monkeypatch, pending):
    """An earlier version (no rate bound) offered a quote whose rates are
    over today's bound, ran a request under it, and left another pending
    before any dispatch (`reserving`, `held` or `claimed`). After the
    upgrade no provider at those rates may be configured, so that request
    can never run. The Gateway still opens under its current quote: the
    pending request is kept exactly as it is (never claimed further,
    dispatched or repriced; retries refused as provider_mismatch) for an
    owner decision, while status and receipts of both stay available, the
    settled one replays, and new requests run under the current quote."""
    carol = world.carol
    rate = AMOUNT_MAX // TOKENS_MAX + 1
    legacy = InferenceQuote.stored(
        {**dataclasses.asdict(QUOTE), "quote_id": "quote-legacy", "max_output_tokens": 1,
         "input_rate": 0, "output_rate": rate, "max_cost": rate})
    world.store.issue(FUNDER, "fund-c-legacy", asset_code=ASSET, amount=2 * rate,
                      to_account_id="wallet-c", funding_ref="funding-c-legacy")
    world.supply += 2 * rate
    await grant(world, carol)
    define_quote(world.store, ADMIN, legacy.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=rate, beneficiary_account_id="svc-revenue")
    close_world(world)
    monkeypatch.setattr(InferenceQuote, "check_offerable", lambda self: None)
    provider = world.provider
    provider.input_rate, provider.output_rate = 0, rate
    world.quote = legacy
    open_world(world)
    settled = await infer(world, carol, "r-1", max_out=1)
    assert (settled["charge"]["charged_amount"], settled["result"]["outcome"]) == (
        rate, "succeeded")
    receipt = await world.gateway.receipt(ORIGIN, read_args(carol, "r-1"))
    if pending == "reserving":
        world.balance_auth.faults["metered_reserve"] = ["down"]
        answer = await infer(world, carol, "r-2", max_out=1)
    elif pending == "held":
        world.balance_auth.faults["metered_claim"] = ["down"]
        answer = await infer(world, carol, "r-2", max_out=1)
    else:
        async def crash(row):
            raise SimulatedCrash()
        world.metered._begin_dispatch = crash
        with pytest.raises(SimulatedCrash):
            await infer(world, carol, "r-2", max_out=1)
        del world.metered._begin_dispatch
    assert balance_row(world, carol, "r-2")["state"] == pending

    # Upgraded: reopened under the current quote with the provider restored.
    close_world(world)
    monkeypatch.undo()
    provider.input_rate, provider.output_rate = IN_RATE, OUT_RATE
    world.quote = QUOTE
    open_world(world)                                 # refused before this fix

    def kept_state() -> tuple:
        a = auth_row(world, carol, "r-2")
        return (tuple(balance_row(world, carol, "r-2")), None if a is None else tuple(a),
                bal(world, "wallet-c"))
    for attempt in range(2):
        if attempt:
            restart(world)
        kept = kept_state()
        status = await world.gateway.status(ORIGIN, read_args(carol, "r-2"))
        assert (status["charge"]["state"], status["charge"]["quote_id"], status["result"]) == (
            pending, legacy.quote_id, None)
        error = await infer_error(world, carol, "r-2", max_out=1)
        assert (error.code, error.detail) == ("service_unavailable", "provider_mismatch")
        for coordinator in (world.gateway, world.metered):
            assert (await coordinator.reconcile())["resolved"] == 0
        assert await world.gateway.status(ORIGIN, read_args(carol, "r-1")) == settled
        assert await world.gateway.receipt(ORIGIN, read_args(carol, "r-1")) == receipt
        assert await infer(world, carol, "r-1", max_out=1) == settled
        assert kept_state() == kept
        assert world.adapter._row(balance_row(world, carol, "r-2")["dispatch_id"]) is None
        assert len(provider.executions) == 1
    # New requests run under the current quote.
    fresh = await infer(world, world.alice, "r-new")
    assert (fresh["charge"]["quote_id"], fresh["charge"]["charged_amount"]) == (
        QUOTE.quote_id, COST)
    assert list_incidents(world.store, CORRECTOR) == []
    for check in (world.store.verify(), world.metered.verify_metered()):
        assert check["ok"], check["problems"]


@pytest.mark.parametrize("pending", ["reserving", "held", "claimed"])
async def test_a_pending_request_under_an_unofferable_stored_quote_never_starts_later(
        world, monkeypatch, pending):
    """As above: after the upgrade, a request bound under a stored quote over
    today's rate bound is pending before any dispatch, and the Gateway is
    open under its current quote. The provider object is mutable: once
    running, it is reconfigured back to the stored quote's rates, so it
    executes that quote exactly again. Nothing is started under it anyway:
    recovery (Gateway and Balance), a retry and a status read take no
    authority, hold nothing more, claim and send nothing, across restarts;
    and a dispatch of it by a writer that does not ask first is refused
    before any send, at zero. Work already dispatched under such a quote
    keeps its recovery (see the test above)."""
    carol = world.carol
    rate = AMOUNT_MAX // TOKENS_MAX + 1
    legacy = InferenceQuote.stored(
        {**dataclasses.asdict(QUOTE), "quote_id": "quote-legacy", "max_output_tokens": 1,
         "input_rate": 0, "output_rate": rate, "max_cost": rate})
    world.store.issue(FUNDER, "fund-c-legacy", asset_code=ASSET, amount=2 * rate,
                      to_account_id="wallet-c", funding_ref="funding-c-legacy")
    world.supply += 2 * rate
    await grant(world, carol)
    define_quote(world.store, ADMIN, legacy.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=rate, beneficiary_account_id="svc-revenue")
    close_world(world)
    monkeypatch.setattr(InferenceQuote, "check_offerable", lambda self: None)
    provider = world.provider
    provider.input_rate, provider.output_rate = 0, rate
    world.quote = legacy
    open_world(world)
    assert (await infer(world, carol, "r-1", max_out=1))["charge"]["charged_amount"] == rate
    if pending == "reserving":
        world.balance_auth.faults["metered_reserve"] = ["down"]
        await infer(world, carol, "r-2", max_out=1)
    elif pending == "held":
        world.balance_auth.faults["metered_claim"] = ["down"]
        await infer(world, carol, "r-2", max_out=1)
    else:
        async def crash(row):
            raise SimulatedCrash()
        world.metered._begin_dispatch = crash
        with pytest.raises(SimulatedCrash):
            await infer(world, carol, "r-2", max_out=1)
        del world.metered._begin_dispatch
    assert balance_row(world, carol, "r-2")["state"] == pending

    close_world(world)                                # upgraded, current quote
    monkeypatch.undo()
    provider.input_rate, provider.output_rate = IN_RATE, OUT_RATE
    world.quote = QUOTE
    open_world(world)

    def kept_state() -> tuple:
        a = auth_row(world, carol, "r-2")
        return (tuple(balance_row(world, carol, "r-2")), None if a is None else tuple(a),
                bal(world, "wallet-c"))
    kept = kept_state()
    executions, received = list(provider.executions), list(provider.received)
    for attempt in range(2):
        if attempt:
            restart(world)
        # Reconfigured at run time to execute the stored quote exactly.
        provider.input_rate, provider.output_rate = 0, rate
        row = balance_row(world, carol, "r-2")
        assert world.adapter.binds_dispatch(world.metered._dispatch(row))
        assert not world.adapter.executes_dispatch(world.metered._dispatch(row))
        assert not world.adapter.provider_runs(binding(world, carol, "r-2"))
        error = await infer_error(world, carol, "r-2", max_out=1)
        assert (error.code, error.detail) == ("service_unavailable", "provider_mismatch")
        for coordinator in (world.gateway, world.metered):
            assert (await coordinator.reconcile())["resolved"] == 0
        await world.metered._drive(carol.account_id, "r-2", recovery=True)
        status = await world.gateway.status(ORIGIN, read_args(carol, "r-2"))
        assert (status["charge"]["state"], status["result"]) == (pending, None)
        assert kept_state() == kept
        assert world.adapter._row(row["dispatch_id"]) is None
        assert (provider.executions, provider.received) == (executions, received)
        provider.input_rate, provider.output_rate = IN_RATE, OUT_RATE

    # A writer that dispatches without asking first: refused before any send.
    provider.input_rate, provider.output_rate = 0, rate
    row = balance_row(world, carol, "r-2")
    answer = await world.adapter.dispatch(dict(world.metered._dispatch(row)))
    assert (answer["outcome"], answer["reason"]) == ("not_dispatched", "unofferable_quote")
    assert (provider.executions, provider.received) == (executions, received)
    assert kept_state() == kept
    provider.input_rate, provider.output_rate = IN_RATE, OUT_RATE
    assert list_incidents(world.store, CORRECTOR) == []
    for check in (world.store.verify(), world.metered.verify_metered()):
        assert check["ok"], check["problems"]


async def test_the_gateway_needs_its_adapter_registered_with_balance(world):
    other = BalanceMetered(world.store, world.cfg, authority=world.balance_auth, services={})
    with pytest.raises(ConfigError):
        InferenceGateway(world.cfg, metered=other, adapter=world.adapter,
                         authority=world.gateway_auth)


async def test_clients_cannot_supply_identity_price_cost_or_beneficiary(world):
    before = recorded(world)
    for extra in ({"account_id": world.bob.account_id}, {"execution_id": "x"},
                  {"quote_id": QUOTE.quote_id}, {"max_amount": 1}, {"amount": 1},
                  {"cost": 0}, {"actual_cost": 0}, {"rate": 1}, {"price_version": PRICE},
                  {"beneficiary_account_id": "wallet-b"}, {"provider": PROVIDER},
                  {"service_id": SVC}, {"request_ref": "irf_x"}, {"token": "x"},
                  {"source_ip": IP}):
        assert (await infer_error(world, world.alice, "r-1", **extra)).code == "bad_request"
    assert recorded(world) == before


async def test_the_source_address_comes_only_from_the_transport(world):
    """Token IP binding is checked against the transport-observed address.
    A caller holding both tokens cannot satisfy it by naming the bound
    address in its arguments."""
    alice = world.alice
    elsewhere = RequestOrigin(source_ip="192.0.2.7")
    before = recorded(world)
    # The bound address supplied as an argument, from somewhere else.
    for origin in (elsewhere, ORIGIN):
        error = await infer_error(world, alice, "r-1", origin=origin, source_ip=IP)
        assert error.code == "bad_request"
    assert (await infer_error(world, alice, "r-1", origin=elsewhere)).code == "unauthorized"
    assert recorded(world) == before
    # Reads are bound the same way.
    await infer(world, alice, "r-1")
    for name in ("status", "receipt"):
        verb = getattr(world.gateway, name)
        with pytest.raises(RpcError) as excinfo:
            await verb(elsewhere, {**read_args(alice, "r-1"), "source_ip": IP})
        assert excinfo.value.code == "bad_request"
        with pytest.raises(RpcError) as excinfo:
            await verb(elsewhere, read_args(alice, "r-1"))
        assert excinfo.value.code == "unauthorized"
        await verb(ORIGIN, read_args(alice, "r-1"))
    # Trusted metadata must be an address.
    for bad in ("not-an-ip", 2130706433, ["127.0.0.1"], ""):
        with pytest.raises(ValueError):
            RequestOrigin(source_ip=bad)
    assert len(world.provider.executions) == 1
    assert_consistent(world)


# --------------------------------------------------------------------------
# The flow: private result, one verified charge to the right wallet
# --------------------------------------------------------------------------


async def test_private_result_and_one_verified_charge(world):
    alice, store = world.alice, world.store
    n_ops = count(store.db, "operations")
    answer = await infer(world, alice, "r-1")
    view, result = answer["charge"], answer["result"]

    assert (view["state"], view["settlement_basis"], view["action_outcome"]) == (
        "settled", "usage_evidence", "succeeded")
    assert (view["max_amount"], view["actual_cost"], view["charged_amount"],
            view["released_amount"], view["uncharged_cost"]) == (MAX, COST, COST, MAX - COST, 0)
    assert (view["payer_account_id"], view["beneficiary_account_id"], view["quote_id"]) == (
        "wallet-a", "svc-revenue", QUOTE.quote_id)
    b = binding(world, alice, "r-1")
    assert result == {"outcome": "succeeded", "finish_reason": "stop",
                      "output": world.provider._responses[b["dispatch_id"]]["output"]}
    assert result["output"].startswith("syn-") and len(result["output"].split()) == 4

    # The provider got exactly the request: no identity, wallet or money.
    assert world.provider.received == [{"key": b["dispatch_id"], "model": MODEL,
                                        "input": PROMPT, "max_output_tokens": 8}]
    assert world.provider.executions == [b["dispatch_id"]]
    assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
    assert bal(world, "svc-revenue") == (COST, 0, COST)
    assert count(store.db, "operations") == n_ops + 2          # one hold, one capture
    assert (ops(world, "hold"), ops(world, "capture"), ops(world, "void")) == (1, 1, 0)

    # Attribution: the verified account and execution, end to end.
    row = balance_row(world, alice, "r-1")
    assert (row["execution_id"], row["request_ref"], row["dispatch_id"]) == (
        alice.execution_id, b["request_ref"], b["dispatch_id"])
    arow = auth_row(world, alice, "r-1")
    assert (arow["state"], arow["execution_id"], arow["charged_amount"], arow["grant_id"]) == (
        "settled", alice.execution_id, COST, world.grant_a["grant_id"])

    # Receipt and audit correlation.
    receipt = await world.gateway.receipt(ORIGIN, read_args(alice, "r-1"))
    assert receipt["operation"]["amount"] == COST
    assert receipt["operation"]["refs"] == {
        "metered_request": "r-1", "quote": QUOTE.quote_id, "dispatch": b["dispatch_id"],
        "evidence": row["evidence_id"]}
    [final] = world.adapter.evidence(b["dispatch_id"])
    assert (final["statement_id"], final["role"], final["input_tokens"],
            final["output_tokens"]) == (row["evidence_id"], "final", 3, 4)
    events = world.auth.store.db.execute(
        "SELECT event_type, payload FROM audit_outbox WHERE event_type LIKE 'auth.metered_%' "
        "ORDER BY stream_seq").fetchall()
    assert [e["event_type"] for e in events] == [
        "auth.metered_reserved", "auth.metered_claimed", "auth.metered_settled"]
    for e in events:
        assert row["intent_digest"] in e["payload"] and alice.execution_id in e["payload"]
    assert_consistent(world)

    # Replays are free and identical; nothing runs or moves again.
    before = (recorded(world), count(store.db, "operations"), count(store.db, "audit_outbox"))
    assert await infer(world, alice, "r-1") == answer
    assert await world.gateway.status(ORIGIN, read_args(alice, "r-1")) == answer
    assert await world.gateway.receipt(ORIGIN, read_args(alice, "r-1")) == receipt
    assert (recorded(world), count(store.db, "operations"),
            count(store.db, "audit_outbox")) == before
    assert world.provider.executions == [b["dispatch_id"]]


async def test_two_accounts_same_input_and_request_id_are_isolated(world):
    alice, bob = world.alice, world.bob
    a = await infer(world, alice, "r-1")
    b = await infer(world, bob, "r-1")
    ba, bb = binding(world, alice, "r-1"), binding(world, bob, "r-1")
    # Distinct requests, references and dispatches; each ran once.
    assert ba["request_digest"] != bb["request_digest"]
    assert ba["request_ref"] != bb["request_ref"]
    assert ba["dispatch_id"] != bb["dispatch_id"]
    assert sorted(world.provider.executions) == sorted([ba["dispatch_id"], bb["dispatch_id"]])
    # Each gets its own private result, never the other's.
    assert a["result"]["output"] != b["result"]["output"]
    for who, mine in ((alice, a), (bob, b)):
        seen = await world.gateway.status(ORIGIN, read_args(who, "r-1"))
        assert seen["result"] == mine["result"]
    # Each wallet paid for its own request only.
    assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
    assert bal(world, "wallet-b") == (1_000 - COST, 0, 1_000 - COST)
    assert bal(world, "svc-revenue")[0] == 2 * COST
    for who in (alice, bob):
        row = balance_row(world, who, "r-1")
        assert (row["execution_id"], row["payer_account_id"]) == (who.execution_id, who.wallet)
        assert auth_row(world, who, "r-1")["execution_id"] == who.execution_id

    # Nobody reads another account's request, or another execution's.
    await infer(world, alice, "only-a")
    for name in ("status", "receipt"):
        with pytest.raises(RpcError) as excinfo:
            await getattr(world.gateway, name)(ORIGIN, read_args(bob, "only-a"))
        assert excinfo.value.code == "not_found"
    other_exec = await new_execution(world, alice.account_id, alice.wallet)
    with pytest.raises(RpcError) as excinfo:
        await world.gateway.status(ORIGIN, read_args(other_exec, "only-a"))
    assert excinfo.value.code == "not_found"
    # And nobody pays from another account's wallet.
    before = recorded(world)
    assert (await infer_error(world, bob, "steal", wallet="wallet-a")).code == "not_found"
    assert bal(world, "wallet-a")[0] == 10_000 - 2 * COST
    assert len(world.provider.executions) == 3 and recorded(world)[4] == before[4]
    assert_consistent(world)


async def test_mismatched_or_missing_credentials_record_nothing(world):
    alice, bob = world.alice, world.bob
    other_exec = await new_execution(world, alice.account_id, alice.wallet)
    before = recorded(world)
    cases = {
        "execution_mismatch": dict(infer_token=other_exec.infer_token),
        "account_mismatch": dict(infer_token=bob.infer_token),
        "metered_from_other_account": dict(metered_token=bob.metered_token),
        "no_infer_token": dict(infer_token=""),
        "infer_token_as_both": dict(metered_token=alice.infer_token),
        "metered_token_as_both": dict(infer_token=alice.metered_token),
        "unknown_token": dict(infer_token="cpinf_" + "x" * 43),
        "wrong_ip": dict(origin=RequestOrigin(source_ip="127.0.0.2")),
        "no_observed_ip": dict(origin=RequestOrigin(source_ip=None)),
        "origin_not_trusted_metadata": dict(origin={"source_ip": IP}),
        "origin_as_text": dict(origin=IP),
    }
    for name, extra in cases.items():
        error = await infer_error(world, alice, "r-1", **extra)
        assert error.code == "unauthorized", name
    assert recorded(world) == before
    assert_consistent(world)


@pytest.mark.parametrize("token", ["\ud800", "cpinf_\udfff", "\udc80" * 43])
@pytest.mark.parametrize("which", ["infer_token", "metered_token"])
async def test_an_unencodable_credential_is_unauthorized_before_auth(world, which, token):
    """Auth hashes a credential's UTF-8 encoding; text without one (a lone
    surrogate) must be refused as no credential, never reach Auth and
    raise there, on every verb."""
    alice = world.alice
    await infer(world, alice, "r-1")
    before = recorded(world)
    assert (await infer_error(world, alice, "r-2", **{which: token})).code == "unauthorized"
    for name in ("status", "receipt"):
        with pytest.raises(RpcError) as excinfo:
            await getattr(world.gateway, name)(ORIGIN, {**read_args(alice, "r-1"), which: token})
        assert excinfo.value.code == "unauthorized", name
    assert recorded(world) == before
    assert_consistent(world)


async def test_arguments_changed_during_verification_are_never_used(world):
    """The caller's argument object is read once, before verification is
    awaited. Replacing the tokens (with another execution's), the request
    id or the request while introspection is suspended changes nothing:
    Balance authorizes exactly the verified account and execution, and the
    request bound is the one that was verified."""
    alice = world.alice
    other_exec = await new_execution(world, alice.account_id, alice.wallet)
    introspect = world.gateway_auth.introspect

    def swapping(args):
        async def swap_while_suspended(token, *, capability, source_ip):
            result = await introspect(token, capability=capability, source_ip=source_ip)
            args["infer_token"], args["metered_token"] = (other_exec.infer_token,
                                                          other_exec.metered_token)
            args["request_id"] = "r-swapped"
            if "request" in args:
                args["request"]["input"] = "a different prompt"
            return result
        return swap_while_suspended

    args = args_for(alice, "r-1")
    world.gateway_auth.introspect = swapping(args)
    answer = await world.gateway.infer(ORIGIN, args)
    assert (answer["request_id"], answer["charge"]["charged_amount"],
            answer["result"]["outcome"]) == ("r-1", COST, "succeeded")
    row = balance_row(world, alice, "r-1")
    assert (row["execution_id"], row["dispatch_id"]) == (
        alice.execution_id, binding(world, alice, "r-1")["dispatch_id"])
    assert auth_row(world, alice, "r-1")["execution_id"] == alice.execution_id
    assert json.loads(binding(world, alice, "r-1")["body"])["input"] == PROMPT
    assert binding(world, alice, "r-swapped") is None
    assert balance_row(world, alice, "r-swapped") is None
    assert [r["input"] for r in world.provider.received] == [PROMPT]

    # Reads use the verified snapshot too.
    for name in ("status", "receipt"):
        read = read_args(alice, "r-1")
        world.gateway_auth.introspect = swapping(read)
        assert (await getattr(world.gateway, name)(ORIGIN, read))["request_id"] == "r-1"
    assert len(world.provider.executions) == 1
    assert_consistent(world)


async def test_denied_authority_never_reaches_the_provider(world):
    carol = world.carol                       # no metered grant at all
    world.store.issue(FUNDER, "fund-c2", asset_code=ASSET, amount=1_000,
                      to_account_id="wallet-c", funding_ref="funding-c2")
    world.supply += 1_000
    answer = await infer(world, carol, "r-1")
    assert (answer["charge"]["state"], answer["charge"]["reason"], answer["result"]) == (
        "denied", "no_active_grant", None)
    # Receiving money does not bypass revocation.
    old = await grant(world, carol)
    world.auth.store.revoke_grant(old["grant_id"], "revoked")
    answer = await infer(world, carol, "r-2")
    assert (answer["charge"]["state"], answer["result"]) == ("denied", None)
    assert world.provider.received == [] and count(world.adapter.db, "inference_dispatches") == 0
    assert bal(world, "wallet-c") == (1_100, 0, 1_100)
    assert_consistent(world)


async def test_insufficient_funds_are_refused_before_any_work(world):
    carol = world.carol
    await grant(world, carol)
    assert (await infer_error(world, carol, "r-1")).code == "insufficient_funds"
    assert count(world.store.db, "metered_requests") == 0
    assert count(world.auth.store.db, "metered_authorizations") == 0
    assert world.provider.received == []
    # The binding is kept: the same request may be retried, a changed one not.
    assert (await infer_error(world, carol, "r-1", prompt="other words")).code == "conflict"
    world.store.issue(FUNDER, "fund-c2", asset_code=ASSET, amount=1_000,
                      to_account_id="wallet-c", funding_ref="funding-c2")
    world.supply += 1_000
    answer = await infer(world, carol, "r-1")
    assert (answer["charge"]["charged_amount"], answer["result"]["outcome"]) == (COST, "succeeded")
    assert_consistent(world)


async def test_a_binding_refused_by_balance_is_never_first_submitted_under_an_old_quote(world):
    """Balance refused the request before recording anything, so only the
    Gateway binding exists. After a new quote is configured, a funded retry
    must not have Balance record, reserve and claim it under the old quote
    (which the adapter no longer runs, so it would settle at zero without
    running). It is refused before anything is recorded."""
    carol = world.carol
    await grant(world, carol)
    assert (await infer_error(world, carol, "r-1")).code == "insufficient_funds"
    assert binding(world, carol, "r-1")["quote_id"] == QUOTE.quote_id
    assert balance_row(world, carol, "r-1") is None

    v2 = dataclasses.replace(QUOTE, quote_id="quote-infer-2")
    define_quote(world.store, ADMIN, v2.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="svc-revenue")
    close_world(world)
    world.quote = v2
    open_world(world)
    world.store.issue(FUNDER, "fund-c2", asset_code=ASSET, amount=1_000,
                      to_account_id="wallet-c", funding_ref="funding-c2")
    world.supply += 1_000

    before = (recorded(world), count(world.store.db, "operations"),
              count(world.store.db, "audit_outbox"), count(world.auth.store.db, "audit_outbox"),
              bal(world, "wallet-c"))
    for _ in range(2):
        assert (await infer_error(world, carol, "r-1")).code == "conflict"
    # A changed request under that id is still a conflict too.
    assert (await infer_error(world, carol, "r-1", prompt="other words")).code == "conflict"
    assert (recorded(world), count(world.store.db, "operations"),
            count(world.store.db, "audit_outbox"), count(world.auth.store.db, "audit_outbox"),
            bal(world, "wallet-c")) == before
    assert balance_row(world, carol, "r-1") is None and auth_row(world, carol, "r-1") is None
    for name in ("status", "receipt"):
        with pytest.raises(RpcError) as excinfo:
            await getattr(world.gateway, name)(ORIGIN, read_args(carol, "r-1"))
        assert excinfo.value.code == "not_found", name

    # A new request id runs, once, under the quote served now.
    answer = await infer(world, carol, "r-2")
    assert (answer["charge"]["quote_id"], answer["charge"]["charged_amount"],
            answer["result"]["outcome"]) == (v2.quote_id, COST, "succeeded")
    assert len(world.provider.executions) == 1
    assert_consistent(world)


@pytest.mark.parametrize("request_id", [
    "\ud800", "r-\udfff", "", "bad id", "-r", "r-1\n", "r" * 97, 7, None, ["r-1"],
], ids=["lone_high_surrogate", "lone_low_surrogate", "empty", "space", "leading_dash",
        "trailing_newline", "too_long", "int", "none", "list"])
async def test_a_malformed_request_id_is_a_bad_request_before_any_lookup(world, request_id):
    alice = world.alice
    await infer(world, alice, "r-1")
    before = recorded(world)
    assert (await infer_error(world, alice, request_id)).code == "bad_request"
    for name in ("status", "receipt"):
        with pytest.raises(RpcError) as excinfo:
            await getattr(world.gateway, name)(ORIGIN, read_args(alice, request_id))
        assert excinfo.value.code == "bad_request", name
    assert recorded(world) == before
    assert_consistent(world)


@pytest.mark.parametrize("request_patch,code,reason", [
    ({"model": "synthetic-model-2"}, "policy_denied", "model_not_allowed"),
    ({"input": " ".join(["w"] * (MAX_IN + 1))}, "policy_denied", "input_too_large"),
    ({"max_output_tokens": MAX_OUT + 1}, "policy_denied", "output_limit_exceeded"),
    ({"max_output_tokens": 0}, "bad_request", None),
    ({"max_output_tokens": 8.0}, "bad_request", None),
    ({"max_output_tokens": True}, "bad_request", None),
    ({"input": "   "}, "bad_request", None),
    ({"input": ["hello"]}, "bad_request", None),
    ({"provider": PROVIDER}, "bad_request", None),
    ({"temperature": 0}, "bad_request", None),
    ({"stream": True}, "bad_request", None),
])
async def test_policy_is_enforced_before_anything_is_recorded(world, request_patch, code,
                                                               reason):
    before = recorded(world)
    args = args_for(world.alice, "r-1")
    args["request"] = {**args["request"], **request_patch}
    with pytest.raises(RpcError) as excinfo:
        await world.gateway.infer(ORIGIN, args)
    assert excinfo.value.code == code
    if reason is not None:
        assert excinfo.value.detail == reason
    assert recorded(world) == before


# --------------------------------------------------------------------------
# Stop condition: checked before any first send, including recovery
# --------------------------------------------------------------------------


@pytest.mark.parametrize("when", ["before_claim", "after_claim"])
async def test_freeze_before_the_first_send_means_no_work_and_no_charge(world, when):
    alice = world.alice
    world.balance_auth.faults["metered_claim"] = ["down" if when == "before_claim" else "lost"]
    assert (await infer(world, alice, "r-1"))["charge"]["state"] == "held"
    world.auth.store.freeze("synthetic freeze", actor="OWNER")
    assert (await infer_error(world, alice, "r-2")).code == "unauthorized"
    await world.gateway.reconcile()
    row = balance_row(world, alice, "r-1")
    if when == "before_claim":
        assert (row["state"], row["reason"]) == ("denied", "frozen")
        assert count(world.adapter.db, "inference_dispatches") == 0
    else:
        # Claimed before the freeze; the first send was stopped during recovery.
        assert (row["state"], row["settlement_basis"], row["reason"],
                row["charged_amount"]) == ("settled", "not_dispatched", "stopped", 0)
        assert dispatch_row(world, alice, "r-1")["reason"] == "stopped"
        assert auth_row(world, alice, "r-1")["charged_amount"] == 0
    assert world.provider.received == []
    assert bal(world, "wallet-a") == (10_000, 0, 10_000)
    assert_consistent(world)


async def test_an_unreadable_stop_condition_stops(world):
    world.gateway_auth.faults["system_state"] = ["down"]
    answer = await infer(world, world.alice, "r-1")
    assert (answer["charge"]["state"], answer["charge"]["reason"],
            answer["charge"]["charged_amount"], answer["result"]) == (
        "settled", "stopped", 0, None)
    assert world.provider.received == []
    assert_consistent(world)


async def test_usage_incurred_before_a_freeze_is_still_settled(world):
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    answer = await infer(world, alice, "r-1")
    assert (answer["charge"]["state"], answer["result"]["outcome"]) == (
        "dispatching", "succeeded")
    assert bal(world, "wallet-a")[1] == MAX
    world.auth.store.freeze("synthetic freeze", actor="OWNER")
    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["charged_amount"]) == ("settled", COST)
    assert auth_row(world, alice, "r-1")["state"] == "settled"
    assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
    assert len(world.provider.executions) == 1
    assert_consistent(world)


# --------------------------------------------------------------------------
# Idempotency, concurrency, interruption and restart
# --------------------------------------------------------------------------


async def test_concurrent_retries_run_and_charge_once(world):
    alice = world.alice
    reached, release = world.provider.gate()
    first = asyncio.create_task(infer(world, alice, "r-1"))
    await reached.wait()                              # the one send is in flight
    second = await infer(world, alice, "r-1")
    assert (second["charge"]["state"], second["result"]) == ("dispatching", None)
    release.set()
    done = await first
    assert done["charge"]["state"] == "settled" and done["result"]["outcome"] == "succeeded"
    more = await asyncio.gather(*(infer(world, alice, "r-1") for _ in range(5)))
    assert all(m == done for m in more)
    assert len(world.provider.executions) == 1 and len(world.provider.received) == 1
    assert (ops(world, "hold"), ops(world, "capture")) == (1, 1)
    assert bal(world, "svc-revenue")[0] == COST
    assert_consistent(world)


async def test_changed_intent_under_the_same_request_id_is_refused(world):
    alice = world.alice
    answer = await infer(world, alice, "r-1")
    world.store.open_account(ADMIN, "wallet-a2", asset_code=ASSET, owner_ref=alice.account_id)
    other_exec = await new_execution(world, alice.account_id, alice.wallet)
    before = (recorded(world), bal(world, "wallet-a"))
    for kwargs, who in (({"prompt": "hello synthetic planet"}, alice),
                        ({"max_out": 9}, alice),
                        ({"wallet": "wallet-a2"}, alice),
                        ({}, other_exec)):
        assert (await infer_error(world, who, "r-1", **kwargs)).code == "conflict"
    assert (recorded(world), bal(world, "wallet-a")) == before
    assert await infer(world, alice, "r-1") == answer
    # Normalization: an equivalent (NFC-equal) input is the same request.
    composed, decomposed = "café au lait", "café au lait"
    first = await infer(world, alice, "r-2", prompt=composed)
    assert await infer(world, alice, "r-2", prompt=decomposed) == first
    assert len(world.provider.executions) == 2
    assert_consistent(world)


async def test_interrupted_before_the_send_never_runs_and_costs_nothing(world):
    alice = world.alice
    world.gateway_auth.crash_on_system_state = True
    with pytest.raises(SimulatedCrash):
        await infer(world, alice, "r-1")
    assert dispatch_row(world, alice, "r-1")["state"] == "accepted"
    assert balance_row(world, alice, "r-1")["state"] == "dispatching"
    assert bal(world, "wallet-a")[1] == MAX
    restart(world)
    assert await world.gateway.reconcile() == {"examined": 1, "resolved": 1, "unresolved": 0}
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["reason"], row["charged_amount"]) == (
        "not_dispatched", "never_sent", 0)
    assert world.provider.received == []
    # The excluded dispatch can never start later.
    d = world.metered._dispatch(row)
    late = await world.adapter.dispatch(d)
    assert (late["outcome"], late["reason"]) == ("not_dispatched", "never_sent")
    assert world.provider.received == []
    assert bal(world, "wallet-a") == (10_000, 0, 10_000)
    assert_consistent(world)


async def test_a_send_the_provider_never_received_is_definitively_not_dispatched(world):
    alice = world.alice
    world.provider.faults["complete"] = ["down"]
    answer = await infer(world, alice, "r-1")
    assert (answer["charge"]["state"], answer["result"]) == ("dispatching", None)
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["reason"], row["charged_amount"]) == (
        "not_dispatched", "provider_not_received", 0)
    # A delayed copy of the send reaching the provider now is refused.
    late = await world.provider.complete(row["dispatch_id"], {
        "model": MODEL, "input": PROMPT, "max_output_tokens": 8})
    assert late == {"key": row["dispatch_id"], "refused": "never_received"}
    assert world.provider.executions == []
    assert bal(world, "wallet-a") == (10_000, 0, 10_000)
    assert_consistent(world)


async def test_dispatches_not_bound_to_the_quote_and_request_never_run(world):
    alice = world.alice
    world.balance_auth.faults["metered_claim"] = ["down"]
    assert (await infer(world, alice, "r-1"))["charge"]["state"] == "held"
    genuine = world.metered._dispatch(balance_row(world, alice, "r-1"))
    forged = (
        # What Balance would send if its quote disagreed with the Gateway's.
        ({**genuine, "dispatch_id": "dsp_" + "1" * 40, "max_amount": MAX + 1},
         "unsupported_quote"),
        ({**genuine, "dispatch_id": "dsp_" + "2" * 40, "beneficiary_account_id": "wallet-b"},
         "unsupported_quote"),
        # Not the one dispatch the request is bound to.
        ({**genuine, "dispatch_id": "dsp_" + "3" * 40}, "unbound_request"),
        ({**genuine, "dispatch_id": "dsp_" + "4" * 40, "request_ref": "irf_" + "0" * 32},
         "unbound_request"),
    )
    for d, reason in forged:
        answer = await world.adapter.dispatch(dict(d))
        assert (answer["outcome"], answer["reason"]) == ("not_dispatched", reason)
    assert world.provider.received == []
    # None of them blocks the genuine dispatch, which runs once.
    assert (await world.gateway.reconcile())["resolved"] == 1
    assert balance_row(world, alice, "r-1")["charged_amount"] == COST
    assert world.provider.executions == [genuine["dispatch_id"]]
    assert_consistent(world)


@pytest.mark.parametrize("case", ["other_service", "other_maximum", "other_beneficiary",
                                  "undefined"])
async def test_balance_must_hold_this_adapters_quote_before_anything_is_recorded(
        world, tmp_path, case):
    """Balance takes service, maximum and beneficiary from ITS quote of the id
    the Gateway submits, and dispatches to that service. A disagreeing (or
    missing) Balance quote is refused before any binding, hold, reservation
    or claim, so no other service's grant is ever drawn on."""
    alice, store = world.alice, world.store
    quote = dataclasses.replace(QUOTE, quote_id=f"quote-{case.replace('_', '-')}")
    store.open_account(ADMIN, "other-revenue", asset_code=ASSET, owner_ref=OTHER_SVC,
                       kind="system")
    store.open_account(ADMIN, "svc-revenue-2", asset_code=ASSET, owner_ref=SVC, kind="system")
    balance_side = {
        "other_service": dict(service_id=OTHER_SVC, max_cost=MAX,
                              beneficiary_account_id="other-revenue"),
        "other_maximum": dict(service_id=SVC, max_cost=MAX + 100,
                              beneficiary_account_id="svc-revenue"),
        "other_beneficiary": dict(service_id=SVC, max_cost=MAX,
                                  beneficiary_account_id="svc-revenue-2"),
        "undefined": None,
    }[case]
    if balance_side is not None:
        define_quote(store, ADMIN, quote.quote_id, asset_code=ASSET, **balance_side)
    # The other service is registered with Balance, and alice holds a grant
    # for it: nothing may reach or draw on either.
    other = SyntheticMeteringService(tmp_path / "other.db", service_id=OTHER_SVC,
                                     quotes={}, catalog={})
    await world.auth.create_grant(ctx(world.cfg, Role.DASH), {
        "capability": BALANCE_METERED_CAPABILITY, "account_id": alice.account_id,
        "asset_code": ASSET, "service_id": OTHER_SVC,
    })
    try:
        adapter, _, gateway = reopen_gateway(world, quote, {OTHER_SVC: other})
        before = recorded(world)
        for _ in range(2):
            error = await infer_error(world, alice, "r-1", gateway=gateway)
            assert error.code == ("not_found" if case == "undefined" else "service_unavailable")
        assert count(adapter.db, "inference_requests") == 0
        assert count(adapter.db, "inference_dispatches") == 0
        assert recorded(world) == before      # no Balance record, hold or Auth reservation
        assert count(other.db, "dispatches") == 0 and other.work_runs == []
    finally:
        other.close()
    close_world(world)
    open_world(world)
    # The correctly configured Gateway is unaffected.
    assert (await infer(world, alice, "r-1"))["charge"]["charged_amount"] == COST
    assert_consistent(world)


async def test_a_request_id_held_by_other_metered_activity_is_never_shown(world):
    """Balance looks records up by account and request id only. If that id
    already names other metered activity, neither its status nor its
    receipt is returned through this Gateway binding."""
    alice = world.alice
    foreign = await world.metered.metered_submit(ctx(world.cfg, Role.INFER), {
        "token": alice.metered_token, "source_ip": IP, "request_id": "r-1",
        "from_account_id": alice.wallet, "quote_id": QUOTE.quote_id,
        "request_ref": "irf_" + "f" * 32,
    })
    # The adapter does not bind it: nothing is reserved, held or claimed for
    # it (it is never settled at zero unrun); it stays pending as it is.
    assert (foreign["state"], foreign["hold_id"]) == ("reserving", None)
    assert balance_row(world, alice, "r-1")["reservation_id"] is None
    assert (await infer_error(world, alice, "r-1")).code == "conflict"
    assert binding(world, alice, "r-1") is not None     # the refused id stays bound
    for name in ("status", "receipt"):
        with pytest.raises(RpcError) as excinfo:
            await getattr(world.gateway, name)(ORIGIN, read_args(alice, "r-1"))
        assert excinfo.value.code == "conflict", name
    assert world.provider.received == []
    for check in (world.store.verify(), world.metered.verify_metered()):
        assert check["ok"], check["problems"]


@pytest.mark.parametrize("telemetry", ["now", "delayed"])
async def test_a_lost_response_is_recovered_without_running_again(world, telemetry):
    alice = world.alice
    world.provider.faults["complete"] = ["lost"]
    world.provider.telemetry = [telemetry]
    answer = await infer(world, alice, "r-1")
    # The result is retrieved from the provider, not produced again.
    assert answer["result"]["outcome"] == "succeeded"
    assert dispatch_row(world, alice, "r-1")["state"] == "completed"
    if telemetry == "delayed":
        assert answer["charge"]["state"] == "dispatching"
        restart(world)
        assert (await world.gateway.reconcile())["unresolved"] == 1
        world.provider.emit_pending()
        assert (await world.gateway.reconcile())["resolved"] == 1
    again = await infer(world, alice, "r-1")
    assert (again["charge"]["state"], again["charge"]["charged_amount"]) == ("settled", COST)
    assert again["result"] == answer["result"]
    assert len(world.provider.executions) == 1
    assert_consistent(world)


@pytest.mark.parametrize("frozen", [False, True])
async def test_recovery_after_restart_checks_the_stop_condition_before_its_first_send(
        world, frozen):
    alice = world.alice
    world.balance_auth.faults["metered_claim"] = ["lost"]
    assert (await infer(world, alice, "r-1"))["charge"]["state"] == "held"
    if frozen:
        world.auth.store.freeze("synthetic freeze", actor="OWNER")
    restart(world)
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    if frozen:
        assert (row["reason"], row["charged_amount"]) == ("stopped", 0)
        assert world.provider.received == []
    else:
        assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
        assert len(world.provider.executions) == 1
        # The caller gets the result of the work recovery ran.
        answer = await world.gateway.status(ORIGIN, read_args(alice, "r-1"))
        assert answer["result"]["outcome"] == "succeeded"
    assert_consistent(world)


async def test_idempotency_survives_restart(world):
    alice = world.alice
    answer = await infer(world, alice, "r-1")
    restart(world)
    assert await infer(world, alice, "r-1") == answer
    assert (await infer_error(world, alice, "r-1", prompt="something else")).code == "conflict"
    assert len(world.provider.executions) == 1 and ops(world, "capture") == 1
    assert_consistent(world)


async def _unresolved_send(w, who, request_id) -> str:
    """A request that ran at the provider, whose reply was lost and whose
    usage telemetry is delayed: the Gateway records it as `sending`."""
    w.provider.faults["complete"] = ["lost"]
    w.provider.faults["retrieve"] = ["down"]
    w.provider.telemetry = ["delayed"]
    answer = await infer(w, who, request_id)
    assert (answer["charge"]["state"], answer["result"]) == ("dispatching", None)
    key = binding(w, who, request_id)["dispatch_id"]
    assert w.adapter._row(key)["state"] == "sending"
    assert w.provider.executions == [key] and w.provider.faults["retrieve"] == []
    return key


@pytest.mark.parametrize("how", ["replaced_at_run_time", "second_process"])
async def test_sends_with_unknown_outcomes_share_one_provider_scope(world, how):
    """A send's outcome is unknown (its reply lost, retrieval down). A
    second, identically configured provider object (another scope) then
    sends for the same database: swapped in at run time, or held by a
    second process that opened the database before the first send. Its
    send is refused in the transaction that would record it, so the
    database never holds unknown outcomes under two scopes (which no single
    provider could ever resolve, nor would any configuration start). The
    refused request is not sent and settles at zero; the database itself
    refuses a conflicting send record. The first send is still recovered
    through its own scope and settles once."""
    alice, bob = world.alice, world.bob
    other_provider = make_provider()
    assert other_provider.idempotency_scope != world.provider.idempotency_scope
    second = None
    if how == "second_process":
        second, _, gateway_2 = open_gateway(world, world.gw_path, QUOTE, other_provider)
        assert second.recovery_owner() == world.adapter.recovery_owner()
    try:
        key = await _unresolved_send(world, alice, "r-1")
        if how == "replaced_at_run_time":
            world.adapter.provider = other_provider
            other_provider.telemetry_sink = world.adapter.ingest_usage
            gateway_2 = world.gateway
        answer = await infer(world, bob, "r-2", gateway=gateway_2)
        assert answer["result"] is None
        if balance_row(world, bob, "r-2")["state"] != "settled":
            await world.metered._drive(bob.account_id, "r-2", recovery=True)
        row = balance_row(world, bob, "r-2")
        assert (row["settlement_basis"], row["reason"], row["charged_amount"]) == (
            "not_dispatched", "provider_scope_conflict", 0)
        assert other_provider.received == [] and other_provider.executions == []
        assert bal(world, "wallet-b") == (1_000, 0, 1_000)

        # The database boundary: a send record under another scope is refused.
        # (An accepted dispatch, written in the same aborted transaction, so
        # only the scope guard can refuse the send record.)
        sends = _rows(world.adapter.db, "inference_sends")
        with pytest.raises(sqlite3.DatabaseError, match="another provider scope"):
            with transaction(world.adapter.db) as conn:
                _bind_request(conn, QUOTE, 77, key="dsp_" + "7" * 40, ref="irf_" + "7" * 32)
                conn.execute(
                    "INSERT INTO inference_dispatches (dispatch_id, dispatch_digest, "
                    "request_ref, state, reason, created_at, updated_at) "
                    "VALUES (?, 'x', ?, 'accepted', NULL, ?, ?)",
                    ("dsp_" + "7" * 40, "irf_" + "7" * 32, utc_now(), utc_now()))
                conn.execute(
                    "INSERT INTO inference_sends (dispatch_id, provider_id, provider_scope, "
                    "created_at) VALUES (?, ?, ?, ?)",
                    ("dsp_" + "7" * 40, PROVIDER, other_provider.idempotency_scope,
                     utc_now()))
        assert _rows(world.adapter.db, "inference_sends") == sends
        assert count(world.adapter.db, "inference_sends") == 1
    finally:
        if second is not None:
            second.close()
    world.adapter.provider = world.provider
    restart(world)                                        # the original scope reconnects
    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] >= 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
        "usage_evidence", COST, 1)
    assert world.provider.executions == [key]
    assert_consistent(world)


async def test_a_different_provider_is_never_asked_about_an_unresolved_send(world):
    """Only the provider that received a send can say whether it ran. A
    replacement would answer "never received" and the executed request
    would be released at zero, so it is refused while such sends remain."""
    alice = world.alice
    key = await _unresolved_send(world, alice, "r-1")
    replacement = make_provider(provider_id="synthetic-provider-2")
    moved = dataclasses.replace(QUOTE, quote_id="quote-infer-2",
                                provider_id="synthetic-provider-2")

    # Even a provider swapped in at run time is never asked.
    world.adapter.provider = replacement
    await world.adapter.recover(key)
    assert (await world.gateway.status(ORIGIN, read_args(alice, "r-1")))["result"] is None
    world.adapter.provider = world.provider

    # Reopening with a new quote and another provider is refused.
    close_world(world)
    with pytest.raises(ConfigError):
        adapter_for(world.cfg, world.gw_path, provider=replacement, quote=moved)
    assert replacement.received == [] and replacement._tombstones == set()

    # With the original provider, the send is resolved and charged once.
    open_world(world)
    assert world.adapter._row(key)["state"] == "sending"
    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
    answer = await world.gateway.status(ORIGIN, read_args(alice, "r-1"))
    assert answer["result"]["outcome"] == "succeeded"
    assert world.provider.executions == [key]
    assert_consistent(world)


@pytest.mark.parametrize("reopen_quote", ["same", "new"])
async def test_a_replacement_under_the_same_provider_id_is_never_asked(world, reopen_quote):
    """A new provider object configured exactly like the original (same id,
    model, price version and rates) has none of its records: asked about a
    send it never saw, it would answer "never received" (and tombstone it),
    and the executed request would be released at zero. The provider id is
    not enough: a send is resolved only by the idempotency scope that
    received it."""
    alice = world.alice
    key = await _unresolved_send(world, alice, "r-1")
    replacement = make_provider()
    assert (replacement.provider_id, replacement.model_id, replacement.price_version) == (
        PROVIDER, MODEL, PRICE)
    assert replacement.idempotency_scope != world.provider.idempotency_scope

    # Swapped in at run time: never asked, by status or reconcile.
    world.adapter.provider = replacement
    assert (await world.gateway.status(ORIGIN, read_args(alice, "r-1")))["result"] is None
    assert (await world.gateway.reconcile())["unresolved"] == 1
    world.adapter.provider = world.provider
    assert world.adapter._row(key)["state"] == "sending"

    # Reopened with it, under the same or a new quote: refused.
    close_world(world)
    quote = QUOTE if reopen_quote == "same" else dataclasses.replace(
        QUOTE, quote_id="quote-infer-2")
    with pytest.raises(ConfigError):
        adapter_for(world.cfg, world.gw_path, provider=replacement, quote=quote)
    assert replacement.received == [] and replacement._tombstones == set()

    # The provider that received it resolves it; charged exactly once.
    open_world(world)
    assert world.adapter._row(key)["state"] == "sending"
    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
    answer = await world.gateway.status(ORIGIN, read_args(alice, "r-1"))
    assert answer["result"]["outcome"] == "succeeded"
    assert world.provider.executions == [key]
    assert_consistent(world)


def bound_service(path) -> list:
    """The service a Gateway database is bound to, read directly."""
    raw = sqlite3.connect(path)
    try:
        if raw.execute("SELECT 1 FROM sqlite_master WHERE name = 'inference_store_service'"
                       ).fetchone() is None:
            return []
        return [r[0] for r in raw.execute("SELECT service_id FROM inference_store_service")]
    finally:
        raw.close()


def adapter_rows(path) -> tuple:
    """Every row of a Gateway database (anything a refused setup could write)."""
    raw = sqlite3.connect(path)
    try:
        tables = [r[0] for r in raw.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")]
        return tuple((t, _rows(raw, t)) for t in tables)
    finally:
        raw.close()


async def test_a_gateway_database_serves_one_service_for_good(world, tmp_path):
    """A Gateway database is bound to its service when first opened, before
    its first request, and never changes it. Opened for another service it
    is refused before anything is written or registered, on every attempt
    and after restarts, so no coordinator claims the other id for it and
    its history keeps its routing, recovery and review. Quote, provider,
    model and price changes keep the service. A separate database serves
    the other service normally, on the same Balance store. The original
    service still returns its receipt and records a later correction as one
    incident and one audit event, without changing the charge."""
    alice, bob = world.alice, world.bob
    first = await infer(world, alice, "r-1")
    assert first["charge"]["charged_amount"] == COST
    receipt = await world.gateway.receipt(ORIGIN, read_args(alice, "r-1"))
    other = await serve_service(world, OTHER_SVC, "quote-other-svc", alice, bob)
    assert bound_service(world.gw_path) == [SVC]

    # Before its first request: a fresh database is bound at once.
    fresh = tmp_path / "fresh.db"
    adapter_for(world.cfg, fresh).close()
    assert bound_service(fresh) == [SVC]

    for path in (fresh, world.gw_path):
        before = adapter_rows(path), everything(world, scheduling=False)
        for _ in range(2):
            with pytest.raises(ConfigError, match=f"serves service {SVC}"):
                InferenceAdapter(path, world.cfg, quote=other, provider=world.provider,
                                 authority=world.gateway_auth,
                                 trusted_sources=frozenset({SOURCE}))
            assert (adapter_rows(path), everything(world, scheduling=False)) == before
    assert OTHER_SVC not in owners(world)

    # Another quote, provider and price version of the SAME service: kept.
    v2 = dataclasses.replace(QUOTE, quote_id="quote-infer-2", price_version="synthetic-price-v2",
                             output_rate=OUT_RATE + 1)
    same = adapter_for(world.cfg, fresh, quote=v2,
                       provider=make_provider(price_version=v2.price_version,
                                              output_rate=v2.output_rate))
    assert (same.service_id, bound_service(fresh)) == (SVC, [SVC])
    same.close()

    # The other service, from its own database, on the same Balance store.
    provider_b = make_provider()
    second, _, gateway_b = open_gateway(world, tmp_path / "other.db", other, provider_b)
    try:
        answer = await infer(world, bob, "o-1", gateway=gateway_b)
        assert (answer["charge"]["service_id"], answer["charge"]["charged_amount"]) == (
            OTHER_SVC, COST)
        assert owners(world) == {SVC: world.adapter.recovery_owner(),
                                 OTHER_SVC: second.recovery_owner()}
    finally:
        second.close()

    # The original service: one settlement, its receipt, and a later
    # correction reviewed as one incident and one audit event.
    for _ in range(2):
        restart(world)
        status = await world.gateway.status(ORIGIN, read_args(alice, "r-1"))
        assert (status["charge"]["service_id"], status["charge"]["quote_id"],
                status["result"]) == (SVC, QUOTE.quote_id, first["result"])
        assert await world.gateway.receipt(ORIGIN, read_args(alice, "r-1")) == receipt
    key = binding(world, alice, "r-1")["dispatch_id"]
    later = world.provider.usage_record(key, input_tokens=3, output_tokens=6,
                                        outcome="succeeded", seq=2)
    assert world.adapter.ingest_usage(later)["role"] == "additional"
    events = count(world.store.db, "audit_outbox")
    for _ in range(2):
        restart(world)
        await world.metered.review_evidence(key)
    [incident] = list_incidents(world.store, CORRECTOR, state=None)
    assert (incident["kind"], incident["request_id"]) == ("additional_evidence", "r-1")
    assert count(world.store.db, "audit_outbox") == events + 1
    row = balance_row(world, alice, "r-1")
    assert (row["charged_amount"], row["auth_finalized"]) == (COST, 1)
    assert len(world.provider.executions) == 1
    for check in (world.store.verify(), world.metered.verify_metered()):
        assert check["ok"], check["problems"]


async def test_concurrent_first_setups_bind_one_service(world, tmp_path):
    """Two setups of one fresh database, for different services, at once:
    they serialize on the write lock, one binds its service and the other
    is refused, writing nothing. Reopened, the database keeps the winner."""
    path = tmp_path / "contended.db"
    other = dataclasses.replace(QUOTE, quote_id="quote-other-svc", service_id=OTHER_SVC,
                                beneficiary_account_id="other-revenue")
    # An empty database already in WAL mode (the journal-mode switch on
    # connect is not what is contended here): no schema, no binding yet.
    raw = sqlite3.connect(path)
    raw.execute("PRAGMA journal_mode=WAL")
    raw.close()
    barrier = threading.Barrier(2)
    results: dict[str, object] = {}

    def setup(quote) -> None:
        barrier.wait()
        try:
            adapter_for(world.cfg, path, quote=quote).close()
            results[quote.service_id] = "bound"
        except ConfigError as exc:
            results[quote.service_id] = exc

    threads = [threading.Thread(target=setup, args=(q,)) for q in (QUOTE, other)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    winners = [s for s, r in results.items() if r == "bound"]
    assert len(winners) == 1 and len(results) == 2
    [winner] = winners
    loser = SVC if winner == OTHER_SVC else OTHER_SVC
    assert isinstance(results[loser], ConfigError)
    assert bound_service(path) == [winner]
    for _ in range(2):                                        # restarts
        with pytest.raises(ConfigError, match=f"serves service {winner}"):
            adapter_for(world.cfg, path, quote=QUOTE if loser == SVC else other)
        adapter_for(world.cfg, path, quote=QUOTE if winner == SVC else other).close()
        assert bound_service(path) == [winner]


def _store_quote(conn, quote: InferenceQuote) -> None:
    conn.execute("INSERT INTO inference_quote (quote_id, digest, body, created_at) "
                 "VALUES (?, ?, ?, ?)",
                 (quote.quote_id, quote.digest,
                  json.dumps(quote.body(), sort_keys=True, separators=(",", ":")), utc_now()))


def _bind_request(conn, quote: InferenceQuote, n: int, *, key=None, ref=None) -> None:
    """A request bound under `quote`, as an earlier build recorded it."""
    conn.execute(
        "INSERT INTO inference_requests (account_id, request_id, execution_id, "
        "payer_account_id, quote_id, request_ref, request_digest, dispatch_id, body, "
        "created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        ("acct-earlier", f"r-earlier-{n}", "exec-earlier", "wallet-earlier", quote.quote_id,
         ref or f"irf_{n:032d}", "0" * 64, key or f"dsp_{n:040d}", "{}", utc_now()))


@pytest.mark.parametrize("history", ["one_service", "unused_second_quote", "two_quotes",
                                     "two_services"])
async def test_missing_service_binding_is_never_guessed_from_quotes(world, tmp_path, history):
    """Even a single service in stored quotes cannot authorize a new binding."""
    path = tmp_path / "earlier.db"
    adapter_for(world.cfg, path).close()
    other = dataclasses.replace(QUOTE, quote_id="quote-other-svc", service_id=OTHER_SVC,
                                beneficiary_account_id="other-revenue")
    raw = sqlite3.connect(path, isolation_level=None)
    try:
        with transaction(raw) as conn:                        # as the earlier build left it
            conn.execute("DROP TABLE inference_store_service")
            if history != "one_service":
                _store_quote(conn, other)
            if history in ("unused_second_quote", "two_services"):
                _bind_request(conn, QUOTE, 1)
            if history == "two_services":
                _bind_request(conn, other, 2)
    finally:
        raw.close()
    other_quote = dataclasses.replace(QUOTE, quote_id="quote-third", service_id=THIRD_SVC,
                                      beneficiary_account_id="third-revenue")
    before = adapter_rows(path)
    for quote in (QUOTE, other, other_quote):
        for _ in range(2):
            with pytest.raises(ConfigError, match="owner decision"):
                adapter_for(world.cfg, path, quote=quote)
            assert adapter_rows(path) == before
            assert bound_service(path) == []


async def test_service_change_refused_and_original_receipt_and_review_preserved(world):
    """A second quote and a second Balance claim cannot change the
    binding. Original receipts and late corrections survive restarts."""
    alice = world.alice
    first = await infer(world, alice, "r-1")
    assert first["charge"]["charged_amount"] == COST
    receipt = await world.gateway.receipt(ORIGIN, read_args(alice, "r-1"))
    other = await serve_service(world, OTHER_SVC, "quote-other-svc", alice)
    owner = world.adapter.recovery_owner()
    close_world(world)
    raw = sqlite3.connect(world.gw_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            _store_quote(conn, other)
    finally:
        raw.close()
    store = BalanceStore(world.db_path)
    try:
        with transaction(store.db) as conn:           # its coordinator's claim of OTHER_SVC
            conn.execute("INSERT INTO metered_service_owners (service_id, owner_id, "
                         "created_at) VALUES (?, ?, ?)", (OTHER_SVC, owner, utc_now()))
    finally:
        store.close()

    before = adapter_rows(world.gw_path)
    for _ in range(2):
        with pytest.raises(ConfigError, match=f"serves service {SVC}"):
            adapter_for(world.cfg, world.gw_path, quote=other)
        assert adapter_rows(world.gw_path) == before
    authorized = tuple(auth_row(world, alice, "r-1"))
    for attempt in range(2):
        if attempt:
            restart(world)
        else:
            open_world(world)
        assert bound_service(world.gw_path) == [SVC]
        assert world.adapter.recovery_owner() == owner
        assert owners(world) == {SVC: owner, OTHER_SVC: owner}
        status = await world.gateway.status(ORIGIN, read_args(alice, "r-1"))
        assert (status["charge"]["service_id"], status["result"]) == (SVC, first["result"])
        assert await world.gateway.receipt(ORIGIN, read_args(alice, "r-1")) == receipt
        assert await world.metered.review_evidence(binding(world, alice, "r-1")["dispatch_id"]) == {
            "examined": 1, "consistent": 1, "flagged": 0, "unavailable": 0, "blocked": 0}

    key = binding(world, alice, "r-1")["dispatch_id"]
    later = world.provider.usage_record(key, input_tokens=3, output_tokens=6,
                                        outcome="succeeded", seq=2)
    assert world.adapter.ingest_usage(later)["role"] == "additional"
    events = count(world.store.db, "audit_outbox")
    for _ in range(2):
        restart(world)
        await world.metered.review_evidence(key)
        assert "metered_settle" not in world.balance_auth.calls     # finalized once
    [incident] = list_incidents(world.store, CORRECTOR, state=None)
    assert (incident["kind"], incident["request_id"]) == ("additional_evidence", "r-1")
    assert count(world.store.db, "audit_outbox") == events + 1
    row = balance_row(world, alice, "r-1")
    assert (row["charged_amount"], row["auth_finalized"]) == (COST, 1)
    assert tuple(auth_row(world, alice, "r-1")) == authorized
    assert len(world.provider.executions) == 1
    assert_consistent(world)


async def test_a_new_quote_never_rejudges_requests_bound_under_an_earlier_one(world):
    """The same provider moves to a new model and price version, and our
    side restarts with the matching new quote. The lost response and the
    delayed usage of the earlier request are still judged against the
    quote that request was bound under; the new quote governs new requests."""
    alice = world.alice
    key = await _unresolved_send(world, alice, "r-1")
    v2 = dataclasses.replace(QUOTE, quote_id="quote-infer-2", model_id="synthetic-model-2",
                             price_version="synthetic-price-v2", output_rate=OUT_RATE + 1)
    close_world(world)
    provider = world.provider            # external: keeps its records
    provider.model_id, provider.price_version = v2.model_id, v2.price_version
    provider.output_rate = v2.output_rate
    world.quote = v2
    open_world(world)
    define_quote(world.store, ADMIN, v2.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="svc-revenue")

    provider.emit_pending()               # priced under the earlier quote
    assert world.adapter.rejections() == []
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["actual_cost"], row["charged_amount"]) == (
        "usage_evidence", COST, COST)
    assert world.adapter._row(key)["state"] == "completed"     # the lost reply, retrieved
    answer = await world.gateway.status(ORIGIN, read_args(alice, "r-1"))
    assert answer["result"]["outcome"] == "succeeded"
    # A retry of the earlier request (its model is no longer the quote's) is
    # answered as recorded, not re-judged by the new quote's policy.
    replay = await infer(world, alice, "r-1")
    assert (replay["charge"]["quote_id"], replay["charge"]["charged_amount"],
            replay["result"]) == (QUOTE.quote_id, COST, answer["result"])

    # New requests: the new quote only.
    assert (await infer_error(world, alice, "r-2")).code == "policy_denied"
    fresh = await infer(world, alice, "r-2", model=v2.model_id)
    assert (fresh["charge"]["quote_id"], fresh["charge"]["charged_amount"]) == (
        v2.quote_id, 3 * IN_RATE + 4 * (OUT_RATE + 1))
    assert len(provider.executions) == 2
    assert list_incidents(world.store, CORRECTOR) == []
    assert_consistent(world)


@pytest.mark.parametrize("when", ["before_dispatch", "before_send"])
@pytest.mark.parametrize("field,value", [
    ("model_id", "synthetic-model-2"),
    ("price_version", "synthetic-price-v0"),
    ("output_rate", OUT_RATE + 1),
    ("telemetry_source", "other-telemetry"),
    ("idempotency_scope", "bad scope"),
])
async def test_a_provider_reconfigured_after_setup_is_never_sent_a_request(
        world, when, field, value):
    """Setup checks the provider, but the provider object is mutable. One
    that no longer executes the bound quote (another model, price version,
    rate or usage source) would run the request and then have its response
    and usage rejected, leaving the hold pending. Reconfigured before the
    request is submitted, it is refused before Balance records, reserves or
    claims anything (the same request runs once a matching provider is
    back). Reconfigured after the claim, it is re-checked immediately
    before the send (after the last await), and the request is not sent:
    definitively not dispatched, at zero."""
    alice, provider = world.alice, world.provider
    original = getattr(provider, field)
    read_state = world.gateway_auth.system_state
    if when == "before_dispatch":
        setattr(provider, field, value)
        before = (recorded(world)[1:], list(world.balance_auth.calls), bal(world, "wallet-a"))
        for _ in range(2):
            error = await infer_error(world, alice, "r-1")
            assert (error.code, error.detail) == ("service_unavailable", "provider_mismatch")
        assert (recorded(world)[1:], list(world.balance_auth.calls),
                bal(world, "wallet-a")) == before
        assert balance_row(world, alice, "r-1") is None and auth_row(world, alice, "r-1") is None
        setattr(provider, field, original)
        answer = await infer(world, alice, "r-1")
        assert (answer["charge"]["charged_amount"], answer["result"]["outcome"]) == (
            COST, "succeeded")
        assert len(provider.executions) == 1
        assert_consistent(world)
        return

    async def reconfigured_while_reading_the_stop_condition():
        setattr(provider, field, value)
        return await read_state()
    world.gateway_auth.system_state = reconfigured_while_reading_the_stop_condition
    answer = await infer(world, alice, "r-1")
    view = answer["charge"]
    assert (view["state"], view["settlement_basis"], view["reason"], view["charged_amount"],
            answer["result"]) == ("settled", "not_dispatched", "provider_mismatch", 0, None)
    assert provider.received == [] and provider.executions == []
    assert count(world.adapter.db, "inference_sends") == 0
    assert bal(world, "wallet-a") == (10_000, 0, 10_000)

    # Restored: the excluded dispatch never runs later; new requests run.
    setattr(provider, field, original)
    world.gateway_auth.system_state = read_state
    late = await world.adapter.dispatch(world.metered._dispatch(balance_row(world, alice, "r-1")))
    assert (late["outcome"], late["reason"]) == ("not_dispatched", "provider_mismatch")
    assert provider.received == []
    assert (await infer(world, alice, "r-2"))["charge"]["charged_amount"] == COST
    assert len(provider.executions) == 1
    assert_consistent(world)


async def _reservation_interrupted(w, who, request_id) -> None:
    """Balance recorded the request (`reserving`), but Auth's reservation
    did not complete: no authorization, hold or dispatch exists yet."""
    w.balance_auth.faults["metered_reserve"] = ["down"]
    answer = await infer(w, who, request_id)
    assert (answer["charge"]["state"], answer["result"]) == ("reserving", None)
    assert auth_row(w, who, request_id) is None


@pytest.mark.parametrize("resume", ["reconcile", "retry"])
async def test_a_recorded_request_runs_under_its_bound_quote_after_a_quote_rotation(
        world, resume):
    """Balance already holds the request under quote 1 (its reservation was
    interrupted), then the same service rotates to quote 2 with the same
    provider configuration. Recovery or a retry reserves and claims the
    request under quote 1; the adapter must then run it under quote 1,
    not refuse it after the claim and settle it at zero."""
    alice = world.alice
    await _reservation_interrupted(world, alice, "r-1")
    v2 = dataclasses.replace(QUOTE, quote_id="quote-infer-2")
    define_quote(world.store, ADMIN, v2.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="svc-revenue")
    close_world(world)
    world.quote = v2
    open_world(world)

    if resume == "reconcile":
        assert (await world.gateway.reconcile())["resolved"] == 1
    else:
        answer = await infer(world, alice, "r-1")
        assert answer["result"]["outcome"] == "succeeded"
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["quote_id"], row["settlement_basis"], row["charged_amount"]) == (
        "settled", QUOTE.quote_id, "usage_evidence", COST)
    assert auth_row(world, alice, "r-1")["charged_amount"] == COST
    status = await world.gateway.status(ORIGIN, read_args(alice, "r-1"))
    assert status["result"]["outcome"] == "succeeded"
    assert world.provider.executions == [row["dispatch_id"]]
    # New requests are under quote 2.
    fresh = await infer(world, alice, "r-2")
    assert (fresh["charge"]["quote_id"], fresh["charge"]["charged_amount"]) == (v2.quote_id, COST)
    assert_consistent(world)


async def test_a_provider_that_cannot_run_a_recorded_request_is_refused_before_any_claim(world):
    """As above, but the rotation also moves the provider to another model
    and price. Requests Balance may still claim under quote 1 could not run:
    the Gateway refuses this configuration before anything is reserved or
    claimed, and the original configuration then completes the request."""
    alice, provider = world.alice, world.provider
    await _reservation_interrupted(world, alice, "r-1")
    v2 = dataclasses.replace(QUOTE, quote_id="quote-infer-2", model_id="synthetic-model-2",
                             price_version="synthetic-price-v2")
    close_world(world)
    provider.model_id, provider.price_version = v2.model_id, v2.price_version
    world.quote = v2
    with pytest.raises(ConfigError):
        open_world(world)
    assert balance_row(world, alice, "r-1")["state"] == "reserving"
    assert auth_row(world, alice, "r-1") is None
    assert provider.received == []
    close_world(world)

    provider.model_id, provider.price_version = MODEL, PRICE
    world.quote = QUOTE
    open_world(world)
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
    assert provider.executions == [row["dispatch_id"]]
    assert_consistent(world)


async def test_an_adapter_without_the_binding_never_answers_never_received(world, tmp_path):
    """A second adapter database on the same service knows nothing of the
    first one's work. Balance refuses to register it there (nothing
    changes). Asked directly about a dispatch the first ran (with delayed
    usage), it must still not answer "never received" (Balance would void
    the hold at zero): it gives no answer, records no tombstone, and the
    hold stays until the evidence arrives."""
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    answer = await infer(world, alice, "r-1")
    assert (answer["charge"]["state"], answer["result"]["outcome"]) == (
        "dispatching", "succeeded")
    d = world.metered._dispatch(balance_row(world, alice, "r-1"))
    assert_second_database_refused(world, tmp_path / "second.db")
    second = adapter_for(world.cfg, tmp_path / "second.db", provider=world.provider)
    try:
        with pytest.raises(RpcError):
            await second.status(dict(d))
        assert count(second.db, "inference_dispatches") == 0
        assert balance_row(world, alice, "r-1")["state"] == "dispatching"
        assert bal(world, "wallet-a") == (10_000, MAX, 10_000 - MAX)
    finally:
        second.close()
    # Not even the owning adapter tombstones a dispatch id that is not the
    # one bound to the request reference.
    with pytest.raises(RpcError):
        await world.adapter.status({**d, "dispatch_id": "dsp_" + "5" * 40})
    assert world.adapter._row("dsp_" + "5" * 40) is None

    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
    assert world.provider.executions == [d["dispatch_id"]]
    assert_consistent(world)


@pytest.mark.parametrize("recorded_row", ["earlier_version_tombstone", "refused_unbound_dispatch"])
async def test_a_recorded_negative_answer_is_repeated_only_by_the_owning_adapter(
        world, tmp_path, recorded_row):
    """As above, but the second adapter database already holds a
    `not_dispatched` row for the first one's dispatch: a `never_received`
    tombstone recorded by an earlier version, or the row its refusal of an
    unbound dispatch leaves. Neither is repeated as a negative answer
    (Balance would void the hold of work that ran, at zero), and Balance
    still refuses to register the database on the service."""
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    answer = await infer(world, alice, "r-1")
    assert (answer["charge"]["state"], answer["result"]["outcome"]) == (
        "dispatching", "succeeded")
    d = world.metered._dispatch(balance_row(world, alice, "r-1"))
    second = adapter_for(world.cfg, tmp_path / "second.db", provider=world.provider)
    try:
        if recorded_row == "earlier_version_tombstone":
            with transaction(second.db) as conn:
                conn.execute(
                    "INSERT INTO inference_dispatches (dispatch_id, dispatch_digest, "
                    "request_ref, state, reason, created_at, updated_at) "
                    "VALUES (?,?,?,'not_dispatched','never_received',?,?)",
                    (d["dispatch_id"], dispatch_digest(d), d["request_ref"],
                     "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"))
        else:
            refused = await second.dispatch(dict(d))
            assert (refused["outcome"], refused["reason"]) == ("not_dispatched",
                                                               "unbound_request")
        for _ in range(2):
            with pytest.raises(RpcError):
                await second.status(dict(d))
        assert balance_row(world, alice, "r-1")["state"] == "dispatching"
        assert bal(world, "wallet-a") == (10_000, MAX, 10_000 - MAX)
        assert ops(world, "capture", "void") == 0
    finally:
        second.close()
    assert_second_database_refused(world, tmp_path / "second.db")
    # The owning adapter settles it on its evidence, once.
    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
    assert world.provider.executions == [d["dispatch_id"]]
    assert_consistent(world)


@pytest.mark.parametrize("forged,reason", [
    ({"dispatch_id": "dsp_" + "7" * 40}, "unbound_request"),
    ({"dispatch_id": "dsp_" + "8" * 40, "max_amount": MAX + 1}, "unsupported_quote"),
])
async def test_a_refused_dispatch_naming_a_local_request_is_never_answered_negatively(
        world, forged, reason):
    """A dispatch naming a request reference bound here, but not the one
    dispatch bound to it, is refused when dispatched. That refusal row is
    no binding of the dispatch: asked about it later, the adapter gives no
    negative answer (as for a dispatch it has never seen), so Balance never
    voids a hold at zero on it."""
    alice = world.alice
    world.balance_auth.faults["metered_claim"] = ["down"]
    assert (await infer(world, alice, "r-1"))["charge"]["state"] == "held"
    genuine = world.metered._dispatch(balance_row(world, alice, "r-1"))
    d = {**genuine, **forged}
    refused = await world.adapter.dispatch(dict(d))
    assert (refused["outcome"], refused["reason"]) == ("not_dispatched", reason)
    row = tuple(world.adapter._row(d["dispatch_id"]))
    for _ in range(2):
        with pytest.raises(RpcError) as excinfo:
            await world.adapter.status(dict(d))
        assert excinfo.value.code == "not_found"
    assert tuple(world.adapter._row(d["dispatch_id"])) == row
    assert world.provider.received == []
    # The genuine dispatch still runs once and is charged its verified cost.
    assert (await world.gateway.reconcile())["resolved"] == 1
    assert balance_row(world, alice, "r-1")["charged_amount"] == COST
    assert world.provider.executions == [genuine["dispatch_id"]]
    assert_consistent(world)


@pytest.mark.parametrize("pending", ["reserving", "held"])
@pytest.mark.parametrize("started", ["after", "before"])
async def test_a_second_gateway_database_never_claims_the_first_ones_requests(
        world, tmp_path, pending, started):
    """Balance drives every unresolved record and dispatches it to the
    adapter registered for its service. A second Gateway with its own
    adapter database on the same service would reserve and claim the first
    one's interrupted request, then have it refused (`unbound_request`) and
    settled at zero without running. Balance refuses to register such a
    database, whether it is set up before the request exists or after,
    before anything is reserved or claimed (nothing changes at all). The
    Gateway's own check refuses it too, should it be handed such a
    registration."""
    alice = world.alice
    path = tmp_path / "second.db"
    if started == "before":
        assert_second_database_refused(world, path)
    if pending == "reserving":
        await _reservation_interrupted(world, alice, "r-1")
    else:
        world.balance_auth.faults["metered_claim"] = ["down"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "held"
    before = everything(world)
    assert_second_database_refused(world, path)
    second = adapter_for(world.cfg, path, provider=world.provider)
    try:
        # Defense in depth: the Gateway refuses it as before.
        registration = _PreOwnershipBuild(world.store, world.cfg, authority=world.balance_auth,
                                          services={SVC: second})
        for _ in range(2):
            with pytest.raises(ConfigError, match="bound in another Gateway database"):
                InferenceGateway(world.cfg, metered=registration, adapter=second,
                                 authority=world.gateway_auth)
        assert count(second.db, "inference_dispatches") == 0
    finally:
        second.close()
    assert everything(world) == before
    assert count(world.adapter.db, "inference_dispatches") == 0
    assert world.provider.received == []

    # The owning Gateway runs it, once, and charges its verified cost.
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
    assert world.provider.executions == [row["dispatch_id"]]
    assert_consistent(world)


@pytest.mark.parametrize("pending", ["reserving", "held"])
@pytest.mark.parametrize("first", ["first_database", "second_database"])
async def test_two_gateway_databases_each_recover_only_their_own_requests(
        world, tmp_path, pending, first):
    """Two Gateways with separate databases on two DISTINCT services of one
    Balance store (a second database on the same service is refused), and
    a request of each was interrupted before its dispatch. Neither may
    drive the other's request, and neither may be kept from recovering its
    own: each restarts (reopening its own database is the same owner) and
    reconciles, driving only its own request, which runs once and is
    charged its verified cost."""
    alice, bob = world.alice, world.bob
    provider_b = make_provider()
    path = tmp_path / "second.db"
    other_quote = await serve_service(world, OTHER_SVC, "quote-other-svc", bob)

    def open_second():
        return open_gateway(world, path, other_quote, provider_b)

    async def interrupt(who, gateway):
        verb = "metered_reserve" if pending == "reserving" else "metered_claim"
        world.balance_auth.faults[verb] = ["down"]
        answer = await infer(world, who, "r-1", gateway=gateway)
        assert (answer["charge"]["state"], answer["result"]) == (pending, None)

    second, metered_b, gateway_b = open_second()
    try:
        await interrupt(alice, world.gateway)
        await interrupt(bob, gateway_b)
        assert binding(world, alice, "r-1") is not None
        assert second.binding(bob.account_id, "r-1") is not None

        # No third database may join either service while work is pending.
        assert_second_database_refused(world, tmp_path / "third.db")
        # (A database serves one service: another fresh one for the other.)
        assert_second_database_refused(world, tmp_path / "third-other.db", quote=other_quote,
                                       provider=provider_b)
        # Each restarts while the other's request is outstanding.
        InferenceGateway(world.cfg, metered=world.metered, adapter=world.adapter,
                         authority=world.gateway_auth)
        second.close()
        second, metered_b, gateway_b = open_second()

        def snapshot(who):
            a = auth_row(world, who, "r-1")
            return tuple(balance_row(world, who, "r-1")), None if a is None else tuple(a)

        order = [(world.gateway, alice, bob), (gateway_b, bob, alice)]
        if first == "second_database":
            order.reverse()
        (gateway, own, other), _ = order
        before = snapshot(other)
        assert await gateway.reconcile() == {"examined": 1, "resolved": 1, "unresolved": 0}
        # Again, with the other's request still outstanding: nothing of its own
        # is left, and the other's is still never examined.
        assert await gateway.reconcile() == {"examined": 0, "resolved": 0, "unresolved": 0}
        assert snapshot(other) == before         # never reserved, claimed or dispatched
        assert balance_row(world, own, "r-1")["charged_amount"] == COST
        _, (gateway, own, _) = order
        await gateway.reconcile()

        for who, adapter, provider in ((alice, world.adapter, world.provider),
                                       (bob, second, provider_b)):
            row = balance_row(world, who, "r-1")
            assert (row["state"], row["settlement_basis"], row["charged_amount"],
                    row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
            assert auth_row(world, who, "r-1")["charged_amount"] == COST
            assert provider.executions == [row["dispatch_id"]]
            assert adapter._row(row["dispatch_id"])["state"] == "completed"
        assert count(world.adapter.db, "inference_dispatches") == 1
        assert count(second.db, "inference_dispatches") == 1
        assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
        assert bal(world, "wallet-b") == (1_000 - COST, 0, 1_000 - COST)
        assert list_incidents(world.store, CORRECTOR) == []
        for check in (world.store.verify(), world.metered.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        second.close()


@pytest.mark.parametrize("pending", ["reserving", "held", "claimed"])
async def test_balance_recovery_through_another_adapter_never_takes_a_request(
        world, tmp_path, pending):
    """Balance's own coordinator, with another Gateway database registered
    for the service (no Gateway there to refuse it), must not reserve,
    hold, claim or dispatch the first database's interrupted request: that
    adapter would refuse it (`unbound_request`) and Balance would settle it
    at zero without running. Balance refuses the coordinator at
    construction, so it can neither reconcile nor drive anything; nothing
    changes. Balance's recovery through the owning adapter runs it, once."""
    alice = world.alice
    if pending == "reserving":
        await _reservation_interrupted(world, alice, "r-1")
    elif pending == "held":
        world.balance_auth.faults["metered_claim"] = ["down"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "held"
    else:
        async def crash(row):
            raise SimulatedCrash()
        world.metered._begin_dispatch = crash      # dies right after the claim
        with pytest.raises(SimulatedCrash):
            await infer(world, alice, "r-1")
        del world.metered._begin_dispatch
    assert balance_row(world, alice, "r-1")["state"] == pending
    d = world.metered._dispatch(balance_row(world, alice, "r-1"))

    def snapshot():
        a = auth_row(world, alice, "r-1")
        return (tuple(balance_row(world, alice, "r-1")), None if a is None else tuple(a),
                bal(world, "wallet-a"), list(world.balance_auth.calls))

    before = snapshot()
    second = adapter_for(world.cfg, tmp_path / "second.db", provider=world.provider)
    try:
        assert second.binds_dispatch(dict(d)) is False
    finally:
        second.close()
    assert_second_database_refused(world, tmp_path / "second.db")
    assert snapshot() == before                # nothing reserved, held, claimed or settled
    assert count(world.adapter.db, "inference_dispatches") == 0
    assert world.provider.received == []

    # Only the exact bound dispatch is the owner's.
    assert world.adapter.binds_dispatch(dict(d)) is True
    for other in ({**d, "dispatch_id": "dsp_" + "9" * 40},
                  {**d, "request_ref": "irf_" + "0" * 32}, {}, None):
        assert world.adapter.binds_dispatch(other) is False
    # Balance's recovery through the owning adapter runs it, once.
    assert (await world.metered.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
        "usage_evidence", COST, 1)
    assert world.provider.executions == [d["dispatch_id"]]
    assert_consistent(world)


async def test_two_gateway_databases_recover_their_own_dispatched_requests(world, tmp_path):
    """Two Gateways on distinct services of one Balance store; both
    requests were dispatched and await their usage. A pass of either
    Gateway must reach its own request: with one shared Balance cursor and
    limit=1, alternating the Gateways in reverse record order would select
    the other one's request every time and neither would ever settle its
    own."""
    alice, bob = world.alice, world.bob
    provider_b = make_provider()
    other_quote = await serve_service(world, OTHER_SVC, "quote-other-svc", bob)
    second, _, gateway_b = open_gateway(world, tmp_path / "second.db", other_quote,
                                        provider_b)
    try:
        world.provider.telemetry = ["delayed"]
        provider_b.telemetry = ["delayed"]
        for who, gateway in ((alice, world.gateway), (bob, gateway_b)):
            answer = await infer(world, who, "r-1", gateway=gateway)
            assert (answer["charge"]["state"], answer["result"]["outcome"]) == (
                "dispatching", "succeeded")
        world.provider.emit_pending()
        provider_b.emit_pending()

        # Reverse record order: each Gateway's first candidate is the other's.
        for gateway in (gateway_b, world.gateway):
            assert await gateway.reconcile(limit=1) == {
                "examined": 1, "resolved": 1, "unresolved": 0}
        for gateway in (gateway_b, world.gateway):
            assert await gateway.reconcile(limit=1) == {
                "examined": 0, "resolved": 0, "unresolved": 0}

        for who, adapter, provider in ((alice, world.adapter, world.provider),
                                       (bob, second, provider_b)):
            row = balance_row(world, who, "r-1")
            assert (row["state"], row["settlement_basis"], row["charged_amount"],
                    row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
            assert auth_row(world, who, "r-1")["charged_amount"] == COST
            assert provider.executions == [row["dispatch_id"]]
        assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
        assert bal(world, "wallet-b") == (1_000 - COST, 0, 1_000 - COST)
        assert list_incidents(world.store, CORRECTOR) == []
        for check in (world.store.verify(), world.metered.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        second.close()


async def test_gateway_recovery_reads_a_bounded_number_of_records_per_pass(world, tmp_path):
    """Records this database's recovery does not own (another Gateway's, on
    a distinct service, settled and awaiting only Auth finalization) must
    not make every recovery pass read and check all of them (a database
    serves one service, so its recovery reads only that service's
    records): a pass reads at most a fixed multiple
    of `limit` records, moves past the ones it read, and later passes reach
    this database's own request. The backlog is never touched here; its
    owner finalizes it."""
    alice, bob = world.alice, world.bob
    provider_b = make_provider()
    other_quote = await serve_service(world, OTHER_SVC, "quote-other-svc", bob)
    second, _, gateway_b = open_gateway(world, tmp_path / "second.db", other_quote,
                                        provider_b)
    try:
        backlog = [f"r-{i}" for i in range(9)]
        for request_id in backlog:
            world.balance_auth.faults["metered_settle"] = ["down"]
            answer = await infer(world, bob, request_id, gateway=gateway_b)
            assert (answer["charge"]["state"], answer["charge"]["charged_amount"]) == (
                "settled", COST)
            assert balance_row(world, bob, request_id)["auth_finalized"] == 0
        await _reservation_interrupted(world, alice, "r-own")   # read after the backlog
        backlog_rows = [tuple(balance_row(world, bob, r)) for r in backlog]

        checked: list[str] = []
        owns = world.gateway._owns
        world.gateway._owns = lambda row: checked.append(row["request_id"]) or owns(row)
        passes = 0
        while balance_row(world, alice, "r-own")["state"] != "settled":
            checked.clear()
            summary = await world.gateway.reconcile(limit=1)
            passes += 1
            assert len(checked) <= 4                 # bounded, whatever the backlog
            assert summary["examined"] <= 1
            assert passes <= 3                       # ceil(10 records / 4 per pass)
        row = balance_row(world, alice, "r-own")
        assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
            "usage_evidence", COST, 1)
        assert [tuple(balance_row(world, bob, r)) for r in backlog] == backlog_rows
        assert world.provider.executions == [row["dispatch_id"]]
        # Its owner finalizes it, once; no money moves again.
        n_ops = count(world.store.db, "operations")
        assert await gateway_b.reconcile() == {"examined": 9, "resolved": 9, "unresolved": 0}
        assert all(balance_row(world, bob, r)["auth_finalized"] == 1 for r in backlog)
        assert count(world.store.db, "operations") == n_ops
        assert len(provider_b.executions) == 9
    finally:
        second.close()


async def _interrupted_before_dispatch(w, who, request_id, pending) -> None:
    """Balance holds the request in `pending` (reserving, held or claimed);
    nothing has been dispatched."""
    if pending == "reserving":
        await _reservation_interrupted(w, who, request_id)
    elif pending == "held":
        w.balance_auth.faults["metered_claim"] = ["down"]
        assert (await infer(w, who, request_id))["charge"]["state"] == "held"
    else:
        async def crash(row):
            raise SimulatedCrash()
        w.metered._begin_dispatch = crash          # dies right after the claim
        with pytest.raises(SimulatedCrash):
            await infer(w, who, request_id)
        del w.metered._begin_dispatch
    assert balance_row(w, who, request_id)["state"] == pending


def _untouched(w, who, request_id) -> tuple:
    """Everything recovery could take or change for one request."""
    a = auth_row(w, who, request_id)
    return (tuple(balance_row(w, who, request_id)), None if a is None else tuple(a),
            bal(w, who.wallet), [c for c in w.balance_auth.calls],
            list(w.provider.received), count(w.adapter.db, "inference_dispatches"))


@pytest.mark.parametrize("pending", ["reserving", "held", "claimed"])
@pytest.mark.parametrize("entry", ["balance_reconcile", "gateway_reconcile", "gateway_retry"])
async def test_no_authority_is_taken_for_a_request_the_provider_cannot_run(world, pending, entry):
    """The owning database's provider is reconfigured after setup to a model
    it no longer shares with the quote a pending request is bound under.
    Through every entry point (Balance's own recovery, the Gateway's, a
    retry), nothing is reserved, held, claimed or dispatched for it, however
    often it is tried: it would be refused at dispatch and settled at zero
    without running. It stays pending, and runs once, at its verified
    cost, when a provider that executes its quote is back."""
    alice, provider = world.alice, world.provider
    await _interrupted_before_dispatch(world, alice, "r-1", pending)
    provider.model_id = "synthetic-model-2"
    before = _untouched(world, alice, "r-1")
    for _ in range(3):
        if entry == "gateway_retry":
            error = await infer_error(world, alice, "r-1")
            assert (error.code, error.detail) == ("service_unavailable", "provider_mismatch")
        else:
            coordinator = world.metered if entry == "balance_reconcile" else world.gateway
            assert await coordinator.reconcile(limit=1) == {
                "examined": 1, "resolved": 0, "unresolved": 1}
        assert _untouched(world, alice, "r-1") == before
    assert world.adapter.executes_dispatch(
        world.metered._dispatch(balance_row(world, alice, "r-1"))) is False

    provider.model_id = MODEL
    if entry == "gateway_retry":
        answer = await infer(world, alice, "r-1")
        assert answer["result"]["outcome"] == "succeeded"
    else:
        coordinator = world.metered if entry == "balance_reconcile" else world.gateway
        assert (await coordinator.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["settlement_basis"], row["charged_amount"]) == (
        "settled", "usage_evidence", COST)
    assert auth_row(world, alice, "r-1")["charged_amount"] == COST
    assert provider.executions == [row["dispatch_id"]]
    assert ops(world, "capture") == 1
    assert list_incidents(world.store, CORRECTOR) == []
    assert_consistent(world)


@pytest.mark.parametrize("pending", ["reserving", "held", "claimed"])
async def test_balance_recovery_takes_nothing_under_a_configuration_the_gateway_refused(
        world, pending):
    """The quote and provider rotate to another model while a request bound
    under the earlier quote is pending. The Gateway refuses to start, but
    Balance's coordinator (built first, with the owning adapter registered)
    may still be asked to reconcile directly: it must not reserve, hold,
    claim or dispatch the request either. The earlier configuration then
    completes it once."""
    alice, provider = world.alice, world.provider
    await _interrupted_before_dispatch(world, alice, "r-1", pending)
    v2 = dataclasses.replace(QUOTE, quote_id="quote-infer-2", model_id="synthetic-model-2",
                             price_version="synthetic-price-v2")
    close_world(world)
    provider.model_id, provider.price_version = v2.model_id, v2.price_version
    world.quote = v2
    with pytest.raises(ConfigError):
        open_world(world)                  # the Gateway refuses; Balance's coordinator exists
    before = _untouched(world, alice, "r-1")
    for _ in range(2):
        assert await world.metered.reconcile() == {"examined": 1, "resolved": 0, "unresolved": 1}
    assert _untouched(world, alice, "r-1") == before
    close_world(world)

    provider.model_id, provider.price_version = MODEL, PRICE
    world.quote = QUOTE
    open_world(world)
    assert (await world.metered.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
        "usage_evidence", COST, 1)
    assert provider.executions == [row["dispatch_id"]]
    assert_consistent(world)


@pytest.mark.parametrize("entry", ["balance", "gateway"])
async def test_verified_usage_settles_once_after_the_provider_changes(world, entry):
    """A request ran and its usage is delayed; then the provider is
    reconfigured to another model, so a later pending request cannot run.
    The delayed, verified usage of the earlier one still settles, exactly
    once, while the pending one keeps everything it has (no reservation,
    no claim) and does not hold the earlier one back. Restored, the pending
    one runs once."""
    alice, bob, provider = world.alice, world.bob, world.provider
    provider.telemetry = ["delayed"]
    first = await infer(world, alice, "r-1")
    assert (first["charge"]["state"], first["result"]["outcome"]) == ("dispatching", "succeeded")
    await _reservation_interrupted(world, bob, "r-2")
    provider.model_id = "synthetic-model-2"
    provider.emit_pending()                 # priced as executed, under the bound quote
    assert world.adapter.rejections() == []
    coordinator = world.metered if entry == "balance" else world.gateway
    before = _untouched(world, bob, "r-2")[:2]
    for _ in range(3):
        await coordinator.reconcile(limit=1)
        assert _untouched(world, bob, "r-2")[:2] == before
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["settlement_basis"], row["charged_amount"],
            row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
    replay = await infer(world, alice, "r-1")
    assert (replay["charge"]["charged_amount"], replay["result"]) == (COST, first["result"])
    assert ops(world, "capture") == 1

    provider.model_id = MODEL
    assert (await coordinator.reconcile())["resolved"] == 1
    assert balance_row(world, bob, "r-2")["charged_amount"] == COST
    assert ops(world, "capture") == 2
    assert len(provider.executions) == 2
    assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
    assert bal(world, "wallet-b") == (1_000 - COST, 0, 1_000 - COST)
    assert_consistent(world)


@pytest.mark.parametrize("pending", ["reserving", "held", "awaiting_usage"])
async def test_two_balance_coordinators_each_recover_only_their_own_requests(
        world, tmp_path, pending):
    """Balance's own reconcile, on two coordinators whose registered
    adapters are separate Gateway databases on DISTINCT services (a second
    database on one service is refused, also while work is pending).
    Alternated in reverse record order with limit=1, and restarted before
    every pass, each must select its own request (never the other's, which
    it may not drive) and settle it once."""
    alice, bob = world.alice, world.bob
    provider_b = make_provider()
    path = tmp_path / "second.db"
    other_quote = await serve_service(world, OTHER_SVC, "quote-other-svc", bob)

    def open_second():
        adapter = InferenceAdapter(path, world.cfg, quote=other_quote, provider=provider_b,
                                   authority=world.gateway_auth,
                                   trusted_sources=frozenset({SOURCE}))
        provider_b.telemetry_sink = adapter.ingest_usage
        return adapter

    second = open_second()
    try:
        metered_b = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                   services={OTHER_SVC: second})
        gateway_b = InferenceGateway(world.cfg, metered=metered_b, adapter=second,
                                     authority=world.gateway_auth)
        for who, gateway, provider in ((alice, world.gateway, world.provider),
                                       (bob, gateway_b, provider_b)):
            if pending == "awaiting_usage":
                provider.telemetry = ["delayed"]
                answer = await infer(world, who, "r-1", gateway=gateway)
                assert answer["charge"]["state"] == "dispatching"
            else:
                verb = "metered_reserve" if pending == "reserving" else "metered_claim"
                world.balance_auth.faults[verb] = ["down"]
                answer = await infer(world, who, "r-1", gateway=gateway)
                assert answer["charge"]["state"] == pending
        assert_second_database_refused(world, tmp_path / "third.db")
        # (A database serves one service: another fresh one for the other.)
        assert_second_database_refused(world, tmp_path / "third-other.db", quote=other_quote,
                                       provider=provider_b)
        world.provider.emit_pending()
        provider_b.emit_pending()

        def snapshot(who):
            a = auth_row(world, who, "r-1")
            return tuple(balance_row(world, who, "r-1")), None if a is None else tuple(a)

        expected = [{"examined": 1, "resolved": 1, "unresolved": 0},
                    {"examined": 0, "resolved": 0, "unresolved": 0}]
        for summary in expected:
            for side in ("second", "first"):        # reverse record order
                restart(world)                       # every coordinator restarts
                second.close()
                second = open_second()
                adapter, svc, own, other = ((second, OTHER_SVC, bob, alice) if side == "second"
                                            else (world.adapter, SVC, alice, bob))
                coordinator = BalanceMetered(world.store, world.cfg,
                                             authority=world.balance_auth,
                                             services={svc: adapter})
                before = snapshot(other)
                assert await coordinator.reconcile(limit=1) == summary, side
                assert snapshot(other) == before

        for who, adapter, provider in ((alice, world.adapter, world.provider),
                                       (bob, second, provider_b)):
            row = balance_row(world, who, "r-1")
            assert (row["state"], row["settlement_basis"], row["charged_amount"],
                    row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
            assert auth_row(world, who, "r-1")["charged_amount"] == COST
            assert provider.executions == [row["dispatch_id"]]
            assert count(adapter.db, "inference_dispatches") == 1
        assert ops(world, "capture") == 2
        assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
        assert bal(world, "wallet-b") == (1_000 - COST, 0, 1_000 - COST)
        assert list_incidents(world.store, CORRECTOR) == []
        for check in (world.store.verify(), world.metered.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        second.close()


@pytest.mark.parametrize("entry", ["gateway", "balance"])
async def test_recovery_progress_survives_restarts(world, entry):
    """The first request stays unresolved indefinitely (its usage has not
    arrived); later ones are recoverable. With limit=1 and a restart before
    every pass, each pass resumes after the last record it read (the cursor
    is kept durably by Balance per owner), so the later requests settle in
    bounded passes instead of the first one being selected forever. The
    first one then settles once, on its delayed verified usage."""
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    first = await infer(world, alice, "r-1")
    assert first["charge"]["state"] == "dispatching"
    later = ("r-2", "r-3")
    for request_id in later:
        await _reservation_interrupted(world, alice, request_id)

    def coordinator():
        return world.gateway if entry == "gateway" else world.metered

    passes = 0
    while any(balance_row(world, alice, r)["state"] != "settled" for r in later):
        restart(world)
        assert (await coordinator().reconcile(limit=1))["examined"] == 1
        passes += 1
        assert passes <= 3                  # r-1 once, then each later request
    progress = _balance_progress(world)
    assert progress and 0 < progress[0] <= progress[1]
    r1 = balance_row(world, alice, "r-1")
    assert (r1["state"], r1["hold_id"] is not None) == ("dispatching", True)
    assert bal(world, "wallet-a") == (10_000 - 2 * COST, MAX, 10_000 - 2 * COST - MAX)

    for _ in range(3):                       # still pending: no blind retry
        restart(world)
        await coordinator().reconcile(limit=1)
    assert balance_row(world, alice, "r-1")["state"] == "dispatching"
    assert len(world.provider.executions) == 3

    world.provider.emit_pending()
    for _ in range(2):
        restart(world)
        await coordinator().reconcile(limit=1)
    for request_id in ("r-1", *later):
        row = balance_row(world, alice, request_id)
        assert (row["state"], row["settlement_basis"], row["charged_amount"],
                row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
    assert ops(world, "capture") == 3
    assert len(set(world.provider.executions)) == len(world.provider.executions) == 3
    assert_consistent(world)


async def test_owned_and_other_services_recover_independently_on_one_coordinator(
        world, tmp_path):
    """One coordinator serves the inference adapter (ownership-scoped) and
    another service without the ownership hook (shared cursor), next to a
    backlog of a second Gateway on a THIRD, distinct service that this
    coordinator does not serve (its shared group reads that backlog but may
    take nothing for it). Each kind of work progresses with limit=1, in
    bounded passes, and the backlog is never touched."""
    alice, bob, store = world.alice, world.bob, world.store
    await serve_service(world, OTHER_SVC, "quote-other", alice)
    third_quote = await serve_service(world, THIRD_SVC, "quote-third", bob)
    other = SyntheticMeteringService(tmp_path / "other.db", service_id=OTHER_SVC,
                                     quotes={"quote-other": (ASSET, MAX, f"{OTHER_SVC}-revenue")},
                                     catalog={"job-1": ("succeeded", 11)})
    second, _, gateway_b = open_gateway(world, tmp_path / "second.db", third_quote)
    try:
        backlog = [f"r-{i}" for i in range(6)]
        for request_id in backlog:
            world.balance_auth.faults["metered_reserve"] = ["down"]
            answer = await infer(world, bob, request_id, gateway=gateway_b)
            assert answer["charge"]["state"] == "reserving"
        backlog_rows = [tuple(balance_row(world, bob, r)) for r in backlog]
        await _reservation_interrupted(world, alice, "r-own")
        coordinator = BalanceMetered(store, world.cfg, authority=world.balance_auth,
                                     services={SVC: world.adapter, OTHER_SVC: other})
        payer = await coordinator.verify(alice.metered_token, IP)
        world.balance_auth.faults["metered_reserve"] = ["down"]
        view = await coordinator.submit(payer, request_id="job-r-1", from_account_id="wallet-a",
                                        quote_id="quote-other", request_ref="job-1")
        assert view["state"] == "reserving"

        passes = 0
        while not all(balance_row(world, alice, r)["state"] == "settled"
                      for r in ("r-own", "job-r-1")):
            summary = await coordinator.reconcile(limit=1)
            passes += 1
            assert summary["examined"] <= 1      # the bound of the whole call
            # r-own on the owned turn; the shared cursor reads the 6 backlog
            # records (one per call, taking nothing), then job-r-1.
            assert passes <= 8
        assert balance_row(world, alice, "job-r-1")["charged_amount"] == 11
        assert other.work_runs == [balance_row(world, alice, "job-r-1")["dispatch_id"]]
        assert balance_row(world, alice, "r-own")["charged_amount"] == COST
        assert [tuple(balance_row(world, bob, r)) for r in backlog] == backlog_rows
        for request_id in backlog:
            assert auth_row(world, bob, request_id) is None
        assert count(second.db, "inference_dispatches") == 0
        for check in (store.verify(), coordinator.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        second.close()
        other.close()


async def assert_service_change_refused(world, tmp_path, other) -> None:
    """The world's Gateway database opened for `other`'s service is refused
    when the adapter is constructed, before any coordinator exists: nothing
    is written or registered anywhere and the other id stays unclaimed, so
    a separate database can still claim and serve it."""
    before = adapter_rows(world.gw_path), everything(world, scheduling=False)
    for _ in range(2):
        with pytest.raises(ConfigError, match=f"serves service {SVC}"):
            InferenceAdapter(world.gw_path, world.cfg, quote=other, provider=world.provider,
                             authority=world.gateway_auth, trusted_sources=frozenset({SOURCE}))
        assert (adapter_rows(world.gw_path), everything(world, scheduling=False)) == before
    assert OTHER_SVC not in owners(world)
    second, _, _ = open_gateway(world, tmp_path / "other-service.db", other, make_provider())
    try:
        assert owners(world)[OTHER_SVC] == second.recovery_owner() != world.adapter.recovery_owner()
    finally:
        second.close()


@pytest.mark.parametrize("pending", ["awaiting_usage", "outcome_unknown", "before_dispatch"])
async def test_the_service_cannot_change_while_its_requests_are_unresolved(
        world, tmp_path, pending):
    """Balance routes a request by the service of its record. Reconfiguring
    the Gateway database to another service is refused at once, whatever
    its requests' state (dispatches it holds and records Balance holds
    before any dispatch alike), before a coordinator could claim the other
    id: a failed change leaves no claim behind. The original configuration
    then settles the request once."""
    alice = world.alice
    if pending == "awaiting_usage":
        world.provider.telemetry = ["delayed"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "dispatching"
        assert dispatch_row(world, alice, "r-1")["state"] == "completed"
    elif pending == "outcome_unknown":
        await _unresolved_send(world, alice, "r-1")
    else:
        world.balance_auth.faults["metered_claim"] = ["down"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "held"
    other = await serve_service(world, OTHER_SVC, "quote-other-svc")
    await assert_service_change_refused(world, tmp_path, other)
    close_world(world)
    open_world(world)
    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["service_id"], row["settlement_basis"], row["charged_amount"]) == (
        SVC, "usage_evidence", COST)
    assert len(world.provider.executions) == 1
    assert_consistent(world)


@pytest.mark.parametrize("during", ["verification", "reservation", "claim"])
@pytest.mark.parametrize("resume", ["gateway_retry", "gateway_reconcile", "balance_reconcile"])
async def test_a_provider_reconfigured_during_submission_is_never_claimed_and_zeroed(
        world, during, resume):
    """The Gateway checks the provider before submitting, but Balance's
    submission then awaits (token verification, the reservation, the
    claim). A provider reconfigured during such an await must be seen
    before the next step that takes authority, funds or the dispatch: the
    request stays pending as it is, never claimed (further) and then
    refused at dispatch and settled at zero without running. Retried or
    recovered while the provider still differs, nothing changes; once a
    provider that executes its quote is back, it runs once and settles
    its verified cost exactly once."""
    alice, provider, auth = world.alice, world.provider, world.balance_auth
    if during == "verification":
        introspect = auth.introspect

        async def reconfigured(token, **kwargs):
            provider.model_id = "synthetic-model-2"
            return await introspect(token, **kwargs)
        auth.introspect = reconfigured
    else:
        verb = "metered_reserve" if during == "reservation" else "metered_claim"
        call = auth.metered_call

        async def reconfigured(name, **kwargs):
            result = await call(name, **kwargs)
            if name == verb:
                provider.model_id = "synthetic-model-2"
            return result
        auth.metered_call = reconfigured
    answer = await infer(world, alice, "r-1")
    for name in ("introspect", "metered_call"):
        vars(auth).pop(name, None)             # back to the class's methods
    expected = {"verification": "reserving", "reservation": "reserved",
                "claim": "claimed"}[during]
    assert (answer["charge"]["state"], answer["result"]) == (expected, None)
    calls = list(auth.calls)
    if during == "verification":
        assert "metered_reserve" not in calls and auth_row(world, alice, "r-1") is None
    if during != "claim":
        assert "metered_claim" not in calls
        assert bal(world, "wallet-a") == (10_000, 0, 10_000)     # no hold placed
    else:
        assert calls.count("metered_claim") == 1
    assert world.provider.received == [] and count(world.adapter.db, "inference_dispatches") == 0
    assert ops(world, "capture", "void") == 0

    before = _untouched(world, alice, "r-1")
    for _ in range(2):
        if resume == "gateway_retry":
            error = await infer_error(world, alice, "r-1")
            assert (error.code, error.detail) == ("service_unavailable", "provider_mismatch")
        else:
            coordinator = world.metered if resume == "balance_reconcile" else world.gateway
            assert await coordinator.reconcile(limit=1) == {
                "examined": 1, "resolved": 0, "unresolved": 1}
        assert _untouched(world, alice, "r-1") == before

    provider.model_id = MODEL
    if resume == "gateway_retry":
        assert (await infer(world, alice, "r-1"))["result"]["outcome"] == "succeeded"
    else:
        coordinator = world.metered if resume == "balance_reconcile" else world.gateway
        assert (await coordinator.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["settlement_basis"], row["charged_amount"],
            row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
    assert auth_row(world, alice, "r-1")["charged_amount"] == COST
    assert auth.calls.count("metered_claim") == 1           # authority claimed once
    assert provider.executions == [row["dispatch_id"]]
    assert ops(world, "capture") == 1 and ops(world, "void") == 0
    assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
    assert list_incidents(world.store, CORRECTOR) == []
    assert_consistent(world)


@pytest.mark.parametrize("old_service", ["another_database", "another_service"])
@pytest.mark.parametrize("entry", ["gateway", "balance"])
async def test_a_settled_request_is_finalized_when_a_service_change_is_refused(
        world, tmp_path, entry, old_service):
    """A request settled, but Auth's finalization failed. Reopening its
    Gateway database for another service is refused before anything is
    claimed or written, so its service keeps its owner and routing.
    Registering another Gateway database for the earlier service is refused
    as well; a separate database serving the other service never reaches
    the record. The original configuration (Gateway or Balance recovery)
    finalizes it once; no money moves again."""
    alice = world.alice
    world.balance_auth.faults["metered_settle"] = ["down"]
    first = await infer(world, alice, "r-1")
    assert first["charge"]["charged_amount"] == COST
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["charged_amount"], row["auth_finalized"]) == ("settled", COST, 0)
    n_ops = count(world.store.db, "operations")

    other = await serve_service(world, OTHER_SVC, "quote-other-svc")
    if old_service == "another_database":
        second = adapter_for(world.cfg, tmp_path / "second.db")
        try:
            assert second.binds_dispatch(world.metered._dispatch(row)) is False
        finally:
            second.close()
        assert_second_database_refused(world, tmp_path / "second.db", provider=make_provider())
    await assert_service_change_refused(world, tmp_path, other)
    if old_service == "another_service":
        second, metered_b, gateway_b = open_gateway(world, tmp_path / "other-service.db",
                                                    other, make_provider())
        try:
            for coordinator in (gateway_b, metered_b):
                assert (await coordinator.reconcile(limit=1))["resolved"] == 0
            assert tuple(balance_row(world, alice, "r-1")) == tuple(row)
        finally:
            second.close()

    restart(world)
    coordinator = world.gateway if entry == "gateway" else world.metered
    assert await coordinator.reconcile(limit=1) == {
        "examined": 1, "resolved": 1, "unresolved": 0}
    assert await coordinator.reconcile(limit=1) == {
        "examined": 0, "resolved": 0, "unresolved": 0}
    assert owners(world)[SVC] == world.adapter.recovery_owner()
    assert owners(world)[OTHER_SVC] != world.adapter.recovery_owner()
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["service_id"], row["charged_amount"], row["auth_finalized"]) == (
        "settled", SVC, COST, 1)
    assert auth_row(world, alice, "r-1")["charged_amount"] == COST
    assert count(world.store.db, "operations") == n_ops      # no money moved again
    assert len(world.provider.executions) == 1
    assert_consistent(world)


@pytest.mark.parametrize("limit", [1, 2])
async def test_one_reconcile_call_drives_at_most_limit_records_across_all_groups(
        world, tmp_path, limit):
    """One coordinator serves two inference adapters (each recovered with
    ownership, from its own cursor) and a service without the hook (the
    shared cursor). `limit` bounds the records driven by the whole call,
    not by each group: and the groups take turns, so every group makes
    progress within ceil(groups / limit) calls and every record settles,
    once, within ceil(records / limit) calls."""
    alice, store = world.alice, world.store
    for svc, revenue, quote_id in ((OTHER_SVC, "other-revenue", "quote-other"),
                                   (THIRD_SVC, "third-revenue", "quote-third")):
        store.open_account(ADMIN, revenue, asset_code=ASSET, owner_ref=svc, kind="system")
        define_quote(store, ADMIN, quote_id, service_id=svc, asset_code=ASSET,
                     max_cost=MAX, beneficiary_account_id=revenue)
        await world.auth.create_grant(ctx(world.cfg, Role.DASH), {
            "capability": BALANCE_METERED_CAPABILITY, "account_id": alice.account_id,
            "asset_code": ASSET, "service_id": svc,
        })
    other = SyntheticMeteringService(
        tmp_path / "other.db", service_id=OTHER_SVC,
        quotes={"quote-other": (ASSET, MAX, "other-revenue")},
        catalog={"job-1": ("succeeded", 11), "job-2": ("succeeded", 11)})
    third_quote = dataclasses.replace(QUOTE, quote_id="quote-third", service_id=THIRD_SVC,
                                      beneficiary_account_id="third-revenue")
    provider_t = make_provider()
    third = InferenceAdapter(tmp_path / "third.db", world.cfg, quote=third_quote,
                             provider=provider_t, authority=world.gateway_auth,
                             trusted_sources=frozenset({SOURCE}))
    provider_t.telemetry_sink = third.ingest_usage
    try:
        coordinator = BalanceMetered(store, world.cfg, authority=world.balance_auth,
                                     services={SVC: world.adapter, OTHER_SVC: other,
                                               THIRD_SVC: third})
        gateway_t = InferenceGateway(world.cfg, metered=coordinator, adapter=third,
                                     authority=world.gateway_auth)
        groups = {"inference": ["r-1", "r-2"], "third": ["t-1", "t-2"],
                  "other": ["job-r-1", "job-r-2"]}
        for request_id in groups["inference"]:
            await _reservation_interrupted(world, alice, request_id)
        for request_id in groups["third"]:
            world.balance_auth.faults["metered_reserve"] = ["down"]
            answer = await infer(world, alice, request_id, gateway=gateway_t)
            assert answer["charge"]["state"] == "reserving"
        payer = await coordinator.verify(alice.metered_token, IP)
        for request_id, ref in zip(groups["other"], ("job-1", "job-2")):
            world.balance_auth.faults["metered_reserve"] = ["down"]
            view = await coordinator.submit(payer, request_id=request_id,
                                            from_account_id="wallet-a",
                                            quote_id="quote-other", request_ref=ref)
            assert view["state"] == "reserving"

        def settled(name):
            return sum(balance_row(world, alice, r)["state"] == "settled"
                       for r in groups[name])

        passes = 0
        while not all(settled(name) == 2 for name in groups):
            summary = await coordinator.reconcile(limit=limit)
            passes += 1
            assert summary["examined"] <= limit, summary     # the whole call's bound
            assert summary["examined"] == summary["resolved"] >= 1
            if passes == -(-3 // limit):
                assert all(settled(name) >= 1 for name in groups)   # every group's turn
            assert passes <= -(-6 // limit)
        assert await coordinator.reconcile(limit=limit) == {
            "examined": 0, "resolved": 0, "unresolved": 0}

        for request_id in (*groups["inference"], *groups["third"]):
            row = balance_row(world, alice, request_id)
            assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
                "usage_evidence", COST, 1)
        assert len(world.provider.executions) == 2 and len(provider_t.executions) == 2
        assert len(other.work_runs) == 2
        for request_id in groups["other"]:
            assert balance_row(world, alice, request_id)["charged_amount"] == 11
        assert list_incidents(store, CORRECTOR) == []
        for check in (store.verify(), coordinator.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        third.close()
        other.close()


@pytest.mark.parametrize("pending", ["reserving", "held", "claimed"])
@pytest.mark.parametrize("registered", ["nothing", "another_service"])
async def test_a_coordinator_without_the_service_takes_no_authority_for_its_requests(
        world, tmp_path, pending, registered):
    """A second Balance coordinator on the same store that does not serve
    the request's service at all (nothing registered, or only another
    service, which has no ownership hook) selects the request through its
    shared group. Through its reconcile, a direct recovery drive and a
    replayed submission it must reserve, hold, claim and dispatch nothing:
    claimed there, the request could never be dispatched (and the owner's
    provider check would be bypassed). The owning coordinator then runs it
    once and settles its verified cost once."""
    alice = world.alice
    await _interrupted_before_dispatch(world, alice, "r-1", pending)
    row = balance_row(world, alice, "r-1")
    services, other = {}, None
    if registered == "another_service":
        other = SyntheticMeteringService(tmp_path / "other.db", service_id=OTHER_SVC,
                                         quotes={}, catalog={})
        services[OTHER_SVC] = other
    try:
        lacking = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                 services=services)
        payer = await lacking.verify(alice.metered_token, IP)
        before = _untouched(world, alice, "r-1")
        for limit in (1, 100):
            assert await lacking.reconcile(limit=limit) == {
                "examined": 1, "resolved": 0, "unresolved": 1}
            assert _untouched(world, alice, "r-1") == before
        await lacking._drive(alice.account_id, "r-1", recovery=True)
        view = await lacking.submit(payer, request_id="r-1", from_account_id=alice.wallet,
                                    quote_id=QUOTE.quote_id, request_ref=row["request_ref"])
        assert view["state"] == pending
        assert _untouched(world, alice, "r-1") == before
        assert world.provider.received == []
        if other is not None:
            assert count(other.db, "dispatches") == 0
    finally:
        if other is not None:
            other.close()

    assert (await world.metered.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["settlement_basis"], row["charged_amount"],
            row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
    assert auth_row(world, alice, "r-1")["charged_amount"] == COST
    assert world.provider.executions == [row["dispatch_id"]]
    assert (ops(world, "hold"), ops(world, "capture"), ops(world, "void")) == (1, 1, 0)
    assert list_incidents(world.store, CORRECTOR) == []
    assert_consistent(world)


async def test_recovery_groups_keep_taking_turns_across_restarts(world, tmp_path):
    """One coordinator serves the inference adapter (ownership-scoped
    group, sorted first) and another service (shared group). The owned
    group's only record stays unresolved (its usage is delayed). With
    limit=1 and the coordinator recreated before every pass, the groups
    must still alternate (the turn is durable): the other service's work
    settles in bounded passes instead of the owned group taking every call.
    The delayed request is never retried blindly and settles once later."""
    alice, store = world.alice, world.store
    store.open_account(ADMIN, "other-revenue", asset_code=ASSET, owner_ref=OTHER_SVC,
                       kind="system")
    define_quote(store, ADMIN, "quote-other", service_id=OTHER_SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="other-revenue")
    await world.auth.create_grant(ctx(world.cfg, Role.DASH), {
        "capability": BALANCE_METERED_CAPABILITY, "account_id": alice.account_id,
        "asset_code": ASSET, "service_id": OTHER_SVC,
    })
    other_path = tmp_path / "other.db"

    def open_other():
        return SyntheticMeteringService(
            other_path, service_id=OTHER_SVC,
            quotes={"quote-other": (ASSET, MAX, "other-revenue")},
            catalog={"job-1": ("succeeded", 11), "job-2": ("succeeded", 11)})

    other = open_other()
    try:
        def coordinator():
            return BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                  services={SVC: world.adapter, OTHER_SVC: other})

        world.provider.telemetry = ["delayed"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "dispatching"
        payer = await coordinator().verify(alice.metered_token, IP)
        jobs = {"job-r-1": "job-1", "job-r-2": "job-2"}
        for request_id, ref in jobs.items():
            world.balance_auth.faults["metered_reserve"] = ["down"]
            view = await coordinator().submit(payer, request_id=request_id,
                                              from_account_id="wallet-a",
                                              quote_id="quote-other", request_ref=ref)
            assert view["state"] == "reserving"

        def restarted():
            nonlocal other
            restart(world)
            other.close()
            other = open_other()
            return coordinator()

        passes = 0
        while not all(balance_row(world, alice, r)["state"] == "settled" for r in jobs):
            summary = await restarted().reconcile(limit=1)
            passes += 1
            assert summary["examined"] == 1, summary         # the whole call's bound
            assert passes <= 4             # owned, shared, owned, shared
        r1 = balance_row(world, alice, "r-1")
        assert (r1["state"], r1["hold_id"] is not None) == ("dispatching", True)
        assert len(world.provider.executions) == 1           # never retried blindly
        assert store.db is not world.store.db                 # really restarted
        assert world.store.db.execute(
            "SELECT COUNT(*) FROM metered_reconcile_turn").fetchone()[0] == 2

        world.provider.emit_pending()
        passes = 0
        while balance_row(world, alice, "r-1")["state"] != "settled":
            await restarted().reconcile(limit=1)
            passes += 1
            assert passes <= 2
        r1 = balance_row(world, alice, "r-1")
        assert (r1["settlement_basis"], r1["charged_amount"], r1["auth_finalized"]) == (
            "usage_evidence", COST, 1)
        for request_id in jobs:
            row = balance_row(world, alice, request_id)
            assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
                "usage_evidence", 11, 1)
        assert count(other.db, "dispatches") == 2
        assert world.provider.executions == [r1["dispatch_id"]]
        assert ops(world, "capture") == 3 and ops(world, "void") == 0
        assert list_incidents(world.store, CORRECTOR) == []
        for check in (world.store.verify(), coordinator().verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        other.close()


# --------------------------------------------------------------------------
# One logical Gateway (one durable database) per inference service
# --------------------------------------------------------------------------


def owners(w) -> dict[str, str]:
    return {r["service_id"]: r["owner_id"] for r in w.store.db.execute(
        "SELECT service_id, owner_id FROM metered_service_owners")}


async def test_the_owning_database_is_kept_across_restarts(world):
    """The first coordinator claimed the service for the world's database.
    Restarting everything (the same database reopened, from any number of
    coordinators) is the same owner: nothing is reclaimed or changed, and
    the claim can be neither reassigned nor removed."""
    owner = world.adapter.recovery_owner()
    assert owner.startswith("gws_") and owners(world) == {SVC: owner}
    for _ in range(2):
        restart(world)
        BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                       services={SVC: world.adapter})
        assert world.adapter.recovery_owner() == owner
        assert owners(world) == {SVC: owner}
    for statement in ("UPDATE metered_service_owners SET owner_id = 'gws_x'",
                      "DELETE FROM metered_service_owners"):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.store.db) as conn:
                conn.execute(statement)
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(world.adapter.db) as conn:
            conn.execute("UPDATE inference_store_identity SET store_id = 'gws_x'")
    assert owners(world) == {SVC: owner}
    assert (await infer(world, world.alice, "r-1"))["charge"]["charged_amount"] == COST
    assert_consistent(world)


async def test_conflicting_registrations_are_refused_without_side_effects(world, tmp_path):
    """Refused at construction, writing nothing: a second database on the
    service; the same, registered together with an unclaimed service that
    sorts first (all or nothing: not even that claim is written); another
    kind of instance (without the ownership hook) under the owned id; and
    an instance that binds its dispatches but names no store."""
    assert_second_database_refused(world, tmp_path / "second.db")

    early = dataclasses.replace(QUOTE, quote_id="quote-early", service_id="synthetic-aaa")
    early_adapter = adapter_for(world.cfg, tmp_path / "early.db", provider=world.provider,
                                quote=early)
    try:
        assert_second_database_refused(world, tmp_path / "second.db",
                                       services={early.service_id: early_adapter})
        assert early.service_id not in owners(world)
    finally:
        early_adapter.close()

    other = SyntheticMeteringService(tmp_path / "other.db", service_id=SVC,
                                     quotes={QUOTE.quote_id: (ASSET, MAX, "svc-revenue")},
                                     catalog={})
    try:
        before = everything(world)
        with pytest.raises(ConfigError, match="another Gateway store"):
            BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                           services={SVC: other})
        assert everything(world) == before
    finally:
        other.close()

    class Unnamed:
        service_id = THIRD_SVC

        def binds_dispatch(self, d):
            return False

        async def dispatch(self, d):
            raise AssertionError("never dispatched")

        async def status(self, d):
            raise AssertionError("never asked")

    before = everything(world)
    with pytest.raises(ConfigError, match="names no durable store"):
        BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                       services={THIRD_SVC: Unnamed()})
    assert everything(world) == before and THIRD_SVC not in owners(world)

    # The owner is unaffected: its request runs once at its verified cost.
    assert (await infer(world, world.alice, "r-1"))["charge"]["charged_amount"] == COST
    assert_consistent(world)


async def test_concurrent_setups_claim_a_service_once(world, tmp_path):
    """Two Gateways with separate databases are set up for one new service
    at the same time, each through its own Balance connection. The claims
    serialize on Balance's write lock: exactly one coordinator exists, the
    other is refused, and the service belongs to the winner's database."""
    third_quote = await serve_service(world, THIRD_SVC, "quote-third", world.alice)
    start = threading.Barrier(2)
    results: dict[str, object] = {}

    def setup(name: str) -> None:
        store = BalanceStore(world.db_path)
        adapter = adapter_for(world.cfg, tmp_path / f"{name}.db", quote=third_quote)
        try:
            start.wait(timeout=10)
            try:
                BalanceMetered(store, world.cfg, authority=world.balance_auth,
                               services={THIRD_SVC: adapter})
                results[name] = adapter.recovery_owner()
            except ConfigError as exc:
                results[name] = exc
        finally:
            adapter.close()
            store.close()

    threads = [threading.Thread(target=setup, args=(name,)) for name in ("a", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert len(results) == 2
    won = [v for v in results.values() if isinstance(v, str)]
    lost = [v for v in results.values() if isinstance(v, ConfigError)]
    assert len(won) == 1 and len(lost) == 1
    assert "another Gateway store" in str(lost[0])
    assert owners(world)[THIRD_SVC] == won[0]
    assert count(world.store.db, "metered_requests") == 0


async def test_a_coordinator_built_before_the_claim_never_serves_the_service(world, tmp_path):
    """A coordinator of an earlier build (nothing checked or claimed at its
    start; every coordinator of this build claims its ids) exists while the
    service is unclaimed, with a metering store under its id. A Gateway
    database then claims the service and has a request held before its
    claim and one dispatched whose usage is delayed. The earlier
    coordinator records nothing new, and its reconcile and direct drives
    take no authority, place no hold, dispatch nothing and never poll its
    instance (whose "never received" would void the hold of work that
    ran). Registered now, that store is refused. The owner settles both
    once on verified usage."""
    alice = world.alice
    third_quote = await serve_service(world, THIRD_SVC, "quote-third", alice)
    impostor = SyntheticMeteringService(
        tmp_path / "impostor.db", service_id=THIRD_SVC,
        quotes={"quote-third": (ASSET, MAX, f"{THIRD_SVC}-revenue")},
        catalog={"job-1": ("succeeded", 11)})
    provider_t = make_provider()
    try:
        stale = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                               services={})
        stale.services = {THIRD_SVC: impostor}      # an earlier build: nothing checked
        assert THIRD_SVC not in owners(world)
        third, _, gateway_t = open_gateway(world, tmp_path / "third.db", third_quote,
                                           provider_t)
        try:
            assert owners(world)[THIRD_SVC] == third.recovery_owner()
            world.balance_auth.faults["metered_claim"] = ["down"]
            held = await infer(world, alice, "t-1", gateway=gateway_t)
            assert held["charge"]["state"] == "held"
            provider_t.telemetry = ["delayed"]
            running = await infer(world, alice, "t-2", gateway=gateway_t)
            assert (running["charge"]["state"], running["result"]["outcome"]) == (
                "dispatching", "succeeded")

            # (Its own recovery cursor moves as it reads: scheduling only.)
            before = everything(world, third, scheduling=False)
            payer = await stale.verify(alice.metered_token, IP)
            for _ in range(2):
                with pytest.raises(RpcError) as excinfo:
                    await stale.submit(payer, request_id="job-r-1", from_account_id="wallet-a",
                                       quote_id="quote-third", request_ref="job-1")
                assert excinfo.value.code == "service_unavailable"
                assert await stale.reconcile(limit=100) == {
                    "examined": 2, "resolved": 0, "unresolved": 2}
                for request_id in ("t-1", "t-2"):
                    await stale._drive(alice.account_id, request_id, recovery=True)
                assert everything(world, third, scheduling=False) == before
            assert count(impostor.db, "dispatches") == 0 and impostor.work_runs == []
            assert world.store.db.execute(
                "SELECT COUNT(*) FROM metered_requests WHERE request_id = 'job-r-1'"
            ).fetchone()[0] == 0
            # Built now, it is refused outright.
            with pytest.raises(ConfigError, match="another Gateway store"):
                BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                               services={THIRD_SVC: impostor})

            provider_t.emit_pending()
            assert await gateway_t.reconcile() == {"examined": 2, "resolved": 2, "unresolved": 0}
            for request_id in ("t-1", "t-2"):
                row = balance_row(world, alice, request_id)
                assert (row["state"], row["settlement_basis"], row["charged_amount"],
                        row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
                assert auth_row(world, alice, request_id)["charged_amount"] == COST
            assert len(provider_t.executions) == len(set(provider_t.executions)) == 2
            assert (ops(world, "capture"), ops(world, "void")) == (2, 0)
            assert list_incidents(world.store, CORRECTOR) == []
            for check in (world.store.verify(), world.metered.verify_metered()):
                assert check["ok"], check["problems"]
        finally:
            third.close()
    finally:
        impostor.close()


@pytest.mark.parametrize("pending", ["reserving", "held", "awaiting_usage"])
async def test_a_store_without_owner_records_is_never_adopted_by_another_database(
        world, tmp_path, pending):
    """A Balance store from a build without ownership records (simulated by
    removing the table; reopening creates it empty) holds an unresolved
    request of the world's database. Another database cannot establish
    ownership of that work: it is refused, writing nothing (no claim, no
    adoption, nothing driven). The original database then claims the
    service on restart and settles its request once."""
    alice = world.alice
    if pending == "awaiting_usage":
        world.provider.telemetry = ["delayed"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "dispatching"
    else:
        verb = "metered_reserve" if pending == "reserving" else "metered_claim"
        world.balance_auth.faults[verb] = ["down"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == pending
    owner = world.adapter.recovery_owner()
    close_world(world)
    raw = sqlite3.connect(world.db_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            conn.execute("DROP TRIGGER metered_service_owners_no_update")
            conn.execute("DROP TRIGGER metered_service_owners_no_delete")
            conn.execute("DROP TABLE metered_service_owners")
    finally:
        raw.close()
    world.store = BalanceStore(world.db_path)
    world.adapter = InferenceAdapter(
        world.gw_path, world.cfg, quote=world.quote, provider=world.provider,
        authority=world.gateway_auth, trusted_sources=frozenset({SOURCE}))
    assert owners(world) == {}

    second = adapter_for(world.cfg, tmp_path / "second.db", provider=world.provider)
    try:
        before = everything(world, second)
        for _ in range(2):
            with pytest.raises(ConfigError, match="owner decision"):
                BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                               services={SVC: second})
            assert everything(world, second) == before
        assert owners(world) == {}
    finally:
        second.close()

    close_world(world)
    open_world(world)                        # the original database claims it
    assert owners(world) == {SVC: owner}
    assert_second_database_refused(world, tmp_path / "second.db")
    world.provider.emit_pending()
    assert (await world.metered.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["settlement_basis"], row["charged_amount"],
            row["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
    assert world.provider.executions == [row["dispatch_id"]]
    assert ops(world, "capture") == 1
    assert_consistent(world)


async def test_coordinators_recovering_different_work_never_take_each_others_turn(
        world, tmp_path):
    """Two coordinators on one store share the inference Gateway (the same
    database, reopened) but not the rest: A also serves another service, B
    does not. The inference group's only record stays unresolved (delayed
    usage). Alternated with limit=1, every coordinator and the Gateway
    database recreated before every call, B's shared group finds only A's
    work, which it may not drive. If both shared one durable turn, each
    call of B would hand A the inference group again and A's other work
    would never run. Each has its own turn: A's work settles in bounded
    calls, once; the delayed request settles once later."""
    alice = world.alice
    await serve_service(world, OTHER_SVC, "quote-other", alice)
    other = SyntheticMeteringService(
        tmp_path / "other.db", service_id=OTHER_SVC,
        quotes={"quote-other": (ASSET, MAX, f"{OTHER_SVC}-revenue")},
        catalog={"job-1": ("succeeded", 11), "job-2": ("succeeded", 11)})
    try:
        def coordinator(name):
            services = {SVC: world.adapter}
            if name == "a":
                services[OTHER_SVC] = other
            return BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                  services=services)

        world.provider.telemetry = ["delayed"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "dispatching"
        payer = await coordinator("a").verify(alice.metered_token, IP)
        jobs = {"job-r-1": "job-1", "job-r-2": "job-2"}
        for request_id, ref in jobs.items():
            world.balance_auth.faults["metered_reserve"] = ["down"]
            view = await coordinator("a").submit(payer, request_id=request_id,
                                                 from_account_id="wallet-a",
                                                 quote_id="quote-other", request_ref=ref)
            assert view["state"] == "reserving"

        calls_of_a = 0
        while not all(balance_row(world, alice, r)["state"] == "settled" for r in jobs):
            for name in ("a", "b"):
                restart(world)
                summary = await coordinator(name).reconcile(limit=1)
                assert summary["examined"] == 1, (name, summary)   # the whole call's bound
            calls_of_a += 1
            assert calls_of_a <= 4         # owned, shared, owned, shared
        assert world.store.db.execute(
            "SELECT COUNT(*) FROM metered_reconcile_turn").fetchone()[0] == 3
        r1 = balance_row(world, alice, "r-1")
        assert (r1["state"], r1["hold_id"] is not None) == ("dispatching", True)
        assert len(world.provider.executions) == 1           # never retried blindly

        world.provider.emit_pending()
        restart(world)
        assert (await coordinator("b").reconcile(limit=1))["resolved"] == 1
        r1 = balance_row(world, alice, "r-1")
        assert (r1["settlement_basis"], r1["charged_amount"], r1["auth_finalized"]) == (
            "usage_evidence", COST, 1)
        for request_id in jobs:
            row = balance_row(world, alice, request_id)
            assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
                "usage_evidence", 11, 1)
        assert count(other.db, "dispatches") == 2 and len(set(other.work_runs)) == 2
        assert world.provider.executions == [r1["dispatch_id"]]
        assert ops(world, "capture") == 3 and ops(world, "void") == 0
        assert list_incidents(world.store, CORRECTOR) == []
        for check in (world.store.verify(), coordinator("a").verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        other.close()


async def test_another_configuration_never_moves_a_shared_cursor_onto_undrivable_work(
        world, tmp_path, monkeypatch):
    """Two coordinators share the inference Gateway (its database reopened);
    only A also serves another service. The inference request stays
    unresolved (delayed usage). Just before A's runnable record lies an
    unresolved record of a service NEITHER serves. Alternated with limit=1,
    everything recreated before every call: if both shared ONE shared-group
    cursor, A's shared turn would select the unserved record and B's would
    then select A's record (which B cannot drive), the cursor wrapping back
    to the unserved record for A, forever. A's service has its own
    cursor independent of the outside queue. It settles once. Every call
    drives at most `limit` records (counted at the driver itself); the
    unserved record is never reserved, held or claimed; the delayed request
    settles once later."""
    alice = world.alice
    await serve_service(world, OTHER_SVC, "quote-other", alice)
    await serve_service(world, THIRD_SVC, "quote-third", alice)
    other = SyntheticMeteringService(
        tmp_path / "other.db", service_id=OTHER_SVC,
        quotes={"quote-other": (ASSET, MAX, f"{OTHER_SVC}-revenue")},
        catalog={"job-1": ("succeeded", 11)})
    unserved = SyntheticMeteringService(
        tmp_path / "unserved.db", service_id=THIRD_SVC,
        quotes={"quote-third": (ASSET, MAX, f"{THIRD_SVC}-revenue")},
        catalog={"job-3": ("succeeded", 13)})
    drives: list[str] = []
    drive = BalanceMetered._drive

    async def counted(self, account_id, request_id, **kwargs):
        drives.append(request_id)
        return await drive(self, account_id, request_id, **kwargs)

    try:
        def coordinator(name):
            services = {SVC: world.adapter}
            if name == "a":
                services[OTHER_SVC] = other
            return BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                  services=services)

        world.provider.telemetry = ["delayed"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "dispatching"
        # Recorded while its service was served (the coordinator is gone).
        setup = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                               services={THIRD_SVC: unserved})
        payer = await setup.verify(alice.metered_token, IP)
        for who, request_id, quote_id, ref in (
                (setup, "job-a-unserved", "quote-third", "job-3"),
                (coordinator("a"), "job-b-own", "quote-other", "job-1")):
            world.balance_auth.faults["metered_reserve"] = ["down"]
            view = await who.submit(payer, request_id=request_id, from_account_id="wallet-a",
                                    quote_id=quote_id, request_ref=ref)
            assert view["state"] == "reserving"
        stranded = tuple(balance_row(world, alice, "job-a-unserved"))

        monkeypatch.setattr(BalanceMetered, "_drive", counted)
        calls_of_a = 0
        while balance_row(world, alice, "job-b-own")["state"] != "settled":
            for name in ("a", "b"):
                restart(world)
                drives.clear()
                summary = await coordinator(name).reconcile(limit=1)
                assert summary["examined"] == 1 and len(drives) == 1, (name, summary, drives)
            calls_of_a += 1
            assert calls_of_a <= 4     # owned, shared (unserved), owned, shared (own)
        # The registered service and the outside queue have independent
        # positions and round ends, even when both use the same Balance.
        cursors = world.store.db.execute(
            "SELECT owner_id, position, end_position, revision FROM metered_recovery_progress "
            "WHERE owner_id <> ?",(world.metered._queue(world.adapter),)).fetchall()
        assert {c["owner_id"] for c in cursors} == {
            world.metered._queue(other), "|other"}
        assert all(0 < c["position"] <= c["end_position"] and c["revision"] > 0
                   for c in cursors)
        own = balance_row(world, alice, "job-b-own")
        assert (own["settlement_basis"], own["charged_amount"], own["auth_finalized"]) == (
            "usage_evidence", 11, 1)
        assert other.work_runs == [own["dispatch_id"]]
        r1 = balance_row(world, alice, "r-1")
        assert (r1["state"], r1["hold_id"] is not None) == ("dispatching", True)
        assert len(world.provider.executions) == 1           # never retried blindly

        world.provider.emit_pending()
        restart(world)
        # The previous round's last record settled elsewhere. Either queue
        # can go first, but each must get one turn in two limit-one calls.
        drives.clear()
        reader = coordinator("b")
        for step in (1, 2):
            report = await reader.reconcile(limit=1)
            assert len(drives) == step
            done = int(drives[-1] == "r-1")
            assert report == {"examined": 1, "resolved": done, "unresolved": 1 - done}
        assert sorted(drives) == ["job-a-unserved", "r-1"]
        r1 = balance_row(world, alice, "r-1")
        assert (r1["settlement_basis"], r1["charged_amount"], r1["auth_finalized"]) == (
            "usage_evidence", COST, 1)
        assert world.provider.executions == [r1["dispatch_id"]]
        # The record of the unserved service: nothing reserved, held or claimed.
        assert tuple(balance_row(world, alice, "job-a-unserved")) == stranded
        assert auth_row(world, alice, "job-a-unserved") is None
        assert count(unserved.db, "dispatches") == 0 and unserved.work_runs == []
        assert ops(world, "capture") == 2 and ops(world, "void") == 0
        assert ops(world, "hold") == 2
        assert list_incidents(world.store, CORRECTOR) == []
        for check in (world.store.verify(), coordinator("a").verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        other.close()
        unserved.close()


class _PreOwnershipBuild(BalanceMetered):
    """A coordinator of a build before service ownership was recorded: it
    claims and checks nothing, at its start or at any use. Used only to
    build such a store's history (this build serves no unclaimed id)."""

    def _claim_owners(self) -> None:
        pass

    def _owner_of(self, service):
        return self._read_owner(service)

    def _registered(self, conn, service_id):
        return self.services.get(service_id)


def drop_owner_records(w) -> None:
    """Turn the (closed) Balance store into one from a build without
    ownership records; reopening creates the table empty."""
    raw = sqlite3.connect(w.db_path, isolation_level=None)
    try:
        with transaction(raw) as conn:
            conn.execute("DROP TRIGGER metered_service_owners_no_update")
            conn.execute("DROP TRIGGER metered_service_owners_no_delete")
            conn.execute("DROP TABLE metered_service_owners")
    finally:
        raw.close()


@pytest.mark.parametrize("history", ["dispatchers_recorded", "dispatchers_absent"])
async def test_an_upgraded_store_where_two_databases_served_one_service_is_refused(
        world, tmp_path, history):
    """Upgrade of an incompatible historical configuration: before service
    ownership was recorded, two Gateway databases served ONE service on one
    Balance store. Each has a request settled on its usage (whose later
    evidence only it can show), one held, and one dispatched awaiting
    usage; their dispatchers were recorded (as the previous build did) or
    not at all (as earlier builds did). Claiming the service for either
    database would leave the other's settled work, and its later evidence,
    without a verifiable path to review, and ambiguous history would go to
    whichever database starts first. Both are refused at start with an
    owner-action error, repeatedly across restarts, before anything is
    claimed, accepted or changed: records, holds, receipts, Auth's
    authorizations and both databases' evidence stay as they are; nothing
    is recovered in part, migrated or resent. Coordinators of an earlier
    build (nothing checked at their start) with either database take
    nothing either: no new work, no authority, no void, no dispatch."""
    alice, bob = world.alice, world.bob
    provider_b = make_provider()
    path_b = tmp_path / "second.db"
    close_world(world)
    drop_owner_records(world)
    ids = ("r-settled", "r-held", "r-run")

    def reopen(adapter_b=None):
        if adapter_b is not None:
            adapter_b.close()
        world.store.close()
        world.adapter.close()
        world.store = BalanceStore(world.db_path)
        world.adapter = InferenceAdapter(
            world.gw_path, world.cfg, quote=QUOTE, provider=world.provider,
            authority=world.gateway_auth, trusted_sources=frozenset({SOURCE}))
        world.provider.telemetry_sink = world.adapter.ingest_usage
        adapter_b = InferenceAdapter(path_b, world.cfg, quote=QUOTE, provider=provider_b,
                                     authority=world.gateway_auth,
                                     trusted_sources=frozenset({SOURCE}))
        provider_b.telemetry_sink = adapter_b.ingest_usage
        return adapter_b

    def gateway_for(metered, adapter):
        return InferenceGateway(world.cfg, metered=metered, adapter=adapter,
                                authority=world.gateway_auth)

    def preserved(adapter_b):
        """Everything durable, both databases' records and evidence, and
        what both providers saw (recovery scheduling excluded)."""
        return (everything(world, adapter_b, scheduling=False),
                *(_rows(a.db, t) for a in (world.adapter, adapter_b) for t in ADAPTER_TABLES),
                list(provider_b.received), list(provider_b.executions),
                list(world.provider.executions))

    async def receipt_of(who):
        reader = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                services={})
        return await reader.metered_receipt(ctx(world.cfg, Role.INFER), {
            "token": who.metered_token, "source_ip": IP, "request_id": "r-settled"})

    adapter_b = reopen()
    try:
        # The earlier build: no ownership record is written or checked, nor
        # did its store refuse a settlement under an id whose history no
        # store could claim (this build's guard; the next open installs it
        # again, before anything is served).
        with transaction(world.store.db) as conn:
            conn.execute("DROP TRIGGER metered_requests_settles_reviewable_unclaimed")
        legacy = {}
        for name, adapter in (("a", world.adapter), ("b", adapter_b)):
            metered = _PreOwnershipBuild(world.store, world.cfg, authority=world.balance_auth,
                                         services={SVC: adapter})
            legacy[name] = gateway_for(metered, adapter)
        for who, name, provider in ((alice, "a", world.provider), (bob, "b", provider_b)):
            done = await infer(world, who, "r-settled", gateway=legacy[name])
            assert done["charge"]["charged_amount"] == COST
            world.balance_auth.faults["metered_claim"] = ["down"]
            held = await infer(world, who, "r-held", gateway=legacy[name])
            assert held["charge"]["state"] == "held"
            provider.telemetry = ["delayed"]
            run = await infer(world, who, "r-run", gateway=legacy[name])
            assert (run["charge"]["state"], run["result"]["outcome"]) == (
                "dispatching", "succeeded")
        assert owners(world) == {}
        if history == "dispatchers_absent":
            drop_dispatch_owners(world)
        receipts = {who.account_id: await receipt_of(who) for who in (alice, bob)}

        world.provider.emit_pending()                 # usage now waits in each database
        provider_b.emit_pending()
        for attempt in range(2):
            adapter_b = reopen(adapter_b)             # a restart of everything
            before = preserved(adapter_b)
            if attempt == 0:
                initial = before
            assert before == initial
            for adapter in (world.adapter, adapter_b):
                with pytest.raises(ConfigError, match="owner decision"):
                    BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                   services={SVC: adapter})
            assert preserved(adapter_b) == before
            assert owners(world) == {}

            # Earlier-build coordinators with either database take nothing.
            for who, adapter in ((alice, world.adapter), (bob, adapter_b)):
                stale = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                       services={})
                stale.services = {SVC: adapter}       # an earlier build: nothing checked
                assert (await stale.reconcile())["resolved"] == 0
                for request_id in ids:
                    for payer in (alice, bob):
                        await stale._drive(payer.account_id, request_id, recovery=True)
                assert (await stale.review_evidence(stale._row(who.account_id, "r-settled")["dispatch_id"]))["examined"] == 0
                with pytest.raises(RpcError) as excinfo:
                    await stale.submit(await stale.verify(who.metered_token, IP),
                                       request_id="r-new", from_account_id=who.wallet,
                                       quote_id=QUOTE.quote_id, request_ref="job-1")
                assert excinfo.value.code == "service_unavailable"
            assert preserved(adapter_b) == before

        reader = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                services={})
        for who in (alice, bob):
            for request_id in ("r-held", "r-run"):
                r = reader._row(who.account_id, request_id)    # the reopened store
                assert world.store.db.execute(
                    "SELECT status FROM holds WHERE hold_id = ?", (r["hold_id"],)
                ).fetchone()["status"] == "open"
            receipt = await receipt_of(who)
            assert receipt == receipts[who.account_id]
            assert receipt["charged_amount"] == COST
        assert (ops(world, "capture"), ops(world, "void")) == (2, 0)
        assert len(world.provider.executions) == len(provider_b.executions) == 2
        assert list_incidents(world.store, CORRECTOR, state=None) == []
        for check in (world.store.verify(), reader.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        adapter_b.close()


async def _two_legacy_databases(world, tmp_path, *, claimed: bool = False):
    """A Balance store from a build without ownership records on which two
    Gateway databases served ONE service. Alice's work is the world's
    database's: one request dispatched with delayed usage (`r-run`) and one
    held (`r-held`) or, with `claimed`, claimed but not yet dispatched
    (`r-claimed`). Bob's is the second database's: one held request. All of
    it is unresolved; nothing has been reopened under this build yet.
    Returns the second database's adapter, its provider, and `reopen()`
    (a restart of Balance and both databases)."""
    alice, bob = world.alice, world.bob
    provider_b = make_provider()
    path_b = tmp_path / "second.db"
    close_world(world)
    drop_owner_records(world)
    state = SimpleNamespace(adapter_b=None, provider_b=provider_b)

    def reopen():
        if state.adapter_b is not None:
            state.adapter_b.close()
            world.store.close()
            world.adapter.close()
        world.store = BalanceStore(world.db_path)
        # Reads only (`balance_row`): no service registered, so it claims
        # and records nothing on the reopened store.
        world.metered = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                       services={})
        world.adapter = InferenceAdapter(
            world.gw_path, world.cfg, quote=QUOTE, provider=world.provider,
            authority=world.gateway_auth, trusted_sources=frozenset({SOURCE}))
        world.provider.telemetry_sink = world.adapter.ingest_usage
        state.adapter_b = InferenceAdapter(path_b, world.cfg, quote=QUOTE,
                                           provider=provider_b, authority=world.gateway_auth,
                                           trusted_sources=frozenset({SOURCE}))
        provider_b.telemetry_sink = state.adapter_b.ingest_usage

    state.reopen = reopen
    reopen()
    legacy = {}
    for name, adapter in (("a", world.adapter), ("b", state.adapter_b)):
        metered = _PreOwnershipBuild(world.store, world.cfg, authority=world.balance_auth,
                                     services={SVC: adapter})
        legacy[name] = (metered, InferenceGateway(world.cfg, metered=metered, adapter=adapter,
                                                  authority=world.gateway_auth))
    world.provider.telemetry = ["delayed"]
    run = await infer(world, alice, "r-run", gateway=legacy["a"][1])
    assert (run["charge"]["state"], run["result"]["outcome"]) == ("dispatching", "succeeded")
    if claimed:
        async def crash(row):
            raise SimulatedCrash()
        legacy["a"][0]._begin_dispatch = crash          # dies right after the claim
        with pytest.raises(SimulatedCrash):
            await infer(world, alice, "r-claimed", gateway=legacy["a"][1])
        assert balance_row(world, alice, "r-claimed")["state"] == "claimed"
    else:
        world.balance_auth.faults["metered_claim"] = ["down"]
        held = await infer(world, alice, "r-held", gateway=legacy["a"][1])
        assert held["charge"]["state"] == "held"
    world.balance_auth.faults["metered_claim"] = ["down"]
    held = await infer(world, bob, "r-held", gateway=legacy["b"][1])
    assert held["charge"]["state"] == "held"
    assert owners(world) == {}
    drop_dispatch_owners(world)        # the earlier build recorded none either
    reopen()
    return state


def drop_dispatch_owners(w) -> None:
    """Remove the dispatch owners written while building a legacy store
    with this build's coordinator, and the ownership baseline: an earlier
    build recorded neither. Reopening the store creates the owners table
    empty and the baseline after every record created so far."""
    with transaction(w.store.db) as conn:
        conn.execute("DROP TRIGGER metered_dispatch_owners_no_update")
        conn.execute("DROP TRIGGER metered_dispatch_owners_no_delete")
        conn.execute("DROP TABLE metered_dispatch_owners")
        conn.execute("DROP TRIGGER IF EXISTS metered_ownership_baseline_no_update")
        conn.execute("DROP TRIGGER IF EXISTS metered_ownership_baseline_no_delete")
        conn.execute("DROP TABLE IF EXISTS metered_ownership_baseline")


def dispatch_owner(w, who, request_id):
    """(recorded, owner) of a record's dispatch (`metered_dispatch_owners`)."""
    found = w.store.db.execute(
        "SELECT owner_id FROM metered_dispatch_owners WHERE account_id = ? "
        "AND request_id = ?", (who.account_id, request_id)).fetchone()
    return (False, None) if found is None else (True, found["owner_id"])


def _impostor(tmp_path) -> SyntheticMeteringService:
    """An empty metering store (its own durable identity, no request
    binding) under the inference service's id. Asked about a dispatch it
    never saw, it would tombstone it and answer
    `not_dispatched/never_received`."""
    return SyntheticMeteringService(tmp_path / "impostor.db", service_id=SVC,
                                    quotes={QUOTE.quote_id: (ASSET, MAX, "svc-revenue")},
                                    catalog={})


async def test_no_coordinator_serves_an_upgraded_service_with_unverifiable_history(
        world, tmp_path):
    """Upgraded store, two original databases each with unresolved work of
    one service (the world's database: a request dispatched by an earlier
    build that recorded no dispatcher, its usage now waiting there, and a
    held one; the second database: a held one). No store can be verified
    to own that history. The original database, the second one and a
    metering store without request binding (empty: asked about the
    dispatched request, it would answer "never received") are each refused
    with an owner-action error, repeatedly across restarts, writing
    nothing. On coordinators of an earlier build (nothing checked at their
    start), each of them records nothing new, and their reconcile, direct
    drives, review and replayed submissions take no authority, place or
    release no hold, dispatch nothing and ask nothing: the original
    database cannot dispatch its held request, and no store's "never
    received" can void the hold of the request that ran. Every hold and
    every piece of evidence is kept for an owner decision."""
    alice, bob = world.alice, world.bob
    legacy = await _two_legacy_databases(world, tmp_path)
    impostor = _impostor(tmp_path)
    world.provider.emit_pending()                   # r-run's usage waits in its database
    try:
        held = {(who.account_id, r): balance_row(world, who, r)["hold_id"]
                for who, r in ((alice, "r-run"), (alice, "r-held"), (bob, "r-held"))}
        initial = None
        for attempt in range(2):
            if attempt:
                legacy.reopen()                     # a restart of Balance and both databases
            adapter_b = legacy.adapter_b
            before = (everything(world, adapter_b, scheduling=False),
                      _rows(world.adapter.db, "usage_evidence"))
            initial = initial or before
            assert before == initial
            for store in (world.adapter, adapter_b, impostor):
                with pytest.raises(ConfigError, match="owner decision"):
                    BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                   services={SVC: store})
            for store in (world.adapter, adapter_b, impostor):
                stale = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                       services={})
                stale.services = {SVC: store}       # an earlier build: nothing checked
                await stale.reconcile(limit=100)
                for who, request_id in ((alice, "r-run"), (alice, "r-held"), (bob, "r-held")):
                    await stale._drive(who.account_id, request_id, recovery=True)
                assert stale._registered(world.store.db, SVC) is None
                with pytest.raises(RpcError) as missing:
                    await stale.review_evidence(stale._row(alice.account_id, "r-run")["dispatch_id"])
                assert missing.value.code == "not_found"
                with pytest.raises(RpcError) as excinfo:
                    await stale.submit(await stale.verify(alice.metered_token, IP),
                                       request_id="r-new", from_account_id=alice.wallet,
                                       quote_id=QUOTE.quote_id, request_ref="job-1")
                assert excinfo.value.code == "service_unavailable"
            assert (everything(world, adapter_b, scheduling=False),
                    _rows(world.adapter.db, "usage_evidence")) == initial
            assert owners(world) == {}

        for hold_id in held.values():
            assert world.store.db.execute(
                "SELECT status FROM holds WHERE hold_id = ?", (hold_id,)
            ).fetchone()["status"] == "open"
        run_d = balance_row(world, alice, "r-run")["dispatch_id"]
        assert world.provider.executions == [run_d]          # nothing else ran
        assert legacy.provider_b.executions == []
        assert world.adapter._row(run_d)["state"] != "not_dispatched"
        assert count(impostor.db, "dispatches") == 0 and impostor.work_runs == []
        assert (ops(world, "capture"), ops(world, "void")) == (0, 0)
        assert list_incidents(world.store, CORRECTOR, state=None) == []
        for check in (world.store.verify(), world.metered.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        impostor.close()
        legacy.adapter_b.close()


@pytest.mark.parametrize("step", ["poll", "dispatch"])
async def test_recovery_starting_during_another_coordinators_step_is_never_overridden(
        world, tmp_path, step):
    """A coordinator of an earlier build (nothing checked at its start) has
    a metering store (no request binding) under the id of the original
    database's work on the upgraded store, and drives that work while the
    original database tries to start (in another process: here, it would
    start between the step's own check and its effect). `poll`: the
    dispatched request, about which the store would answer "never
    received". `dispatch`: the claimed request. No store serves an id it
    does not own, so the step is never reached, before or after the start
    attempt: its instance is never asked and nothing is dispatched through
    it. The original database's start is refused (its history cannot be
    verified: an owner decision), writing nothing. The hold is kept."""
    alice = world.alice
    legacy = await _two_legacy_databases(world, tmp_path, claimed=(step == "dispatch"))
    impostor = _impostor(tmp_path)
    started = []
    refused = []

    def start_recovery():
        try:
            started.append(BalanceMetered(world.store, world.cfg,
                                          authority=world.balance_auth,
                                          services={SVC: world.adapter}))
        except ConfigError as exc:
            refused.append(exc)

    try:
        stale = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                               services={})
        stale.services = {SVC: impostor}            # an earlier build: nothing checked
        request_id = "r-run" if step == "poll" else "r-claimed"
        n_ops = count(world.store.db, "operations")
        if step == "poll":
            status = impostor.status

            async def answered_meanwhile(d):
                start_recovery()
                return await status(d)

            impostor.status = answered_meanwhile
        else:
            bound = stale._bound_dispatch

            def checked_meanwhile(row):
                start_recovery()
                return bound(row)

            stale._bound_dispatch = checked_meanwhile
        before = balance_row(world, alice, request_id)
        everything_before = everything(world, legacy.adapter_b, scheduling=False)
        await stale._drive(alice.account_id, request_id, recovery=True)
        assert started == refused == []                 # the step was never reached
        start_recovery()
        assert started == [] and len(refused) == 1      # refused: an owner decision
        assert "owner decision" in str(refused[0])
        await stale._drive(alice.account_id, request_id, recovery=True)
        await stale.reconcile()
        assert len(refused) == 1                        # nor reached afterwards
        assert everything(world, legacy.adapter_b, scheduling=False) == everything_before
        after = balance_row(world, alice, request_id)
        assert tuple(after) == tuple(before)            # hold kept, state kept
        assert world.store.db.execute(
            "SELECT status FROM holds WHERE hold_id = ?", (after["hold_id"],)
        ).fetchone()["status"] == "open"
        assert count(world.store.db, "operations") == n_ops
        assert impostor.work_runs == []
        assert count(impostor.db, "dispatches") == 0    # never asked, never dispatched to
        assert world.provider.executions == [balance_row(world, alice, "r-run")["dispatch_id"]]
        assert owners(world) == {}
        assert ops(world, "void") == 0
        assert list_incidents(world.store, CORRECTOR) == []
        for check in (world.store.verify(), world.metered.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        impostor.close()
        legacy.adapter_b.close()


@pytest.mark.parametrize("registration", ["at_start", "earlier_build"])
async def test_a_store_without_request_binding_never_takes_another_stores_work(
        world, tmp_path, registration):
    """Upgraded store, two original databases with unresolved work of one
    service (the world's database: a request dispatched by the earlier
    build, its usage delayed, and one claimed but not yet dispatched). A
    metering store that would RUN the claimed request, an empty one, and
    the original database itself are put under that id, repeatedly across
    restarts. `at_start`: each is refused at construction, writing nothing
    (no store can be verified to own that history: an owner decision).
    `earlier_build`: on coordinators of an earlier build (nothing checked
    at their start), their reconcile, direct drives and replayed
    submissions take no authority, hold, claim or dispatch nothing, and
    never ask their store (whose "never received" would void the hold of
    work that ran). The original database does not dispatch its claimed
    request either: nothing is assigned to whichever store starts first.
    Both holds are kept for an owner decision."""
    alice = world.alice
    legacy = await _two_legacy_databases(world, tmp_path, claimed=True)
    claimed = balance_row(world, alice, "r-claimed")
    run_d = balance_row(world, alice, "r-run")["dispatch_id"]
    runner = _runner(tmp_path, claimed["request_ref"])
    impostor = _impostor(tmp_path)
    stores = (runner, impostor)

    async def unproven_stores_take_nothing(match: str) -> None:
        stores = (runner, impostor, world.adapter)
        before = everything(world, legacy.adapter_b, scheduling=False)
        for store in stores:
            if registration == "at_start":
                with pytest.raises(ConfigError, match=match):
                    BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                   services={SVC: store})
                continue
            stale = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                   services={})
            stale.services = {SVC: store}            # an earlier build: nothing checked
            await stale.reconcile()
            for rid in ("r-run", "r-claimed"):
                await stale._drive(alice.account_id, rid, recovery=True)
            with pytest.raises(RpcError) as excinfo:
                await stale.submit(await stale.verify(alice.metered_token, IP),
                                   request_id="r-new", from_account_id=alice.wallet,
                                   quote_id=QUOTE.quote_id, request_ref="job-1")
            assert excinfo.value.code == "service_unavailable"
        assert everything(world, legacy.adapter_b, scheduling=False) == before
        for store in (runner, impostor):
            assert count(store.db, "dispatches") == 0 and store.work_runs == []

    try:
        world.provider.emit_pending()               # r-run's usage waits in its database
        for attempt in range(2):
            if attempt:
                legacy.reopen()                     # a restart of Balance and both databases
            await unproven_stores_take_nothing("owner decision")
        assert owners(world) == {}
        assert dispatch_owner(world, alice, "r-claimed") == (False, None)  # never dispatched
        assert dispatch_owner(world, alice, "r-run") == (False, None)      # earlier build
        assert tuple(balance_row(world, alice, "r-claimed")) == tuple(claimed)
        for rid in ("r-run", "r-claimed"):
            assert world.store.db.execute(
                "SELECT status FROM holds WHERE hold_id = ?",
                (balance_row(world, alice, rid)["hold_id"],)).fetchone()["status"] == "open"
        assert world.provider.executions == [run_d]          # nothing resent or newly sent
        for store in stores:
            assert count(store.db, "dispatches") == 0 and store.work_runs == []
        assert (ops(world, "capture"), ops(world, "void")) == (0, 0)
        assert list_incidents(world.store, CORRECTOR) == []
        for check in (world.store.verify(), world.metered.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        runner.close()
        impostor.close()
        legacy.adapter_b.close()


def _runner(tmp_path, ref: str) -> SyntheticMeteringService:
    """A metering store (its own durable identity, no request binding) under
    the inference service's id that RUNS `ref` if it is dispatched to it,
    its usage telemetry delayed (`report_usage`). Its store survives
    reopening."""
    return SyntheticMeteringService(tmp_path / "runner.db", service_id=SVC,
                                    quotes={QUOTE.quote_id: (ASSET, MAX, "svc-revenue")},
                                    catalog={ref: None})


#: The Balance guards an earlier build's store did not have (see
#: tests/test_balance_metered.py, EARLIER_BUILD_GUARDS): dropped to write the
#: history such a build left; the next writable open installs them again.
EARLIER_BUILD_GUARDS = (
    "metered_requests_dispatch_names_its_store",
    "metered_dispatch_owners_only_while_dispatching",
    "metered_requests_settles_attributed_dispatch",
    "metered_requests_settles_claimed_dispatch",
    "metered_requests_settles_reviewable_unclaimed",
)


def as_earlier_build(conn) -> None:
    for name in EARLIER_BUILD_GUARDS:
        conn.execute(f"DROP TRIGGER IF EXISTS {name}")


async def legacy_dispatch(w, who: Payer, request_id: str, store, *, recorded: bool) -> str:
    """What a coordinator of an earlier build did when it dispatched a
    claimed record: `claimed -> dispatching`, its dispatcher recorded as
    unknown (NULL, an instance that named no store: `recorded`) or not at
    all, then the dispatch to `store` (here it runs, its usage delayed).
    Returns the dispatch id."""
    row = balance_row(w, who, request_id)
    assert row["state"] == "claimed"
    with transaction(w.store.db) as conn:
        as_earlier_build(conn)
        conn.execute(
            "UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
            "WHERE account_id = ? AND request_id = ? AND state = 'claimed'",
            (utc_now(), who.account_id, request_id))
        if recorded:
            conn.execute(
                "INSERT INTO metered_dispatch_owners (account_id, request_id, dispatch_id, "
                "owner_id, created_at) VALUES (?, ?, ?, NULL, ?)",
                (who.account_id, request_id, row["dispatch_id"], utc_now()))
    answer = await store.dispatch(dict(w.metered._dispatch(row)))
    assert answer["outcome"] == "running"
    return row["dispatch_id"]


@pytest.mark.parametrize("identity", ["absent", "unknown", "another"])
async def test_status_and_replay_never_ask_the_provider_without_balances_dispatcher(
        world, identity):
    """The world's database itself recorded a send for `r-claimed` (its
    reply lost, its outcome unknown), but Balance's record of the dispatch
    names no verifiable dispatcher: none (`absent`), an unknown one
    (`unknown`) or another store (`another`), as an earlier build left it.
    Balance refuses to poll it; status, replay and recovery from the
    Gateway apply the same decision before any provider recovery: the
    provider is never asked, so no result and no permanent "never
    received" is recorded, and the hold is kept for an owner decision,
    across restarts. A request dispatched with this database recorded
    recovers its lost reply through status as before."""
    alice = world.alice

    async def crash(row):
        raise SimulatedCrash()
    world.metered._begin_dispatch = crash                 # dies right after the claim
    with pytest.raises(SimulatedCrash):
        await infer(world, alice, "r-claimed")
    del world.metered._begin_dispatch
    world.provider.faults["complete"] = ["lost"]
    world.provider.faults["retrieve"] = ["down"]
    world.provider.telemetry = ["delayed"]
    row = balance_row(world, alice, "r-claimed")
    with transaction(world.store.db) as conn:              # as an earlier build wrote it
        as_earlier_build(conn)
        conn.execute(
            "UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
            "WHERE account_id = ? AND request_id = ? AND state = 'claimed'",
            (utc_now(), alice.account_id, "r-claimed"))
        if identity != "absent":
            conn.execute(
                "INSERT INTO metered_dispatch_owners (account_id, request_id, dispatch_id, "
                "owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
                (alice.account_id, "r-claimed", row["dispatch_id"],
                 None if identity == "unknown" else "gws_" + "0" * 32, utc_now()))
    d = row["dispatch_id"]
    answer = await world.adapter.dispatch(dict(world.metered._dispatch(row)))
    assert answer["outcome"] == "running"
    assert world.adapter._row(d)["state"] == "sending"
    assert world.provider.executions == [d]                # it ran; the reply was lost
    world.provider.faults["retrieve"] = []

    asked: list[str] = []
    retrieve = world.provider.retrieve

    async def counted(*args, **kwargs):
        asked.append("retrieve")
        return await retrieve(*args, **kwargs)
    world.provider.retrieve = counted
    pending = tuple(balance_row(world, alice, "r-claimed"))
    for _ in range(2):
        status = await world.gateway.status(ORIGIN, read_args(alice, "r-claimed"))
        assert (status["charge"]["state"], status["result"]) == ("dispatching", None)
        replay = await infer(world, alice, "r-claimed")
        assert (replay["charge"]["state"], replay["result"]) == ("dispatching", None)
        await world.gateway.reconcile()
        await world.metered.reconcile()
        assert asked == []
        assert world.adapter._row(d)["state"] == "sending"
        assert world.adapter.result(d) is None
        assert tuple(balance_row(world, alice, "r-claimed")) == pending
        restart(world)
        world.provider.retrieve = counted
    assert world.store.db.execute(
        "SELECT status FROM holds WHERE hold_id = ?", (row["hold_id"],)
    ).fetchone()["status"] == "open"
    assert (ops(world, "capture"), ops(world, "void")) == (0, 0)
    assert world.provider.executions == [d]                # nothing resent

    # Positive control: dispatched with this database recorded, a lost
    # reply is recovered by status, once.
    world.provider.faults["complete"] = ["lost"]
    world.provider.faults["retrieve"] = ["down"]
    world.provider.telemetry = []
    lost = await infer(world, alice, "r-own")
    assert lost["result"] is None
    assert world.provider.faults["retrieve"] == []
    asked.clear()
    status = await world.gateway.status(ORIGIN, read_args(alice, "r-own"))
    assert status["result"]["outcome"] == "succeeded"
    assert asked == ["retrieve"]


def _replace_refused(db, table: str, match: str | None = "cannot be replaced") -> None:
    """INSERT OR REPLACE of an existing row of `table` (same keys) is
    refused, whatever the connection's recursive-triggers setting, and the
    table is unchanged. (`match` None: the table has other insert guards
    that may refuse the copied row first; the replacement guard is then
    shown to be installed.)"""
    assert db.execute("SELECT 1 FROM sqlite_master WHERE type = 'trigger' AND name = ?",
                      (f"{table}_no_replace",)).fetchone() is not None, table
    before = _rows(db, table)
    assert before, table
    for recursive in ("OFF", "ON"):
        db.execute(f"PRAGMA recursive_triggers = {recursive}")
        with pytest.raises(sqlite3.DatabaseError, match=match):
            with transaction(db) as conn:
                conn.execute(f"INSERT OR REPLACE INTO {table} SELECT * FROM {table} LIMIT 1")
        assert _rows(db, table) == before, table
    db.execute("PRAGMA recursive_triggers = OFF")


async def test_identity_and_ownership_rows_cannot_be_replaced(world, tmp_path):
    """Immutability guards that are UPDATE and DELETE triggers do not fire
    on a REPLACE conflict resolution (with recursive triggers off, as our
    connections are). Every identity and ownership row (Balance's service
    and dispatch owners and records, a Gateway database's identity, service
    binding, requests, dispatches and send records, a metering store's
    identity) refuses a replacement, including one that only collides on
    the rowid with new keys; the owner is never reassigned."""
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    assert (await infer(world, alice, "r-1"))["charge"]["state"] == "dispatching"
    for table in ("metered_service_owners", "metered_dispatch_owners"):
        _replace_refused(world.store.db, table)
    _replace_refused(world.store.db, "metered_requests", match=None)
    for table in ("inference_store_identity", "inference_store_service", "inference_requests",
                  "inference_quote"):
        _replace_refused(world.adapter.db, table)
    for table in ("inference_dispatches", "inference_sends"):
        _replace_refused(world.adapter.db, table, match=None)
    # A dispatch replaced under a NEW rowid-free key set (its row copied with
    # the same dispatch id) is the guard's own refusal, not a state check:
    with pytest.raises(sqlite3.DatabaseError, match="cannot be replaced"):
        with transaction(world.adapter.db) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO inference_dispatches (dispatch_id, request_ref, "
                "dispatch_digest, state, reason, created_at, updated_at) "
                "SELECT dispatch_id, request_ref, dispatch_digest, 'accepted', NULL, "
                "created_at, updated_at FROM inference_dispatches LIMIT 1")
    runner = SyntheticMeteringService(tmp_path / "runner.db", service_id=OTHER_SVC,
                                      quotes={}, catalog={})
    try:
        _replace_refused(runner.db, "metering_store_identity")
    finally:
        runner.close()

    # A rowid collision with new keys would delete the row it collides with.
    owner_rowid = world.store.db.execute(
        "SELECT rowid FROM metered_service_owners WHERE service_id = ?", (SVC,)).fetchone()[0]
    before = everything(world)
    with pytest.raises(sqlite3.DatabaseError, match="cannot be replaced"):
        with transaction(world.store.db) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO metered_service_owners (rowid, service_id, owner_id, "
                "created_at) VALUES (?, ?, ?, ?)",
                (owner_rowid, THIRD_SVC, "gws_" + "1" * 32, utc_now()))
    # The Gateway database's binding replaced by another service's.
    with pytest.raises(sqlite3.DatabaseError, match="cannot be replaced"):
        with transaction(world.adapter.db) as conn:
            conn.execute(
                "INSERT OR REPLACE INTO inference_store_service (singleton, service_id, "
                "created_at) VALUES (1, ?, ?)", (OTHER_SVC, utc_now()))
    assert bound_service(world.gw_path) == [SVC]
    assert everything(world) == before
    assert owners(world) == {SVC: world.adapter.recovery_owner()}
    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] == 1
    assert balance_row(world, alice, "r-1")["charged_amount"] == COST
    assert_consistent(world)


async def test_an_unattributed_historical_dispatch_keeps_its_indicator_and_gets_no_dispatcher(
        world):
    """An earlier build left `r-claimed` dispatching without any
    dispatcher. The database keeps that fact: its unattributed indicator
    can be neither deleted nor replaced, and no dispatcher can be added to
    it afterwards, not even one naming the service's owning store (a
    dispatcher is recorded only with the claimed -> dispatching transition),
    before and after restarts. Recovery, review and replays never settle
    it; its hold stays open for an owner decision."""
    alice = world.alice

    async def crash(row):
        raise SimulatedCrash()
    world.metered._begin_dispatch = crash
    with pytest.raises(SimulatedCrash):
        await infer(world, alice, "r-claimed")
    del world.metered._begin_dispatch
    row = balance_row(world, alice, "r-claimed")
    with transaction(world.store.db) as conn:              # as an earlier build wrote it
        as_earlier_build(conn)
        conn.execute(
            "UPDATE metered_requests SET state = 'dispatching', updated_at = ? "
            "WHERE account_id = ? AND request_id = ? AND state = 'claimed'",
            (utc_now(), alice.account_id, "r-claimed"))
    indicator = "SELECT * FROM metered_unattributed_dispatches WHERE request_id = 'r-claimed'"
    marked = [tuple(r) for r in world.store.db.execute(indicator)]
    assert len(marked) == 1
    owner = world.adapter.recovery_owner()
    for attempt in range(2):
        restart(world)                                     # guards installed again
        before = everything(world)
        refused = (
            ("DELETE FROM metered_unattributed_dispatches WHERE request_id = 'r-claimed'", (),
             "kept while it is unattributed"),
            ("INSERT INTO metered_dispatch_owners (account_id, request_id, dispatch_id, "
             "owner_id, created_at) VALUES (?, ?, ?, ?, ?)",
             (alice.account_id, "r-claimed", row["dispatch_id"], owner, utc_now()),
             "dispatcher|dispatching"),
            ("UPDATE metered_requests SET dispatched_to = ? WHERE request_id = 'r-claimed'",
             (owner,), "dispatcher|dispatching"),
        )
        for statement, params, message in refused:
            with pytest.raises(sqlite3.DatabaseError, match=message):
                with transaction(world.store.db) as conn:
                    conn.execute(statement, params)
        with transaction(world.store.db) as conn:          # replaced: no effect at all
            conn.execute("INSERT OR REPLACE INTO metered_unattributed_dispatches "
                         "SELECT * FROM metered_unattributed_dispatches")
        assert [tuple(r) for r in world.store.db.execute(indicator)] == marked
        assert everything(world) == before
        await world.gateway.reconcile()
        await world.metered.reconcile()
        with pytest.raises(RpcError) as missing:
            await world.metered.review_evidence(row["dispatch_id"])
        assert missing.value.code == "not_found"
        assert balance_row(world, alice, "r-claimed")["state"] == "dispatching"
    assert world.store.db.execute(
        "SELECT status FROM holds WHERE hold_id = ?", (row["hold_id"],)
    ).fetchone()["status"] == "open"
    assert (ops(world, "capture"), ops(world, "void")) == (0, 0)
    assert world.provider.received == []


@pytest.mark.parametrize("identity", ["unknown", "absent"])
async def test_a_dispatch_without_a_verifiable_dispatcher_stays_held_for_an_owner_decision(
        world, tmp_path, identity):
    """The world's database owns the service and binds the request
    `r-claimed`. An earlier build dispatched that request elsewhere, to a
    metering store under the same id, where it ran and its usage arrived.
    It recorded the dispatcher as unknown (`unknown`) or not at all
    (`absent`). Asked, the world's database would answer "never received"
    for its own bound request, but that only shows it never ran the
    request there. Its binding, its ownership of the id and the record's
    age establish nothing about who ran it. No instance is ever asked
    about it: not by Gateway recovery, Balance recovery, a direct drive, a
    replayed request or review, across restarts, and not by coordinators
    of an earlier build with the runner or an empty store under the id.
    Its hold is kept, and nothing is voided, captured, resent or invented.
    The database's other request, dispatched with its own store recorded,
    still settles once on its verified usage, and its evidence is
    reviewed."""
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    run = await infer(world, alice, "r-run")
    assert (run["charge"]["state"], run["result"]["outcome"]) == ("dispatching", "succeeded")

    async def crash(row):
        raise SimulatedCrash()
    world.metered._begin_dispatch = crash                 # dies right after the claim
    with pytest.raises(SimulatedCrash):
        await infer(world, alice, "r-claimed")
    del world.metered._begin_dispatch
    claimed = balance_row(world, alice, "r-claimed")
    assert claimed["state"] == "claimed"
    runner = _runner(tmp_path, claimed["request_ref"])
    impostor = _impostor(tmp_path)
    try:
        d = await legacy_dispatch(world, alice, "r-claimed", runner,
                                  recorded=(identity == "unknown"))
        assert runner.work_runs == [d]                       # it ran there, once
        assert dispatch_owner(world, alice, "r-claimed") == (
            (True, None) if identity == "unknown" else (False, None))
        run_d = balance_row(world, alice, "r-run")["dispatch_id"]
        assert dispatch_owner(world, alice, "r-run") == (True, world.adapter.recovery_owner())
        runner.report_usage(d, COST, "succeeded")

        restart(world)                       # the owner's restart: the same store, accepted
        for store in (runner, impostor):
            before = everything(world)
            with pytest.raises(ConfigError, match="another Gateway store"):
                BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                               services={SVC: store})
            assert everything(world) == before

        # The attributable request settles on its evidence.
        world.provider.emit_pending()
        assert await world.metered.reconcile() == {
            "examined": 2, "resolved": 1, "unresolved": 1}
        r = balance_row(world, alice, "r-run")
        assert (r["state"], r["settlement_basis"], r["charged_amount"],
                r["auth_finalized"]) == ("settled", "usage_evidence", COST, 1)
        pending = tuple(balance_row(world, alice, "r-claimed"))
        n_ops = count(world.store.db, "operations")

        for _ in range(2):
            restart(world)
            await world.gateway.reconcile()
            await world.metered.reconcile()
            await world.metered._drive(alice.account_id, "r-claimed", recovery=True)
            assert await world.metered.review_evidence(run_d) == {
                "examined": 1, "consistent": 1, "flagged": 0, "unavailable": 0,
                "blocked": 0}                                                     # r-run
            for store in (runner, impostor):
                stale = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                       services={})
                stale.services = {SVC: store}        # an earlier build: nothing checked
                await stale.reconcile()
                await stale._drive(alice.account_id, "r-claimed", recovery=True)
                assert (await stale.review_evidence(run_d))["examined"] == 0
            replay = await infer(world, alice, "r-claimed")
            assert (replay["charge"]["state"], replay["result"]) == ("dispatching", None)

        assert tuple(balance_row(world, alice, "r-claimed")) == pending
        assert world.store.db.execute(
            "SELECT status FROM holds WHERE hold_id = ?", (claimed["hold_id"],)
        ).fetchone()["status"] == "open"
        assert count(world.store.db, "operations") == n_ops
        assert world.adapter._row(d) is None                 # never asked, no tombstone
        assert runner._row(d)["state"] == "metered"          # its evidence, never asked for
        assert impostor._row(d) is None and count(impostor.db, "dispatches") == 0
        assert runner.work_runs == [d] and impostor.work_runs == []
        assert world.provider.executions == [run_d]          # nothing resent
        assert (ops(world, "capture"), ops(world, "void")) == (1, 0)
        assert bal(world, "wallet-a") == (10_000 - COST, MAX, 10_000 - COST - MAX)
        assert list_incidents(world.store, CORRECTOR) == []
        # A recorded dispatcher is never reassigned or removed.
        for statement in ("UPDATE metered_dispatch_owners SET owner_id = 'gws_x'",
                          "DELETE FROM metered_dispatch_owners"):
            with pytest.raises(sqlite3.DatabaseError):
                with transaction(world.store.db) as conn:
                    conn.execute(statement)
        assert_consistent(world)
    finally:
        runner.close()
        impostor.close()


async def test_the_owners_amendments_are_reviewed_once_after_restarts(world):
    """Same store, normal operation: a request settles on its verified
    usage. The owning database then receives a later statement for it.
    Reviewed after restarts, that evidence is recorded once as additional
    evidence, however often reviewed; the charge, receipt and ledger are
    unchanged and nothing runs again."""
    alice = world.alice
    answer = await infer(world, alice, "r-1")
    assert answer["charge"]["charged_amount"] == COST
    key = binding(world, alice, "r-1")["dispatch_id"]
    assert await world.metered.review_evidence(key) == {
        "examined": 1, "consistent": 1, "flagged": 0, "unavailable": 0, "blocked": 0}
    ledger = [tuple(r) for r in world.store.db.execute("SELECT * FROM operations")]
    receipt = await world.metered.metered_receipt(ctx(world.cfg, Role.INFER), {
        "token": alice.metered_token, "source_ip": IP, "request_id": "r-1"})
    later = world.provider.usage_record(key, input_tokens=3, output_tokens=6,
                                        outcome="succeeded", seq=2)
    got = world.adapter.ingest_usage(later)
    assert (got["status"], got["role"]) == ("accepted", "additional")

    for _ in range(2):
        restart(world)
        assert await world.metered.review_evidence(key) == {
            "examined": 1, "consistent": 0, "flagged": 1, "unavailable": 0, "blocked": 0}
    [incident] = list_incidents(world.store, CORRECTOR, state=None)
    assert (incident["kind"], incident["request_id"]) == ("additional_evidence", "r-1")
    assert [tuple(r) for r in world.store.db.execute("SELECT * FROM operations")] == ledger
    again = await world.metered.metered_receipt(ctx(world.cfg, Role.INFER), {
        "token": alice.metered_token, "source_ip": IP, "request_id": "r-1"})
    assert {**again, "under_review": False} == receipt
    assert balance_row(world, alice, "r-1")["charged_amount"] == COST
    assert len(world.provider.executions) == 1
    assert_consistent(world)


async def test_named_review_reports_outage_and_rechecks_registration_after_await(
        world, monkeypatch):
    """Distinguish a failed binding read from a block during the status call."""
    alice = world.alice
    ids = []
    for request_id in ("r-1", "r-2", "r-3"):
        assert (await infer(world, alice, request_id))["charge"]["charged_amount"] == COST
        ids.append(binding(world, alice, request_id)["dispatch_id"])

    def unreadable(d):
        raise sqlite3.OperationalError("synthetic: the Gateway database is unavailable")
    monkeypatch.setattr(world.adapter, "binds_dispatch", unreadable)
    for dispatch in ids[:2]:
        assert await world.metered.review_evidence(dispatch) == {
            "examined": 1, "consistent": 0, "flagged": 0, "unavailable": 1, "blocked": 0}
    monkeypatch.undo()
    clean = dict(examined=1, consistent=1, flagged=0, unavailable=0, blocked=0)
    for dispatch in ids:
        assert await world.metered.review_evidence(dispatch) == clean

    registered, status = world.metered._registered, world.adapter.status
    asked = []

    async def one_then_block(dispatch):
        answer = await status(dispatch)
        asked.append(dispatch["dispatch_id"])
        return answer

    def blocked_after_one(db, sid):
        return None if asked else registered(db, sid)

    monkeypatch.setattr(world.adapter, "status", one_then_block)
    monkeypatch.setattr(world.metered, "_registered", blocked_after_one)
    for dispatch in ids:
        assert await world.metered.review_evidence(dispatch) == {
            "examined": 0, "consistent": 0, "flagged": 0, "unavailable": 0, "blocked": 1}
    assert asked == ids[:1]
    monkeypatch.undo()
    for dispatch in ids:
        assert await world.metered.review_evidence(dispatch) == clean
    assert list_incidents(world.store, CORRECTOR) == []
    assert_consistent(world)


async def _settled_history(w, who, prefix: str, n: int, gateway=None) -> None:
    for i in range(n):
        answer = await infer(w, who, f"{prefix}-{i}", gateway=gateway)
        assert answer["charge"]["charged_amount"] == COST


async def test_gateway_recovery_review_and_status_work_is_bounded_on_both_databases(
        world, tmp_path):
    """One request awaits its usage. With ten times the settled history (of
    its own service, and of another service served by another Gateway
    database on the same Balance store), a `reconcile(limit=1)` of the
    Gateway and of Balance, a named evidence check and a status read
    do the same database work on the Balance database AND on the Gateway
    database: every read is an indexed seek, never a walk of settled
    records or of usage evidence."""
    alice = world.alice
    other = await serve_service(world, OTHER_SVC, "quote-other-svc", alice)
    provider_b = make_provider()
    second, _, gateway_b = open_gateway(world, tmp_path / "other.db", other, provider_b)
    try:
        world.provider.telemetry = ["delayed"]
        assert (await infer(world, alice, "r-wait"))["charge"]["state"] == "dispatching"
        measured: dict[str, list] = {}
        for size, grow in ((SMALL, SMALL), (LARGE, LARGE - SMALL)):
            await _settled_history(world, alice, f"h{size}", grow)
            await _settled_history(world, alice, f"o{size}", grow, gateway=gateway_b)
            dispatch = binding(world, alice, f"h{size}-0")["dispatch_id"]
            await world.metered.review_evidence(dispatch)
            calls = {
                "gateway_reconcile": lambda: world.gateway.reconcile(limit=1),
                "balance_reconcile": lambda: world.metered.reconcile(limit=1),
                "review": lambda: world.metered.review_evidence(dispatch),
                "status": lambda: world.gateway.status(ORIGIN, read_args(alice, "r-wait")),
            }
            for name, call in calls.items():
                with _Work(world.store.db) as balance_work, _Work(world.adapter.db) as gw_work:
                    await call()
                measured.setdefault(name, []).append((balance_work.steps, gw_work.steps))
        for name, ((small_b, small_g), (large_b, large_g)) in measured.items():
            assert _bounded(small_b, large_b), (name, measured[name])
            assert _bounded(small_g, large_g), (name, measured[name])
        assert balance_row(world, alice, "r-wait")["state"] == "dispatching"
    finally:
        second.close()


async def test_shared_recovery_never_walks_an_owning_stores_unresolved_backlog(
        world, tmp_path):
    """Balance's coordinator serves the Gateway database (an owning store,
    recovered by its own group) and recovers everything else in its shared
    group: here one request of another service whose database is gone
    (`x-1`, recorded before Auth's reservation completed). The Gateway's own
    UNRESOLVED backlog then grows tenfold (reservations Auth never
    completed). Each shared group's turn of `reconcile(limit=1)` does the
    same database work on both databases: it reads only the service ids it
    recovers, never the owning store's records, so with no other shared
    work it costs nothing more however large that backlog is. Each call
    still examines one record, the shared request is reached on every turn,
    and nothing is reserved, claimed or changed."""
    alice = world.alice
    other = await serve_service(world, OTHER_SVC, "quote-other-svc", alice)
    second, _, gateway_b = open_gateway(world, tmp_path / "other.db", other, make_provider())
    try:
        world.balance_auth.faults["metered_reserve"] = ["down"]
        answer = await infer(world, alice, "x-1", gateway=gateway_b)
        assert answer["charge"]["state"] == "reserving"
    finally:
        second.close()

    async def call() -> list[str]:
        """One `reconcile(limit=1)`; the Auth calls it made (an owned
        record's drive asks for its reservation, the shared one asks
        nothing: its service is not served here)."""
        before = len(world.balance_auth.calls)
        assert await world.metered.reconcile(limit=1) == {
            "examined": 1, "resolved": 0, "unresolved": 1}
        return world.balance_auth.calls[before:]

    async def after_an_owned_turn() -> None:
        for _ in range(3):
            if await call() == ["metered_reserve"]:
                return
        raise AssertionError("the owning store's group never took its turn")

    measured = []
    for size, grow in ((SMALL, SMALL), (LARGE, LARGE - SMALL)):
        for i in range(grow):
            await _reservation_interrupted(world, alice, f"b{size}-{i}")
        world.balance_auth.faults["metered_reserve"] = ["down"] * 10
        await after_an_owned_turn()
        assert await call() == []                         # the shared group's turn
        await after_an_owned_turn()
        with _Work(world.store.db) as balance_work, _Work(world.adapter.db) as gw_work:
            assert await call() == []                     # the shared group's turn
        measured.append((balance_work.steps, gw_work.steps))
    world.balance_auth.faults["metered_reserve"] = []
    (small_b, small_g), (large_b, large_g) = measured
    assert _bounded(small_b, large_b) and _bounded(small_g, large_g), measured
    # A walk of the owning store's backlog costs at least one step for each
    # of its added records; the shared group's seeks cost the same.
    assert large_b - small_b < LARGE - SMALL, measured
    assert balance_row(world, alice, "x-1")["state"] == "reserving"
    assert all(r["state"] == "reserving" for r in world.store.db.execute(
        "SELECT state FROM metered_requests WHERE service_id = ?", (SVC,)))
    assert world.provider.executions == []
    # `x-1` is bound in its own service's Gateway database, read directly
    # (its adapter stays closed: the service is still not served here).
    other_db = sqlite3.connect(tmp_path / "other.db")
    other_db.row_factory = sqlite3.Row
    try:
        assert_consistent(world, {OTHER_SVC: other_db})
    finally:
        other_db.close()


async def _lost_replies(w, who, prefix: str, n: int) -> None:
    """`n` requests that ran and settled on their usage, whose provider
    replies were lost and not yet retrieved: their sends stay outstanding
    (`sending`) in the Gateway database."""
    for i in range(n):
        w.provider.faults["complete"] = ["lost"]
        w.provider.faults["retrieve"] = ["down"]
        answer = await infer(w, who, f"{prefix}-{i}")
        assert (answer["charge"]["charged_amount"], answer["result"]) == (COST, None)
        assert dispatch_row(w, who, f"{prefix}-{i}")["state"] == "sending"


class _Rollback(Exception):
    pass


async def test_send_admission_is_bounded_as_lost_replies_accumulate(world):
    """Every send is admitted only if the sends whose outcome is unknown are
    outstanding with the same provider scope (checked in the send's own
    transaction and by the database's guard of the send record). As lost
    replies accumulate tenfold, that admission does the same database work
    on the Gateway database: one seek of an outstanding send, never a walk
    of all of them. A new request still runs and settles once, and a send
    record under another scope is still refused while they are
    outstanding."""
    alice = world.alice
    scope = world.provider.idempotency_scope
    ref, request_ref = "dsp_" + "7" * 40, "irf_" + "7" * 32

    def admit(provider_scope: str) -> int:
        """The database boundary alone: a send record for an accepted
        dispatch, in a transaction that is rolled back (nothing kept)."""
        now = utc_now()
        with pytest.raises(_Rollback):
            with transaction(world.adapter.db) as conn:
                _bind_request(conn, QUOTE, 77, key=ref, ref=request_ref)
                conn.execute(
                    "INSERT INTO inference_dispatches (dispatch_id, dispatch_digest, "
                    "request_ref, state, reason, created_at, updated_at) "
                    "VALUES (?, 'x', ?, 'accepted', NULL, ?, ?)", (ref, request_ref, now, now))
                with _Work(world.adapter.db) as work:
                    conn.execute(
                        "INSERT INTO inference_sends (dispatch_id, provider_id, "
                        "provider_scope, created_at) VALUES (?, ?, ?, ?)",
                        (ref, PROVIDER, provider_scope, now))
                raise _Rollback
        return work.steps

    measured = []
    for size, grow in ((SMALL, SMALL), (LARGE, LARGE - SMALL)):
        await _lost_replies(world, alice, f"lost{size}", grow)
        assert count(world.adapter.db, "inference_sends") == size + len(measured)
        with _Work(world.adapter.db) as probe:
            answer = await infer(world, alice, f"probe-{size}")
        assert (answer["charge"]["charged_amount"], answer["result"]["outcome"]) == (
            COST, "succeeded")
        # The send's own check (`_send_once`): the outstanding sends' scope.
        with _Work(world.adapter.db) as lookup:
            assert InferenceAdapter._outstanding_scope_in(world.adapter.db) == (
                PROVIDER, scope)
        measured.append((probe.steps, admit(scope), lookup.steps))
    (small_probe, small_admit, small_lookup), (large_probe, large_admit, large_lookup) = (
        measured)
    assert _bounded(small_probe, large_probe), measured
    assert _bounded(small_admit, large_admit), measured
    # A walk of the outstanding sends costs at least one step for each
    # added one; a seek of one of them costs the same.
    assert large_admit - small_admit < LARGE - SMALL, measured
    assert large_lookup - small_lookup < LARGE - SMALL, measured
    assert world.adapter.db.execute(
        "SELECT COUNT(*) FROM inference_dispatches WHERE state = 'sending'"
    ).fetchone()[0] == LARGE

    # The rule is kept: another scope is refused while they are outstanding.
    with pytest.raises(sqlite3.DatabaseError, match="another provider scope"):
        admit(make_provider().idempotency_scope)
    assert world.adapter.db.execute(
        "SELECT 1 FROM inference_dispatches WHERE dispatch_id = ?", (ref,)).fetchone() is None
    assert len(world.provider.executions) == LARGE + 2
    assert_consistent(world)


@pytest.mark.parametrize("restarts", [False, True])
async def test_owned_recovery_revisits_a_waiting_dispatch_despite_sustained_arrivals(
        world, restarts):
    """limit=1. A dispatch awaits its usage and is read (unresolved). Its
    usage then arrives, while a new interrupted request is added before
    every later pass. Recovery reads in rotations with a fixed end, so the
    waiting dispatch is revisited in the next rotation and settles at
    once; it is never left behind a cursor that keeps moving forward to
    the newest record (with or without restarts between passes)."""
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    assert (await infer(world, alice, "r-wait"))["charge"]["state"] == "dispatching"
    assert await world.gateway.reconcile(limit=1) == {
        "examined": 1, "resolved": 0, "unresolved": 1}
    world.provider.emit_pending()                       # its usage arrives
    for i in range(6):
        await _reservation_interrupted(world, alice, f"n-{i}")
        if restarts:
            restart(world)
        summary = await world.gateway.reconcile(limit=1)
        assert summary["examined"] == 1
        if balance_row(world, alice, "r-wait")["state"] == "settled":
            break
    assert i <= 1, i                                    # the next rotation, not never
    row = balance_row(world, alice, "r-wait")
    assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
        "usage_evidence", COST, 1)
    # Every arrival is still reached, each once per rotation.
    await world.gateway.reconcile()
    assert all(balance_row(world, alice, f"n-{j}")["state"] == "settled"
               for j in range(i + 1))
    assert_consistent(world)


async def test_a_metering_store_claims_its_service_id_like_a_gateway_database(
        world, tmp_path):
    """The rule is the same for every kind of store. A metering store (no
    request binding) registered first claims an unclaimed service id for
    its durable store; a Gateway database for that service is then
    refused, writing nothing. The metering store reopened after a restart
    is the same owner: it runs new work, durably recorded as the dispatch's
    store, and settles it once."""
    alice = world.alice
    third_quote = await serve_service(world, THIRD_SVC, "quote-third", alice)
    path = tmp_path / "meter.db"

    def open_meter() -> SyntheticMeteringService:
        return SyntheticMeteringService(
            path, service_id=THIRD_SVC,
            quotes={"quote-third": (ASSET, MAX, f"{THIRD_SVC}-revenue")},
            catalog={"job-1": ("succeeded", 11)})

    meter = open_meter()
    try:
        BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                       services={THIRD_SVC: meter})
        owner = meter.recovery_owner()
        assert owner.startswith("mts_") and owners(world)[THIRD_SVC] == owner
        assert_second_database_refused(world, tmp_path / "third.db", quote=third_quote)

        meter.close()
        meter = open_meter()                         # restart: the same store
        assert meter.recovery_owner() == owner
        metered = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                 services={THIRD_SVC: meter})
        payer = await metered.verify(alice.metered_token, IP)
        view = await metered.submit(payer, request_id="job-r-1", from_account_id="wallet-a",
                                    quote_id="quote-third", request_ref="job-1")
        assert (view["state"], view["charged_amount"]) == ("settled", 11)
        assert dispatch_owner(world, alice, "job-r-1") == (True, owner)
        assert meter.work_runs == [balance_row(world, alice, "job-r-1")["dispatch_id"]]
        assert owners(world)[THIRD_SVC] == owner
        assert (ops(world, "capture"), ops(world, "void")) == (1, 0)
        for check in (world.store.verify(), metered.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        meter.close()


@pytest.mark.parametrize("failure", ["auth_unavailable", "unauthorized"])
@pytest.mark.parametrize("record", ["foreign", "own"])
async def test_a_receipt_refusal_is_shown_only_for_a_record_verified_as_the_bindings(
        world, record, failure):
    """Balance refuses the receipt (not yet settled) of the record under the
    caller's (account, request id). That refusal is shown only once the
    record is established, by a status read, to be this binding's. If the
    status read fails (Auth unavailable, or the token no longer valid), the
    read's own failure is returned: a foreign record's settlement state is
    never revealed, not even as the failure's context."""
    alice = world.alice
    if record == "foreign":
        await world.metered.metered_submit(ctx(world.cfg, Role.INFER), {
            "token": alice.metered_token, "source_ip": IP, "request_id": "r-1",
            "from_account_id": alice.wallet, "quote_id": QUOTE.quote_id,
            "request_ref": "irf_" + "f" * 32,
        })
        assert (await infer_error(world, alice, "r-1")).code == "conflict"
        verified = "conflict"
    else:
        await _reservation_interrupted(world, alice, "r-1")
        verified = "not_settled"
    with pytest.raises(RpcError) as excinfo:
        await world.gateway.receipt(ORIGIN, read_args(alice, "r-1"))
    assert excinfo.value.code == verified
    if record == "foreign":
        # Verified (by a successful status read) as NOT this binding's: the
        # conflict never carries the foreign record's refusal either.
        assert "not_settled" not in _chain_codes(excinfo.value)

    original = world.balance_auth.introspect
    seen: list[str] = []

    async def second_check_fails(token, **kwargs):
        seen.append(kwargs["capability"])
        if len(seen) == 2:
            return Introspection(valid=False, reason=(
                "auth_unavailable" if failure == "auth_unavailable" else "revoked"))
        return await original(token, **kwargs)
    world.balance_auth.introspect = second_check_fails
    try:
        with pytest.raises(RpcError) as excinfo:
            await world.gateway.receipt(ORIGIN, read_args(alice, "r-1"))
    finally:
        del world.balance_auth.introspect
    assert len(seen) == 2              # the receipt read, then the failed status read
    assert excinfo.value.code == failure
    # Not even reachable as the failure's (suppressed) implicit context.
    assert excinfo.value.__cause__ is None and excinfo.value.__context__ is None
    assert "not_settled" not in _chain_codes(excinfo.value)
    assert "not_settled" not in repr(excinfo.value)
    assert world.provider.received == []


def _chain_codes(exc: BaseException) -> list:
    """The codes of `exc` and of every exception it chains to (explicit
    cause or implicit context), as an in-process caller could read them."""
    codes, seen = [], set()
    while exc is not None and id(exc) not in seen:
        seen.add(id(exc))
        codes.append(getattr(exc, "code", None))
        exc = exc.__cause__ or exc.__context__
    return codes


async def test_a_cancelled_concurrent_provider_call_never_lets_a_key_be_tombstoned():
    """Two calls for the same key are paused before execution and one is
    cancelled. The other is still active: `retrieve` must answer `running`
    (not tombstone the key as never received), and the surviving call
    executes once. A key excluded while a call is paused is never run."""
    provider = make_provider()
    request = {"model": MODEL, "input": PROMPT, "max_output_tokens": 8}
    key = "dsp_" + "6" * 40
    (reached_1, _), (reached_2, release_2) = provider.gate(), provider.gate()
    first = asyncio.create_task(provider.complete(key, request))
    second = asyncio.create_task(provider.complete(key, request))
    await reached_1.wait()
    await reached_2.wait()
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    assert await provider.retrieve(key) == {"state": "running"}
    assert provider._tombstones == set()
    release_2.set()
    response = await second
    assert response["key"] == key and response["outcome"] == "succeeded"
    assert provider.executions == [key]
    assert (await provider.retrieve(key))["state"] == "completed"

    # Exclusion is rechecked after the pause.
    other = "dsp_" + "7" * 40
    reached, release = provider.gate()
    paused = asyncio.create_task(provider.complete(other, request))
    await reached.wait()
    provider._tombstones.add(other)
    release.set()
    assert await paused == {"key": other, "refused": "never_received"}
    assert other not in provider.executions and other not in provider._in_progress


@pytest.mark.parametrize("field,value", [
    ("model_id", "synthetic-model-2"),
    ("price_version", "synthetic-price-v0"),
    ("input_rate", IN_RATE + 1),
    ("output_rate", OUT_RATE + 1),
    ("telemetry_source", "other-telemetry"),
    ("provider_id", "synthetic-provider-2"),
])
async def test_a_provider_reconfigured_while_a_sent_request_waits_runs_it_as_received(
        world, field, value):
    """The adapter checks the provider immediately before the send, but the
    provider may pause before executing, and its object is mutable. A
    reconfiguration during that pause must not make it execute another model
    or price, report from another source, or answer as another provider: the
    response and usage would be rejected and the hold left pending. The
    request runs exactly as received and settles on its verified cost; the
    new configuration only governs later requests (refused before anything
    is reserved, claimed or sent)."""
    alice, provider = world.alice, world.provider
    original = getattr(provider, field)
    reached, release = provider.gate()
    running = asyncio.create_task(infer(world, alice, "r-1"))
    await reached.wait()
    key = binding(world, alice, "r-1")["dispatch_id"]
    assert world.adapter._row(key)["state"] == "sending"
    setattr(provider, field, value)
    release.set()
    answer = await running
    view = answer["charge"]
    assert (view["state"], view["settlement_basis"], view["actual_cost"],
            view["charged_amount"], answer["result"]["outcome"]) == (
        "settled", "usage_evidence", COST, COST, "succeeded")
    assert (provider._responses[key]["provider"], provider._responses[key]["model"]) == (
        PROVIDER, MODEL)
    assert world.adapter.rejections() == []
    assert list_incidents(world.store, CORRECTOR) == []
    assert provider.executions == [key]

    # Later requests: the new configuration is checked before Balance records,
    # reserves or claims anything, and nothing is sent.
    error = await infer_error(world, alice, "r-2")
    assert (error.code, error.detail) == ("service_unavailable", "provider_mismatch")
    assert balance_row(world, alice, "r-2") is None and auth_row(world, alice, "r-2") is None
    assert provider.executions == [key] and len(provider.received) == 1
    setattr(provider, field, original)
    assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
    assert_consistent(world)


async def test_the_provider_never_runs_a_model_it_does_not_execute():
    """A request for another model than the one the provider executes at
    receipt is refused and its key tombstoned: never run, never priced. A
    call for a key that another call is still running is refused without
    excluding the key."""
    provider = make_provider()
    request = {"model": "synthetic-model-2", "input": PROMPT, "max_output_tokens": 8}
    key = "dsp_" + "8" * 40
    refused = {"key": key, "refused": "never_received"}
    assert await provider.complete(key, request) == refused
    assert provider.executions == [] and key in provider._tombstones
    assert await provider.retrieve(key) == {"state": "not_received"}
    assert await provider.complete(key, {**request, "model": MODEL}) == refused   # permanent
    assert provider.executions == []

    other = "dsp_" + "9" * 40
    reached, release = provider.gate()
    running = asyncio.create_task(provider.complete(other, {**request, "model": MODEL}))
    await reached.wait()
    with pytest.raises(RpcError):
        await provider.complete(other, request)
    assert other not in provider._tombstones
    assert await provider.retrieve(other) == {"state": "running"}
    release.set()
    assert (await running)["outcome"] == "succeeded"
    assert provider.executions == [other]


# --------------------------------------------------------------------------
# Usage evidence
# --------------------------------------------------------------------------


@pytest.mark.parametrize("plan,outcome,cost", [
    ("free", "succeeded", 0),
    ("failed_zero", "failed", 0),
    ("failed_cost", "failed", 3 * IN_RATE),      # failed work that consumed input
    ("overrun", "succeeded", OVER),              # the provider ignored the limit
])
async def test_the_charge_follows_verified_usage(world, plan, outcome, cost):
    world.provider.plans = [plan]
    answer = await infer(world, world.alice, "r-1")
    view, result = answer["charge"], answer["result"]
    charged = min(cost, MAX)
    assert (view["state"], view["action_outcome"], view["actual_cost"],
            view["charged_amount"], view["released_amount"], view["uncharged_cost"]) == (
        "settled", outcome, cost, charged, MAX - charged, cost - charged)
    assert result["outcome"] == outcome
    assert (result["output"] is None) == (outcome == "failed")
    assert bal(world, "wallet-a") == (10_000 - charged, 0, 10_000 - charged)
    if cost == 0:
        assert (ops(world, "capture"), ops(world, "void")) == (0, 1)
    else:
        assert (ops(world, "capture"), ops(world, "void")) == (1, 0)
    if plan == "overrun":
        # Charged exactly the authorized maximum; the rest is a system-side
        # incident, never agent debt; the service is gated.
        [inc] = list_incidents(world.store, CORRECTOR)
        assert (inc["kind"], inc["actual_cost"], inc["charged_amount"],
                inc["unfunded_amount"]) == ("overrun", OVER, MAX, OVER - MAX)
        assert not gate_open(world.store, SVC)
        assert (await infer_error(world, world.alice, "r-2")).code == "service_gated"
    else:
        assert list_incidents(world.store, CORRECTOR) == []
    assert len(world.provider.executions) == 1
    assert_consistent(world)


async def test_usage_beyond_the_token_limits_within_the_maximum_is_charged_in_full(
        world, tmp_path):
    """The overrun threshold is monetary. The same over-limit usage that is
    an overrun under a maximum of 400 (see above) settles in full, with no
    incident and no gate, under a maximum of 1,000."""
    alice = world.alice
    roomy = dataclasses.replace(QUOTE, quote_id="quote-roomy", max_cost=1_000)
    define_quote(world.store, ADMIN, roomy.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=roomy.max_cost, beneficiary_account_id="svc-revenue")
    adapter, metered, gateway = reopen_gateway(world, roomy)
    world.provider.plans = ["overrun"]
    view = (await infer(world, alice, "r-1", gateway=gateway))["charge"]
    assert (view["state"], view["max_amount"], view["actual_cost"], view["charged_amount"],
            view["released_amount"], view["uncharged_cost"], view["under_review"]) == (
        "settled", 1_000, OVER, OVER, 1_000 - OVER, 0, False)
    [final] = adapter.evidence(adapter.binding(alice.account_id, "r-1")["dispatch_id"])
    assert final["output_tokens"] > MAX_OUT                   # beyond the token limit
    assert list_incidents(world.store, CORRECTOR) == []
    assert gate_open(world.store, SVC)
    assert bal(world, "wallet-a") == (10_000 - OVER, 0, 10_000 - OVER)
    assert bal(world, "svc-revenue")[0] == OVER
    for check in (world.store.verify(), metered.verify_metered()):
        assert check["ok"], check["problems"]


async def test_delayed_and_out_of_order_usage_settles_on_the_completion_statement(world):
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    answer = await infer(world, alice, "r-1")
    assert answer["charge"]["state"] == "dispatching"     # cost unknown: hold kept
    for _ in range(2):
        assert (await world.gateway.reconcile())["unresolved"] == 1
    assert bal(world, "wallet-a") == (10_000, MAX, 10_000 - MAX)
    key = binding(world, alice, "r-1")["dispatch_id"]
    later = world.provider.usage_record(key, input_tokens=3, output_tokens=6,
                                        outcome="succeeded", seq=2)
    got = world.adapter.ingest_usage(later)            # arrives first
    assert (got["status"], got["role"]) == ("accepted", "additional")
    assert (await world.gateway.reconcile())["unresolved"] == 1   # still no completion
    world.provider.emit_pending()                       # the completion statement
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["actual_cost"], row["charged_amount"]) == ("settled", COST, COST)
    # The later statement is kept for review, never charged.
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR)] == [
        "additional_evidence"]
    assert ops(world, "capture") == 1
    assert len(world.provider.executions) == 1
    assert_consistent(world)


@pytest.mark.parametrize("order", ["amendment_first", "completion_first"])
async def test_an_amendment_reusing_the_completion_reference_never_prevents_settlement(
        world, order):
    """A later statement that reuses the completion statement's reference
    never stops the completion from settling, in either arrival order. The
    amendment is kept and flagged the same way, never charged. The
    acknowledged completion is not redelivered, so a misclassified one
    would leave the hold open for good."""
    alice = world.alice
    if order == "amendment_first":
        world.provider.telemetry = ["delayed"]
    answer = await infer(world, alice, "r-1")
    key = binding(world, alice, "r-1")["dispatch_id"]
    completion_ref = f"stmt-{key[4:20]}-1"
    later = world.provider.usage_record(key, input_tokens=3, output_tokens=6,
                                        outcome="succeeded", seq=2,
                                        statement_ref=completion_ref)
    if order == "amendment_first":
        assert answer["charge"]["state"] == "dispatching"
        got = world.adapter.ingest_usage(later)
        assert (got["status"], got["role"]) == ("accepted", "additional")
        assert (await world.gateway.reconcile())["unresolved"] == 1   # hold kept
        assert bal(world, "wallet-a") == (10_000, MAX, 10_000 - MAX)
        assert world.provider.emit_pending() == 1        # acknowledged, never resent
        assert not world.provider.pending_telemetry
        assert (await world.gateway.reconcile())["resolved"] == 1
    else:
        assert answer["charge"]["charged_amount"] == COST
        got = world.adapter.ingest_usage(later)
        assert (got["status"], got["role"]) == ("accepted", "conflicting")
    roles = sorted((e["seq"], e["role"]) for e in world.adapter.evidence(key))
    assert roles[0] == (1, "final") and len(roles) == 2
    row = balance_row(world, alice, "r-1")
    assert (row["state"], row["actual_cost"], row["charged_amount"]) == ("settled", COST, COST)
    # Automatic review is retired (issue 63). An amendment that arrived
    # before settlement is still recorded by the initial settlement itself
    # (its protection is kept); one that arrives after settlement stays a
    # visible durable notice until the named audit records it.
    if order == "amendment_first":
        assert [i["kind"] for i in list_incidents(world.store, CORRECTOR)] == [
            "additional_evidence"]
    else:
        assert list_incidents(world.store, CORRECTOR) == []
    assert key in {n[1] for n in world.adapter.evidence_notices()}
    assert (await world.metered.review_evidence(key))["flagged"] == 1
    assert [i["kind"] for i in list_incidents(world.store, CORRECTOR)] == [
        "additional_evidence"]
    assert key in {n[1] for n in world.adapter.evidence_notices()}
    summary = await world.metered.review_evidence(key)
    assert (summary["unavailable"], summary["blocked"]) == (0, 0)
    assert len(list_incidents(world.store, CORRECTOR)) == 1
    assert ops(world, "capture") == 1
    assert bal(world, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
    assert len(world.provider.executions) == 1
    assert_consistent(world)


async def test_duplicate_statements_count_once_and_conflicting_ones_are_flagged(world):
    alice = world.alice
    world.provider.telemetry = ["duplicate"]
    answer = await infer(world, alice, "r-1")
    key = binding(world, alice, "r-1")["dispatch_id"]
    assert answer["charge"]["charged_amount"] == COST
    assert len(world.adapter.evidence(key)) == 1
    same = world.provider.usage_record(key, input_tokens=3, output_tokens=4,
                                       outcome="succeeded")
    assert world.adapter.ingest_usage(same)["status"] == "duplicate"
    assert (await world.metered.review_evidence(key))["consistent"] == 1
    assert (await world.metered.review_evidence(key))["consistent"] == 1   # stays consistent
    assert list_incidents(world.store, CORRECTOR) == []
    ledger = [tuple(r) for r in world.store.db.execute("SELECT * FROM operations")]

    # Changed content under the same statement reference, and a second
    # completion statement: both kept, flagged, never charged.
    changed = world.provider.usage_record(key, input_tokens=3, output_tokens=5,
                                          outcome="succeeded")
    second = world.provider.usage_record(key, input_tokens=3, output_tokens=9,
                                         outcome="succeeded", statement_ref="stmt-other-1")
    for record in (changed, second):
        got = world.adapter.ingest_usage(record)
        assert (got["status"], got["role"]) == ("accepted", "conflicting")
        assert world.adapter.ingest_usage(record)["status"] == "duplicate"
    assert list_incidents(world.store, CORRECTOR) == []          # nothing automatic
    assert (await world.metered.review_evidence(key))["flagged"] == 1
    assert (await world.metered.review_evidence(key))["flagged"] == 1   # no second record
    assert len(list_incidents(world.store, CORRECTOR)) == 2
    assert [tuple(r) for r in world.store.db.execute("SELECT * FROM operations")] == ledger
    assert balance_row(world, alice, "r-1")["charged_amount"] == COST
    assert not gate_open(world.store, SVC)
    assert_consistent(world)


def _usage(**values):
    return lambda r: {**r, "usage": {**r["usage"], **values}}


def _with(**values):
    return lambda r: {**r, **values}


def _without(key):
    return lambda r: {k: v for k, v in r.items() if k != key}


BAD_RECORDS = {
    "untrusted_source": (_with(source="other-telemetry"), "untrusted_source"),
    "source_not_text": (_with(source=[SOURCE]), "untrusted_source"),
    "other_provider": (_with(provider="other-provider"), "provider_mismatch"),
    "other_model": (_with(model="synthetic-model-2"), "model_mismatch"),
    "other_price_version": (_with(price_version="synthetic-price-v0"),
                            "price_version_mismatch"),
    "cost_too_high": (lambda r: {**r, "cost": r["cost"] + 1}, "cost_mismatch"),
    "cost_too_low": (lambda r: {**r, "cost": r["cost"] - 1}, "cost_mismatch"),
    "cost_float": (lambda r: {**r, "cost": float(r["cost"])}, "cost_mismatch"),
    "extra_dimension": (_usage(cached_tokens=0), "malformed_usage"),
    "missing_dimension": (lambda r: {**r, "usage": {"input_tokens": 3}}, "malformed_usage"),
    "negative_usage": (_usage(input_tokens=-1), "malformed_usage"),
    "bool_usage": (_usage(output_tokens=True), "malformed_usage"),
    "float_usage": (_usage(output_tokens=4.0), "malformed_usage"),
    "missing_field": (_without("price_version"), "malformed"),
    "extra_field": (_with(currency="USD"), "malformed"),
    "seq_zero": (_with(seq=0), "malformed"),
    "bad_outcome": (_with(outcome="ok"), "malformed"),
    "bad_statement_ref": (_with(statement_ref="not a ref"), "malformed"),
    "unknown_dispatch": (_with(request_key="dsp_" + "0" * 40), "unbound_dispatch"),
    "not_a_record": (lambda r: [r], "malformed"),
}


@pytest.mark.parametrize("name", sorted(BAD_RECORDS))
async def test_malformed_or_mismatched_usage_is_rejected_and_cost_stays_pending(world, name):
    alice = world.alice
    world.provider.telemetry = ["delayed"]
    await infer(world, alice, "r-1")
    genuine = world.provider.pending_telemetry[0]
    rewrite, reason = BAD_RECORDS[name]
    bad = rewrite(dict(genuine))
    for _ in range(2):
        assert world.adapter.ingest_usage(bad) == {"status": "rejected", "reason": reason}
    assert [r["reason"] for r in world.adapter.rejections()] == [reason]   # kept once
    assert world.adapter.evidence(genuine["request_key"]) == []
    assert (await world.gateway.reconcile())["unresolved"] == 1
    assert bal(world, "wallet-a") == (10_000, MAX, 10_000 - MAX)          # pending
    assert ops(world, "capture", "void") == 0
    world.provider.emit_pending()
    assert (await world.gateway.reconcile())["resolved"] == 1
    assert balance_row(world, alice, "r-1")["charged_amount"] == COST
    assert_consistent(world)


async def test_usage_for_a_dispatch_that_was_never_sent_is_rejected(world):
    alice = world.alice
    world.provider.faults["complete"] = ["down"]
    await infer(world, alice, "r-1")
    await world.gateway.reconcile()
    key = binding(world, alice, "r-1")["dispatch_id"]
    assert world.adapter._row(key)["state"] == "not_dispatched"
    record = world.provider.usage_record(key, input_tokens=3, output_tokens=4,
                                         outcome="succeeded")
    assert world.adapter.ingest_usage(record) == {"status": "rejected", "reason": "not_sent"}
    assert (await world.metered.review_evidence(key))["consistent"] == 1
    assert balance_row(world, alice, "r-1")["charged_amount"] == 0
    assert_consistent(world)


# --------------------------------------------------------------------------
# Privacy and durable records
# --------------------------------------------------------------------------


def dump(db: sqlite3.Connection) -> str:
    text = []
    for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'"):
        text += [repr(tuple(r)) for r in db.execute(f"SELECT * FROM {name}")]
    return "\n".join(text)


async def test_content_and_secrets_stay_out_of_financial_records_and_logs(world, caplog):
    caplog.set_level(logging.DEBUG)
    alice = world.alice
    secret_prompt = "zebra quartz nebula"
    world.provider.telemetry = ["delayed"]
    first = await infer(world, alice, "r-1", prompt=secret_prompt)
    world.provider.emit_pending()
    await world.gateway.reconcile()
    answer = await world.gateway.status(ORIGIN, read_args(alice, "r-1"))
    assert answer["result"] == first["result"]
    output = answer["result"]["output"]
    assert set(answer["charge"]).isdisjoint({"input", "output", "result", "request"})
    financial = dump(world.store.db) + dump(world.auth.store.db)
    for needle in (*secret_prompt.split(), output.split()[0], alice.infer_token,
                   alice.metered_token):
        assert needle not in financial, needle
        assert needle not in caplog.text, needle
    # The content lives only in the Gateway's own private records.
    assert secret_prompt in dump(world.adapter.db)
    assert_consistent(world)


async def test_gateway_records_are_immutable(world):
    alice = world.alice
    await infer(world, alice, "r-1")
    key = binding(world, alice, "r-1")["dispatch_id"]
    for sql in (
        "UPDATE inference_requests SET body = '{}'",
        "UPDATE inference_requests SET execution_id = 'x'",
        "DELETE FROM inference_requests",
        "UPDATE inference_results SET output = 'x'",
        "DELETE FROM inference_results",
        "UPDATE usage_evidence SET actual_cost = 0",
        "DELETE FROM usage_evidence",
        "UPDATE inference_sends SET provider_scope = 'x'",
        "DELETE FROM inference_sends",
        # A send record only for an accepted dispatch (this one completed).
        f"INSERT INTO inference_sends VALUES ('{key}', 'p', 's', 'x')",
        "UPDATE inference_dispatches SET state = 'sending'",
        "UPDATE inference_dispatches SET state = 'not_dispatched', reason = 'x'",
        "UPDATE inference_dispatches SET dispatch_digest = 'x'",
        "DELETE FROM inference_dispatches",
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.adapter.db) as conn:
                conn.execute(sql)
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(world.adapter.db) as conn:
            conn.execute(
                "INSERT INTO inference_dispatches (dispatch_id, dispatch_digest, request_ref, "
                "state, reason, created_at, updated_at) "
                "VALUES ('dsp_x', 'x', 'irf_x', 'sending', NULL, 'x', 'x')")
    # The one send is recorded with the provider id and scope that received it.
    sent = world.adapter.db.execute("SELECT * FROM inference_sends").fetchall()
    assert [(r["dispatch_id"], r["provider_id"], r["provider_scope"]) for r in sent] == [
        (key, PROVIDER, world.provider.idempotency_scope)]
    assert world.adapter._row(key)["state"] == "completed"
    assert_consistent(world)


@pytest.mark.parametrize("copied", [False, True])
async def test_gateway_refuses_another_balance_before_registration(world, tmp_path, copied):
    """The service and Gateway id can both match a copy. Neither authorizes it."""
    path = tmp_path / "independent.db"
    if copied:
        clone = sqlite3.connect(path)
        try:
            world.store.db.backup(clone)
        finally:
            clone.close()
    other = BalanceStore(path)
    try:
        for attempt in range(2):
            if attempt:
                restart(world)
            before = everything(world), _rows(other.db, "metered_service_owners")
            changes = other.db.total_changes
            with pytest.raises(ConfigError, match="ledger"):
                BalanceMetered(other, world.cfg, authority=world.balance_auth,
                               services={SVC: world.adapter})
            assert changes == other.db.total_changes
            assert before == (everything(world), _rows(other.db, "metered_service_owners"))
        assert (await infer(world, world.alice, "same-ledger"))["charge"]["charged_amount"] == COST
        restart(world)
        assert (await infer(world, world.alice, "same-ledger"))["charge"]["charged_amount"] == COST
        assert len(world.provider.executions) == 1
        assert_consistent(world)
    finally:
        other.close()


async def test_gateway_ledger_provisioning_is_stable_and_immutable(world, tmp_path):
    pin = world.adapter.balance_pin
    assert pin == world.store.provision_gateway_ledger(ADMIN)
    _replace_refused(world.store.db, "gateway_ledger")
    for stmt in ("DELETE FROM gateway_ledger", "UPDATE gateway_ledger SET pin='changed'",
                 "UPDATE inference_store_identity SET balance_pin='changed'"):
        db = world.adapter.db if "inference" in stmt else world.store.db
        with pytest.raises(sqlite3.DatabaseError):
            db.execute(stmt)
    other = BalanceStore(tmp_path / "other-ledger.db")
    try:
        wrong = other.provision_gateway_ledger(ADMIN)
        assert pin != wrong
        cfg = enabled(world.cfg, balance_pin=wrong)
        before = adapter_rows(world.gw_path)
        with pytest.raises(ConfigError, match="ledger"):
            adapter_for(cfg, world.gw_path)
        assert before == adapter_rows(world.gw_path)
        with pytest.raises(ConfigError, match="ledger"):
            BalanceMetered(other, cfg, authority=world.balance_auth, services={SVC: world.adapter})
        assert not _rows(other.db, "metered_service_owners")
    finally:
        other.close()


async def test_populated_unpaired_gateway_preserves_ledger_receipt_and_pending_hold(world):
    alice = world.alice
    assert (await infer(world, alice, "paid"))["charge"]["charged_amount"] == COST
    world.provider.telemetry = ["delayed"]
    assert (await infer(world, world.bob, "waiting"))["charge"]["state"] == "dispatching"
    args = {"token": alice.metered_token, "source_ip": IP, "request_id": "paid"}
    reader = BalanceMetered(world.store, world.cfg, authority=world.balance_auth, services={})
    receipt = await reader.metered_receipt(ctx(world.cfg, Role.INFER), args)
    assert receipt["operation"]["amount"] == COST
    before = [_rows(world.store.db, t) for t in ("metered_requests", "holds", "operations")]
    world.adapter.close()
    raw = sqlite3.connect(world.gw_path, isolation_level=None)
    try:
        raw.execute("ALTER TABLE inference_store_identity DROP COLUMN balance_pin")
    finally:
        raw.close()
    existing = adapter_rows(world.gw_path)
    for _ in range(2):
        with pytest.raises(ConfigError, match="owner decision"):
            adapter_for(world.cfg, world.gw_path)
        assert adapter_rows(world.gw_path) == existing
        assert await reader.metered_receipt(ctx(world.cfg, Role.INFER), args) == receipt
        assert [_rows(world.store.db, t) for t in ("metered_requests", "holds", "operations")] == before


async def test_unpaired_gateway_requires_an_owner_decision(world, tmp_path):
    path = tmp_path / "legacy-gateway.db"
    with pytest.raises(ConfigError, match="ledger"):
        adapter_for(enabled(world.cfg, balance_pin=None), path)
    assert not path.exists()
    conn = sqlite3.connect(path)
    try:
        conn.execute("CREATE TABLE inference_store_identity (singleton INTEGER PRIMARY KEY, "
                     "store_id TEXT NOT NULL, created_at TEXT NOT NULL)")
        conn.execute("INSERT INTO inference_store_identity VALUES (1, 'gws_old', 'earlier')")
        conn.commit()
    finally:
        conn.close()
    before = adapter_rows(path)
    with pytest.raises(ConfigError, match="owner decision"):
        adapter_for(world.cfg, path)
    assert adapter_rows(path) == before


def _balance_progress(w):
    row = w.store.db.execute(
        "SELECT position, end_position, revision FROM metered_recovery_progress "
        "WHERE owner_id = ?", (w.metered._queue(w.adapter),)).fetchone()
    return tuple(row) if row else None


async def test_progress_write_failure_leaves_the_request_untouched(world):
    await _reservation_interrupted(world, world.alice, "pending")
    before = everything(world)
    world.store.db.execute(
        "CREATE TEMP TRIGGER fail_progress AFTER INSERT ON metered_recovery_progress "
        "BEGIN SELECT RAISE(ABORT, 'progress interrupted'); END")
    with pytest.raises(sqlite3.IntegrityError, match="progress interrupted"):
        await world.gateway.reconcile(limit=1)
    assert everything(world) == before
    assert _balance_progress(world) is None
    restart(world)
    assert (await world.metered.reconcile(limit=1))["resolved"] == 1
    assert len(world.provider.executions) == ops(world, "capture") == 1
    assert_consistent(world)


async def test_restart_after_progress_commit_revisits_unfinished_work(world, monkeypatch):
    for request in ("first", "second"):
        await _reservation_interrupted(world, world.alice, request)

    async def crash(*args):
        raise SimulatedCrash()

    monkeypatch.setattr(world.metered, "_recover_one", crash)
    with pytest.raises(SimulatedCrash):
        await world.gateway.reconcile(limit=1)
    assert not world.provider.executions
    saved = _balance_progress(world)
    assert saved and 0 < saved[0] < saved[1]
    restart(world)
    assert _balance_progress(world) == saved
    assert (await world.metered.reconcile(limit=1))["resolved"] == 1
    assert balance_row(world, world.alice, "second")["auth_finalized"] == 1
    restart(world)
    assert (await world.gateway.reconcile(limit=1))["resolved"] == 1
    assert len(set(world.provider.executions)) == len(world.provider.executions) == 2
    assert ops(world, "capture") == 2
    assert_consistent(world)


async def test_older_recovery_pass_cannot_overwrite_a_newer_position(world, monkeypatch):
    for key in ("first", "second", "third"):
        await _reservation_interrupted(world, world.alice, key)
    other = BalanceStore(world.db_path)
    try:
        peer = BalanceMetered(other, world.cfg, authority=world.balance_auth,
                              services={SVC: world.adapter})
        drive = world.metered._recover_one

        async def overlap(row, summary):
            assert not world.store.db.in_transaction
            assert _balance_progress(world)[2] == 1
            assert (await peer.reconcile(limit=1))["resolved"] == 1
            assert _balance_progress(world)[2] == 2
            await drive(row, summary)

        monkeypatch.setattr(world.metered, "_recover_one", overlap)
        assert (await world.gateway.reconcile(limit=3))["examined"] == 1
        assert _balance_progress(world)[2] == 2
        assert (await peer.reconcile(limit=1))["resolved"] == 1
        assert len(set(world.provider.executions)) == len(world.provider.executions) == 3
        assert ops(world, "capture") == 3
        assert_consistent(world)
    finally:
        other.close()


async def test_first_balance_only_pass_rechecks_without_resending(world):
    world.provider.telemetry = ["delayed"]
    await infer(world, world.alice, "waiting")
    await _reservation_interrupted(world, world.bob, "other")
    owner = world.adapter.recovery_owner()
    # Reconstruct the prior schema and progress in this temporary fixture.
    world.store.db.execute("DROP TABLE metered_recovery_progress")
    world.store.db.execute("CREATE TABLE metered_recovery_rotation "
                           "(owner_id TEXT PRIMARY KEY, end_position INTEGER, updated_at TEXT)")
    world.store.db.execute("INSERT INTO metered_recovery_rotation VALUES (?, 2, 'old')", (owner,))
    world.adapter.db.execute("CREATE TABLE inference_recovery_cursor "
                             "(pass TEXT PRIMARY KEY, position INTEGER, updated_at TEXT)")
    world.adapter.db.execute("INSERT INTO inference_recovery_cursor VALUES ('drive', 1, 'old')")
    world.balance_auth.calls.clear()
    before = everything(world, scheduling=False)
    restart(world)
    assert everything(world, scheduling=False) == before
    assert _balance_progress(world) is None
    assert (await world.gateway.reconcile(limit=1))["unresolved"] == 1
    assert len(world.provider.executions) == 1 and ops(world, "capture") == 0
    assert (await world.metered.reconcile(limit=1))["resolved"] == 1
    assert balance_row(world, world.bob, "other")["auth_finalized"] == 1
    world.provider.emit_pending()
    assert (await world.gateway.reconcile(limit=1))["resolved"] == 1
    assert len(set(world.provider.executions)) == len(world.provider.executions) == 2
    assert ops(world, "capture") == 2
    assert tuple(world.store.db.execute(
        "SELECT * FROM metered_recovery_rotation").fetchone()) == (owner, 2, "old")
    assert tuple(world.adapter.db.execute(
        "SELECT * FROM inference_recovery_cursor").fetchone()) == ("drive", 1, "old")
    assert_consistent(world)


# The automatic passes below use the ordinary Balance entry point. No
# request, status check or manual recovery is needed to trigger a charge.
async def _wait_until(check):
    async def wait():
        while not check():
            await asyncio.sleep(0.005)
    await asyncio.wait_for(wait(), timeout=3)


async def test_auto_recovery_after_client_cancellation_and_late_usage(world, monkeypatch):
    w = world
    w.provider.telemetry = ["delayed"]
    original = w.provider.complete
    executed = asyncio.Event()
    retrieval_attempted = asyncio.Event()

    async def lose_reply(*args, **kwargs):
        await original(*args, **kwargs)
        executed.set()
        await asyncio.Event().wait()

    async def unavailable(key):
        retrieval_attempted.set()
        raise RpcError("unavailable", "synthetic provider outage")

    # Recovery may run before the cancelled client returns control here.
    # Make every lookup fail from the outset, even after usage arrives.
    monkeypatch.setattr(w.provider, "retrieve", unavailable)
    monkeypatch.setattr(w.provider, "complete", lose_reply)
    monkeypatch.setattr(w.metered, "RECOVERY_INTERVAL", 0.01)
    task = w.metered.start_recovery()
    client = asyncio.create_task(infer(w, w.alice, "cancel"))
    try:
        await asyncio.wait_for(executed.wait(), 3)
        client.cancel()
        with pytest.raises(asyncio.CancelledError):
            await client
        await asyncio.wait_for(retrieval_attempted.wait(), 3)
        assert not task.done()
        assert bal(w, "wallet-a") == (10_000, MAX, 10_000 - MAX)
        assert ops(w, "capture") == 0
        w.provider.emit_pending()
        await _wait_until(lambda: ops(w, "capture") == 1)
        assert bal(w, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
        assert auth_row(w, w.alice, "cancel")["state"] == "settled"
        assert len(w.provider.executions) == 1
        assert_consistent(w)
    finally:
        client.cancel()
        await asyncio.gather(client, return_exceptions=True)
        await w.metered.stop_recovery()
    assert task.done()


async def test_auto_recovery_restart_missing_usage_and_exactly_one_capture(world):
    w = world
    w.provider.telemetry = ["delayed"]
    await infer(w, w.alice, "restart")
    restart(w)
    assert w.metered.RECOVERY_INTERVAL == 10
    w.metered.start_recovery()
    try:
        await _wait_until(lambda: _balance_progress(w) is not None)
        assert bal(w, "wallet-a")[1] == MAX
    finally:
        await w.metered.stop_recovery()
    w.provider.emit_pending()
    assert ops(w, "capture") == 0
    for _ in range(2):
        restart(w)
        w.metered.start_recovery()
        try:
            await asyncio.sleep(0)
            assert ops(w, "capture") == 1
        finally:
            await w.metered.stop_recovery()
    assert len(w.provider.executions) == 1
    assert_consistent(w)


async def test_auto_recovery_does_not_interrupt_active_dispatch(world, monkeypatch):
    w = world
    reached, release = w.provider.gate()
    client = asyncio.create_task(infer(w, w.alice, "live"))
    monkeypatch.setattr(w.metered, "RECOVERY_INTERVAL", 0.01)
    try:
        await asyncio.wait_for(reached.wait(), 3)
        w.metered.start_recovery()
        await _wait_until(lambda: _balance_progress(w) is not None)
        assert not client.done() and not w.provider._tombstones
        assert bal(w, "wallet-a")[1] == MAX
        release.set()
        assert (await asyncio.wait_for(client, 3))["charge"]["charged_amount"] == COST
        assert len(w.provider.executions) == ops(w, "capture") == 1
        assert_consistent(w)
    finally:
        release.set()
        client.cancel()
        await asyncio.gather(client, return_exceptions=True)
        await w.metered.stop_recovery()


async def test_auto_recovery_retries_without_overlap_and_stops(world, monkeypatch, caplog):
    meter = world.metered
    calls = []
    waiting = asyncio.Event()

    async def attempt(*, limit):
        calls.append(limit)
        if len(calls) == 1:
            raise sqlite3.OperationalError("sensitive-placeholder")
        waiting.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(meter, "reconcile", attempt)
    monkeypatch.setattr(meter, "RECOVERY_INTERVAL", 0.01)
    caplog.set_level(logging.ERROR)
    task = meter.start_recovery()
    try:
        with pytest.raises(RuntimeError, match="already started"):
            meter.start_recovery()
        await asyncio.wait_for(waiting.wait(), 3)
        await asyncio.sleep(0.03)
        assert calls == [100, 100]
        assert "OperationalError" in caplog.text and "sensitive-placeholder" not in caplog.text
    finally:
        await meter.stop_recovery()
    await meter.stop_recovery()
    assert task.cancelled()
    world.cfg.raw["balance"]["account_metered"] = False
    with pytest.raises(RpcError):
        meter.start_recovery()


async def test_auto_recovery_follows_metered_server_lifetime(world, monkeypatch, tmp_path):
    # Exercise Balance's lifecycle without opening any real socket.
    from common.sockrpc import RpcServer

    async def no_socket(self):
        pass

    monkeypatch.setattr(RpcServer, "start", no_socket)
    monkeypatch.setattr(RpcServer, "stop", no_socket)
    w = world
    w.provider.telemetry = ["delayed"]
    await infer(w, w.alice, "host")
    w.provider.emit_pending()
    server = build_metered_server(w.metered, tmp_path / "test.sock", caller_roles=(Role.INFER,))
    assert w.metered._recovery is None and not ops(w, "capture")
    await server.start()
    try:
        task = w.metered._recovery
        await _wait_until(lambda: ops(w, "capture") == 1)
        assert len(w.provider.executions) == 1
        assert_consistent(w)
    finally:
        await server.stop()
    assert task.done() and w.metered._recovery is None


async def test_auto_recovery_only_for_a_successful_server_start(world, monkeypatch, tmp_path):
    from common.sockrpc import RpcServer

    async def failed(self):
        raise OSError("bind failed")

    meter = world.metered
    server = build_metered_server(meter, tmp_path / "test.sock", caller_roles=(Role.INFER,))
    monkeypatch.setattr(RpcServer, "start", failed)
    with pytest.raises(OSError):
        await server.start()
    assert meter._recovery is None
    task = meter.start_recovery()
    try:
        with pytest.raises(RuntimeError, match="already started"):
            await server.start()
        await server.stop()
        assert meter._recovery is task and not task.done()
    finally:
        await meter.stop_recovery()


async def test_auto_recovery_stuck_lookup_keeps_hold_and_lets_next_payer_settle(
        world, monkeypatch):
    w = world
    key = await _unresolved_send(w, w.alice, "waiting")
    w.provider.telemetry = ["delayed"]
    await infer(w, w.bob, "ready")
    # Only Bob's usage has arrived.
    first, second = w.provider.pending_telemetry
    assert w.adapter.ingest_usage(second)["status"] == "accepted"
    original = w.provider.retrieve
    cancelled = asyncio.Event()
    available = asyncio.Event()

    async def stalled(ref):
        if ref == key and not available.is_set():
            try:
                await available.wait()
            finally:
                cancelled.set()
        return await original(ref)

    monkeypatch.setattr(w.provider, "retrieve", stalled)
    w.metered.RECOVERY_ITEM_TIMEOUT = 0.05
    w.metered.RECOVERY_INTERVAL = 0.01
    w.metered.start_recovery()
    try:
        await _wait_until(lambda: cancelled.is_set() and ops(w, "capture") == 1)
        assert bal(w, "wallet-a") == (10_000, MAX, 10_000 - MAX)
        assert balance_row(w, w.bob, "ready")["charged_amount"] == COST
        assert w.adapter.ingest_usage(first)["status"] == "accepted"
        available.set()
        await _wait_until(lambda: ops(w, "capture") == 2)
        assert bal(w, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
        assert len(w.provider.executions) == len(set(w.provider.executions)) == 2
        assert_consistent(w)
    finally:
        await w.metered.stop_recovery()


async def test_recovery_timeout_on_first_send_requires_proof_before_release(world):
    w = world
    await _reservation_interrupted(w, w.alice, "first")
    reached, release = w.provider.gate()
    w.metered.RECOVERY_ITEM_TIMEOUT = 0.05
    result = await asyncio.wait_for(w.metered.reconcile(limit=1), 3)
    assert reached.is_set() and result["unresolved"] == 1
    assert bal(w, "wallet-a")[1] == MAX
    assert dispatch_row(w, w.alice, "first")["state"] == "sending"
    release.set()
    assert (await w.metered.reconcile(limit=1))["resolved"] == 1
    assert balance_row(w, w.alice, "first")["settlement_basis"] == "not_dispatched"
    assert bal(w, "wallet-a") == (10_000, 0, 10_000)
    assert not w.provider.executions and ops(w, "capture") == 0
    assert_consistent(w)


async def test_auto_recovery_late_evidence_once_after_restart(world):
    """Automatic review is retired (issue 63). Across restarts the recovery
    loop neither records late evidence nor changes the settled charge: the
    gate stays open and the source notice stays visible. The named audit
    then records it exactly once, across restarts, and the ledger and
    single execution never change."""
    w = world
    await infer(w, w.alice, "amended")
    key = binding(w, w.alice, "amended")["dispatch_id"]
    later = w.provider.usage_record(key, input_tokens=3, output_tokens=6,
                                    outcome="succeeded", seq=2)
    assert w.adapter.ingest_usage(later)["role"] == "additional"
    ledger = list(w.store.db.execute("SELECT * FROM operations ORDER BY rowid"))

    def unchanged():
        assert list(w.store.db.execute("SELECT * FROM operations ORDER BY rowid")) == ledger
        assert balance_row(w, w.alice, "amended")["charged_amount"] == COST
        assert len(w.provider.executions) == ops(w, "capture") == 1
        assert key in {n[1] for n in w.adapter.evidence_notices()}
        assert_consistent(w)

    for _ in range(2):
        restart(w)
        passes = []
        reconcile = w.metered.reconcile

        async def counted(*, limit, reconcile=reconcile, passes=passes):
            result = await reconcile(limit=limit)
            passes.append(result)
            return result

        w.metered.reconcile = counted
        w.metered.RECOVERY_INTERVAL = 0.01
        w.metered.start_recovery()
        try:
            await _wait_until(lambda: len(passes) >= 2)
        finally:
            await w.metered.stop_recovery()
        assert gate_open(w.store, SVC)
        assert list_incidents(w.store, CORRECTOR, state=None) == []
        unchanged()
    for _ in range(2):
        assert (await w.metered.review_evidence(key))["flagged"] == 1
        [incident] = list_incidents(w.store, CORRECTOR, state=None)
        assert (incident["kind"], incident["request_id"]) == ("additional_evidence", "amended")
        assert not gate_open(w.store, SVC)
        unchanged()
        restart(w)


async def test_late_evidence_timeout_does_not_block_another_record(world, monkeypatch):
    w = world
    await _lost_replies(w, w.alice, "lost", 1)
    await infer(w, w.bob, "ok")

    async def stuck(ref):
        await asyncio.Event().wait()

    monkeypatch.setattr(w.provider, "retrieve", stuck)
    w.metered.RECOVERY_ITEM_TIMEOUT = 0.05
    lost = binding(w, w.alice, "lost-0")["dispatch_id"]
    ok = binding(w, w.bob, "ok")["dispatch_id"]
    result = await asyncio.wait_for(w.metered.review_evidence(lost), 3)
    assert result == dict(examined=1, consistent=0, unavailable=1, flagged=0, blocked=0)
    result = await asyncio.wait_for(w.metered.review_evidence(ok), 3)
    assert result == dict(examined=1, consistent=1, unavailable=0, flagged=0, blocked=0)
    assert len(w.provider.executions) == ops(w, "capture") == 2
    assert_consistent(w)


async def test_auto_recovery_uses_verified_cost_while_reply_lookup_stays_stuck(
        world, monkeypatch):
    w = world
    key = await _unresolved_send(w, w.alice, "late")
    attempted = asyncio.Event()

    async def stuck(ref):
        assert ref == key
        attempted.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(w.provider, "retrieve", stuck)
    w.adapter.RETRIEVE_TIMEOUT = 0.05
    w.metered.RECOVERY_INTERVAL = 0.01
    w.metered.start_recovery()
    try:
        await asyncio.wait_for(attempted.wait(), 3)
        w.provider.emit_pending()
        await _wait_until(lambda: ops(w, "capture") == 1)
        assert bal(w, "wallet-a") == (10_000 - COST, 0, 10_000 - COST)
        assert dispatch_row(w, w.alice, "late")["state"] == "sending"
        assert w.provider.executions == [key]
        assert_consistent(w)
    finally:
        await w.metered.stop_recovery()


async def test_shared_recovery_limit_bounds_distinct_unregistered_services(world, tmp_path, monkeypatch):
    """One pending record per service. Larger history must not add a seek per id."""
    measured = []
    for n in range(1, LARGE + 1):
        quote = await serve_service(world, f"meter-test-{n:03}", f"quote-x-{n}", world.alice)
        adapter, _, gateway = open_gateway(world, tmp_path / f"m{n}.db", quote, make_provider())
        try:
            world.balance_auth.faults["metered_reserve"] = ["down"]
            result = await infer(world, world.alice, f"x-{n}", gateway=gateway)
            assert result["charge"]["state"] == "reserving"
        finally:
            adapter.close()
        if n in (SMALL, LARGE):
            # Warm the cursor, then measure a continuation in both cases.
            for _ in range(2):
                await world.metered.reconcile(limit=1)
            with _Work(world.store.db) as work:
                summary = await world.metered.reconcile(limit=1)
            assert summary == {"examined": 1, "resolved": 0, "unresolved": 1}
            measured.append(work.steps)
    assert _bounded(*measured), measured
    # Across restart and wraparound all ids are still reachable, once per batch.
    restart(world)
    batch = []
    drive = world.metered._recover_one

    async def record(row, summary):
        batch.append(row)
        await drive(row, summary)

    monkeypatch.setattr(world.metered, "_recover_one", record)
    assert (await world.metered.reconcile(limit=LARGE + 1))["examined"] == LARGE
    assert len(batch) == LARGE
    assert {key["request_id"] for key in batch} == {f"x-{n}" for n in range(1, LARGE + 1)}


async def test_mixed_recovery_yields_to_next_service_despite_new_arrivals(world, tmp_path, monkeypatch):
    quotes = [await serve_service(world, f"meter-{i}", f"quote-m-{i}", world.alice)
              for i in range(2)]

    async def submit(i, name):
        adapter, _, gateway = open_gateway(world, tmp_path / f"g{i}.db", quotes[i], make_provider())
        try:
            world.balance_auth.faults["metered_reserve"] = ["down"]
            result = await infer(world, world.alice, name, gateway=gateway)
            assert result["charge"]["state"] == "reserving"
        finally:
            adapter.close()

    await submit(0, "a")
    await submit(0, "b")
    await submit(1, "other")
    seen = []
    drive = BalanceMetered._recover_one

    async def record(self, row, summary):
        seen.append(row["request_id"])
        await drive(self, row, summary)

    monkeypatch.setattr(BalanceMetered, "_recover_one", record)
    for i in range(3):
        if i:
            await submit(0, f"more-{i}")
        restart(world)
        assert (await world.metered.reconcile(limit=1))["examined"] == 1
    assert seen == ["a", "b", "other"]


@pytest.mark.parametrize("remove_last", [False, True])
@pytest.mark.parametrize("last_id", ["meter-001", "meter-z"])
async def test_mixed_recovery_revisits_paid_work_as_new_service_ids_arrive(
        world, tmp_path, remove_last, last_id):
    """New services sort after or INSIDE the first round's ID range.
    Neither new work nor resolving the last row can extend that round."""
    alice = world.alice
    sid = "meter-000"
    await serve_service(world, sid, "quote-0", alice)
    service = SyntheticMeteringService(
        tmp_path / "first.db", service_id=sid,
        quotes={"quote-0": (ASSET, MAX, f"{sid}-revenue")},
        catalog={"job-1": ("succeeded", 11)})

    def mixed():
        return BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                              services={SVC: world.adapter, sid: service})

    async def arrival(i):
        name = last_id if i == 1 else f"meter-{i:03}"
        quote = await serve_service(world, name, f"quote-{i}", alice)
        adapter, _, gateway = open_gateway(world, tmp_path / f"m{i}.db", quote, make_provider())
        try:
            world.balance_auth.faults["metered_reserve"] = ["down"]
            result = await infer(world, alice, f"x-{i}", gateway=gateway)
            assert result["charge"]["state"] == "reserving"
            return quote
        finally:
            adapter.close()

    try:
        driver = mixed()
        service.faults["dispatch"] = ["telemetry_delayed"]
        payer = await driver.verify(alice.metered_token, IP)
        result = await driver.submit(payer, request_id="original", from_account_id="wallet-a",
                                     quote_id="quote-0", request_ref="job-1")
        assert result["state"] == "dispatching"
        key = balance_row(world, alice, "original")["dispatch_id"]
        last = await arrival(1)
        assert (await driver.reconcile(limit=1))["unresolved"] == 1
        # Rounds fixed on joining are valid progress; the outside queue's is
        # fixed before its first turn.
        progress = world.store.db.execute(
            "SELECT owner_id, position, end_position, revision "
            "FROM metered_recovery_progress").fetchall()
        assert all(0 < p <= e and r > 0 for _, p, e, r in progress)
        assert "|other" in {row[0] for row in progress}
        service.report_usage(key, 11, "succeeded")
        if remove_last:
            adapter, _, gateway = open_gateway(world, tmp_path / "m1.db", last, make_provider())
            try:
                assert (await infer(world, alice, "x-1", gateway=gateway))["charge"]["state"] == "settled"
            finally:
                adapter.close()
        for i in range(2, 7):
            await arrival(i)
            restart(world)
            report = await mixed().reconcile(limit=1)
            assert report["examined"] == 1
            if i == (2 if remove_last else 3):
                assert report["resolved"] == 1
                row = balance_row(world, alice, "original")
                assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
                    "settled", 11, 1)
            elif i < (2 if remove_last else 3):
                assert balance_row(world, alice, "original")["state"] != "settled"
        assert service.work_runs == [key]
        assert ops(world, "capture") == 1 + int(remove_last)
    finally:
        service.close()


async def test_shared_turns_follow_inserts_across_services_and_restarts(world, tmp_path, monkeypatch):
    """Request names and interleaved service IDs disagree with insertion order."""
    quotes = {s: await serve_service(world, s, f"q-{s}", world.alice)
              for s in ("svc-z", "svc-a", "svc-m")}

    async def add(s, request):
        adapter, _, gateway = open_gateway(world, tmp_path / f"{s}.db", quotes[s], make_provider())
        try:
            world.balance_auth.faults["metered_reserve"] = ["down"]
            result = await infer(world, world.alice, request, gateway=gateway)
            assert result["charge"]["state"] == "reserving"
        finally:
            adapter.close()

    seen = []
    drive = BalanceMetered._recover_one

    async def record(self, row, summary):
        assert not self.store.db.in_transaction
        seen.append(row["request_id"])
        await drive(self, row, summary)

    monkeypatch.setattr(BalanceMetered, "_recover_one", record)
    await add("svc-z", "r9")
    await add("svc-a", "r6")
    await add("svc-z", "r3")
    for n in range(3):
        restart(world)
        assert (await world.metered.reconcile(limit=1))["examined"] == 1
        await add("svc-m", f"later-{n}")
    assert seen == ["r9", "r6", "r3"]
    restart(world)
    assert (await world.metered.reconcile(limit=9))["examined"] == 6
    assert seen[3:] == ["r9", "r6", "r3", "later-0", "later-1", "later-2"]
    assert ops(world, "capture") == ops(world, "hold") == 0


async def test_shared_recovery_stale_pass_cannot_skip_a_request(world, tmp_path, monkeypatch):
    quote = await serve_service(world, OTHER_SVC, "q-other", world.alice)
    adapter, _, gateway = open_gateway(world, tmp_path / "other.db", quote, make_provider())
    try:
        for name in ("first", "second", "third"):
            world.balance_auth.faults["metered_reserve"] = ["down"]
            result = await infer(world, world.alice, name, gateway=gateway)
            assert result["charge"]["state"] == "reserving"
    finally:
        adapter.close()

    seen = []
    drive = BalanceMetered._recover_one
    other = BalanceStore(world.db_path)
    try:
        peer = BalanceMetered(other, world.cfg, authority=world.balance_auth,
                              services={SVC: world.adapter})

        async def overlap(self, row, summary):
            assert not self.store.db.in_transaction
            seen.append(row["request_id"])
            if self is world.metered:
                assert (await peer.reconcile(limit=1))["examined"] == 1
            await drive(self, row, summary)

        monkeypatch.setattr(BalanceMetered, "_recover_one", overlap)
        assert (await world.metered.reconcile(limit=3))["examined"] == 1
        assert (await peer.reconcile(limit=1))["examined"] == 1
        assert seen == ["first", "second", "third"]
        assert ops(world, "capture") == ops(world, "hold") == 0
    finally:
        other.close()


@pytest.mark.parametrize("skip,expected", [(0, 1), (2, 3), (6, 4)])
async def test_recovery_stops_reading_at_limit_or_scan_budget(world, monkeypatch, skip, expected):
    for i in range(6):
        await _reservation_interrupted(world, world.alice, f"job-{i}")
    seek = world.metered._owned_seek
    owns = world.gateway._owns
    reads = []

    def counted(*args):
        row = seek(*args)
        reads.append(row["request_id"] if row is not None else None)
        return row

    def eligible(row):
        return owns(row) and int(row["request_id"].split("-")[1]) >= skip

    monkeypatch.setattr(world.metered, "_owned_seek", counted)
    monkeypatch.setattr(world.gateway, "_owns", eligible)
    result = await world.gateway.reconcile(limit=1)
    assert reads == [f"job-{i}" for i in range(expected)]
    assert _balance_progress(world)[2] == expected
    assert result["examined"] == result["resolved"] == int(skip < 4)
    assert len(world.provider.executions) == ops(world, "capture") == int(skip < 4)
    restart(world)
    assert (await world.gateway.reconcile(limit=1))["resolved"] == 1
    assert balance_row(world, world.alice, f"job-{expected}")["state"] == "settled"
    assert_consistent(world)


async def test_named_audits_keep_pending_turns_and_pending_work_independent(world):
    """The retired automatic review kept its own `changes|` turns. The named
    audit keeps none: it never writes a reconcile turn (any `changes|` turn
    would abort here), never moves pending progress, and pending
    reconciliation still progresses across restarts. The audit's open
    incident closes the service gate, so the pending request still
    resolves, safely: cancelled before its claim, never dispatched. The
    amendment's durable notice stays visible."""
    await infer(world, world.alice, "paid")
    for name in ("first", "second"):
        await _reservation_interrupted(world, world.alice, name)
    assert (await world.metered.reconcile(limit=1))["resolved"] == 1
    progress = _balance_progress(world)

    def turns():
        return dict(world.store.db.execute("SELECT groups, turn FROM metered_reconcile_turn"))

    def no_review_turns():
        world.store.db.execute(
            "CREATE TEMP TRIGGER IF NOT EXISTS fail_review AFTER INSERT ON metered_reconcile_turn "
            "WHEN NEW.groups LIKE 'changes|%' BEGIN SELECT RAISE(ABORT, 'review turn'); END")

    pending = turns()
    assert len(pending) == 1
    ref = binding(world, world.alice, "paid")["dispatch_id"]
    world.adapter.ingest_usage(world.provider.usage_record(
        ref, input_tokens=3, output_tokens=6, outcome="succeeded", seq=2))
    queued = world.adapter.evidence_notices()
    assert ref in {n[1] for n in queued}
    no_review_turns()
    assert (await world.metered.review_evidence(ref))["flagged"] == 1
    assert turns() == pending
    assert _balance_progress(world) == progress
    restart(world)
    no_review_turns()
    assert (await world.metered.reconcile(limit=1))["resolved"] == 1
    second = balance_row(world, world.alice, "second")
    assert (second["state"], second["reason"]) == ("cancelled", "service_gated")
    progress, pending = _balance_progress(world), turns()
    assert (await world.metered.review_evidence(ref))["flagged"] == 1      # no second record
    assert _balance_progress(world) == progress
    assert turns() == pending
    assert not any(g.startswith("changes|") for g in turns())
    restart(world)
    assert turns() == pending
    assert world.adapter.evidence_notices() == queued                   # consumed by nothing
    assert len(list_incidents(world.store, CORRECTOR, state=None)) == 1
    assert balance_row(world, world.alice, "second")["state"] == "cancelled"
    # "paid" and "first" ran once each; the gated "second" never ran.
    assert len(world.provider.executions) == len(set(world.provider.executions)) == 2
    assert ops(world, "capture") == 2
    assert_consistent(world)


# --------------------------------------------------------------------------
# Regression coverage: evidence sources, admission, identity, bounds
# --------------------------------------------------------------------------

SOURCE_2 = "synthetic-telemetry-2"


async def test_a_dispatchs_usage_stays_acceptable_from_its_send_source_after_reconfiguration(
        world):
    """r-1 ran while SOURCE was trusted, its usage delayed. The Gateway is
    then reopened trusting only another source (its provider now reports
    from that one). The original provider's genuine, delayed completion
    statement, and a later amendment of it, are still accepted from the
    source recorded with r-1's send: r-1 settles once at its verified cost
    and the amendment is kept for review. That source is no route for any
    other dispatch: a record from it about a dispatch sent under the new
    source is rejected, and that dispatch settles on its own evidence."""
    alice, bob, provider = world.alice, world.bob, world.provider
    provider.telemetry = ["delayed"]
    first = await infer(world, alice, "r-1")
    assert (first["charge"]["state"], first["result"]["outcome"]) == ("dispatching", "succeeded")
    key = binding(world, alice, "r-1")["dispatch_id"]
    assert [r["source"] for r in provider.pending_telemetry] == [SOURCE]

    close_world(world)
    provider.telemetry_source = SOURCE_2
    open_world(world, trusted=frozenset({SOURCE_2}))
    assert SOURCE not in world.adapter.trusted_sources
    assert provider.emit_pending() == 1                 # reported as executed, from SOURCE
    assert world.adapter.rejections() == []
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
        "usage_evidence", COST, 1)
    amendment = provider.usage_record(key, input_tokens=3, output_tokens=6,
                                      outcome="succeeded", seq=2, source=SOURCE)
    got = world.adapter.ingest_usage(amendment)
    assert (got["status"], got["role"]) == ("accepted", "additional")

    provider.telemetry = ["delayed"]
    second = await infer(world, bob, "r-2")
    assert second["charge"]["state"] == "dispatching"
    [genuine] = provider.pending_telemetry
    assert (genuine["source"], genuine["request_key"]) == (
        SOURCE_2, binding(world, bob, "r-2")["dispatch_id"])
    for _ in range(2):
        assert world.adapter.ingest_usage({**genuine, "source": SOURCE}) == {
            "status": "rejected", "reason": "untrusted_source"}
    assert world.adapter.evidence(genuine["request_key"]) == []
    assert provider.emit_pending() == 1
    assert (await world.gateway.reconcile())["resolved"] == 1
    assert balance_row(world, bob, "r-2")["charged_amount"] == COST
    assert ops(world, "capture") == 2
    assert len(provider.executions) == 2
    assert_consistent(world)


async def test_another_services_record_naming_a_gateway_reference_never_blocks_its_restart(
        world, tmp_path):
    """Balance accepts a caller-supplied request reference and shows it to
    the caller, so a record of an unrelated service may name a reference
    bound in this Gateway database for a different request. Only a record
    that is exactly this database's binding (reference, identity and
    dispatch) is this Gateway's: such a record of another service never
    refuses the Gateway's restart. The Gateway's own pending request is
    then recovered, once; the unrelated record is never driven or asked
    about here."""
    alice, bob = world.alice, world.bob
    await _reservation_interrupted(world, alice, "r-1")
    ref = binding(world, alice, "r-1")["request_ref"]
    await serve_service(world, OTHER_SVC, "quote-other-svc", bob)
    meter = SyntheticMeteringService(
        tmp_path / "meter.db", service_id=OTHER_SVC,
        quotes={"quote-other-svc": (ASSET, MAX, f"{OTHER_SVC}-revenue")}, catalog={ref: None})
    try:
        other = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                               services={OTHER_SVC: meter})
        world.balance_auth.faults["metered_reserve"] = ["down"]
        view = await other.submit(await other.verify(bob.metered_token, IP), request_id="m-1",
                                  from_account_id=bob.wallet, quote_id="quote-other-svc",
                                  request_ref=ref)
        assert (view["state"], view["service_id"], view["request_ref"]) == (
            "reserving", OTHER_SVC, ref)
        foreign = tuple(balance_row(world, bob, "m-1"))

        for _ in range(2):
            restart(world)                          # accepted, the foreign record outstanding
        assert (await world.gateway.reconcile())["resolved"] == 1
        row = balance_row(world, alice, "r-1")
        assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
            "usage_evidence", COST, 1)
        assert world.provider.executions == [row["dispatch_id"]]
        restart(world)
        assert tuple(balance_row(world, bob, "m-1")) == foreign
        assert count(meter.db, "dispatches") == 0 and meter.work_runs == []
        for check in (world.store.verify(), world.metered.verify_metered()):
            assert check["ok"], check["problems"]
    finally:
        meter.close()


async def test_gateway_recovery_work_is_bounded_as_unused_quotes_accumulate(world):
    """Quotes rotated before the database bound any request never make a
    recovery pass walk the quote history: a database serves one service
    for good, so whether it owns requests of it is one existence probe.
    Tenfold unused quotes cost a `reconcile(limit=1)` the same Gateway
    database work. The database then serves its first request normally."""
    measured = []
    stored = 0
    for size in (SMALL, LARGE):
        with transaction(world.adapter.db) as conn:
            for i in range(stored, size):
                _store_quote(conn, dataclasses.replace(QUOTE, quote_id=f"quote-unused-{i}"))
        stored = size
        with _Work(world.adapter.db) as work:
            assert await world.gateway.reconcile(limit=1) == {
                "examined": 0, "resolved": 0, "unresolved": 0}
        measured.append(work.steps)
    assert _bounded(*measured), measured
    assert measured[1] - measured[0] < LARGE - SMALL, measured
    answer = await infer(world, world.alice, "r-1")
    assert (answer["charge"]["charged_amount"], answer["result"]["outcome"]) == (
        COST, "succeeded")
    assert_consistent(world)


QUOTE_2 = dataclasses.replace(QUOTE, quote_id="quote-infer-2", model_id="synthetic-model-2",
                              price_version="synthetic-price-v2")


def _define_quote_2(w) -> None:
    define_quote(w.store, ADMIN, QUOTE_2.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="svc-revenue")


async def _interrupt(w, who, request_id, pending, gateway, **kwargs) -> None:
    """Balance records the request, then Auth is unavailable before its
    dispatch: it stays `pending` (reserving or held)."""
    verb = "metered_reserve" if pending == "reserving" else "metered_claim"
    w.balance_auth.faults[verb] = ["down"]
    answer = await infer(w, who, request_id, gateway=gateway, **kwargs)
    assert (answer["charge"]["state"], answer["result"]) == (pending, None)


@pytest.mark.parametrize("pending", ["reserving", "held"])
@pytest.mark.parametrize("terms", ["incompatible", "compatible"])
async def test_two_configurations_never_both_leave_work_only_the_other_can_run(
        world, pending, terms):
    """Two processes open one Gateway database before either has work,
    under quotes of one service that no single provider executes
    (`incompatible`: another model and price version) or that one provider
    does (`compatible`: another quote id only). Each submits a request that
    Auth's outage leaves undispatched. Balance asks the adapter in the
    transaction that would record the second one: an incompatible one is
    refused, recording nothing (otherwise neither configuration could ever
    start again); a compatible one is admitted. Every configuration can
    then start, and each request runs once, at its verified cost."""
    alice, bob = world.alice, world.bob
    if terms == "incompatible":
        quote_2, provider_2 = QUOTE_2, make_provider(model_id=QUOTE_2.model_id,
                                                     price_version=QUOTE_2.price_version)
        model_2 = QUOTE_2.model_id
    else:
        quote_2, provider_2 = dataclasses.replace(QUOTE, quote_id="quote-infer-2"), make_provider()
        model_2 = MODEL
    define_quote(world.store, ADMIN, quote_2.quote_id, service_id=SVC, asset_code=ASSET,
                 max_cost=MAX, beneficiary_account_id="svc-revenue")
    second, _, gateway_2 = open_gateway(world, world.gw_path, quote_2, provider_2)
    try:
        await _interrupt(world, alice, "r-1", pending, world.gateway)
        if terms == "incompatible":
            before = everything(world)
            for _ in range(2):
                error = await infer_error(world, bob, "r-2", gateway=gateway_2, model=model_2)
                assert (error.code, error.detail) == (
                    "service_unavailable", "incompatible_pending_work")
            assert balance_row(world, bob, "r-2") is None
            assert everything(world) == before
            assert provider_2.received == []
        else:
            await _interrupt(world, bob, "r-2", pending, gateway_2, model=model_2)
    finally:
        second.close()

    restart(world)                                  # the first configuration starts
    await world.gateway.reconcile()
    for who, rid in ((alice, "r-1"),) + (((bob, "r-2"),) if terms == "compatible" else ()):
        row = balance_row(world, who, rid)
        assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
            "usage_evidence", COST, 1)
    if terms == "incompatible":
        # The second configuration starts too, and its request now runs.
        second, _, gateway_2 = open_gateway(world, world.gw_path, quote_2, provider_2)
        try:
            answer = await infer(world, bob, "r-2", gateway=gateway_2, model=model_2)
            assert (answer["charge"]["charged_amount"], answer["result"]["outcome"]) == (
                COST, "succeeded")
            assert len(provider_2.executions) == 1
        finally:
            second.close()
        assert len(world.provider.executions) == 1
    else:
        assert len(world.provider.executions) == 2
    assert ops(world, "capture") == 2
    assert bal(world, "wallet-b") == (1_000 - COST, 0, 1_000 - COST)


async def test_admission_refuses_only_malformed_or_incompatible_work_not_unbound_work(world):
    """The admission hook guards against two configurations of THIS
    database each leaving work only the other can run. A request this
    database does not bind is never reserved, claimed or dispatched through
    it, so it is admitted (and recorded by Balance, left pending as it is);
    a malformed dispatch is still refused."""
    unbound = {"dispatch_id": "dsp_" + "0" * 32, "service_id": SVC,
               "quote_id": QUOTE.quote_id, "request_ref": "irf_" + "f" * 32,
               "asset_code": ASSET, "max_amount": MAX,
               "beneficiary_account_id": "svc-revenue"}
    assert not world.adapter.binds_dispatch(unbound)
    assert world.adapter.admission_key(unbound) == ""
    for malformed in (None, "d", {}, {**unbound, "request_ref": None},
                      {**unbound, "dispatch_id": 7}):
        with pytest.raises(RpcError):
            world.adapter.admission_key(malformed)
    alice = world.alice
    foreign = await world.metered.metered_submit(ctx(world.cfg, Role.INFER), {
        "token": alice.metered_token, "source_ip": IP, "request_id": "r-1",
        "from_account_id": alice.wallet, "quote_id": QUOTE.quote_id,
        "request_ref": unbound["request_ref"],
    })
    assert (foreign["state"], foreign["hold_id"]) == ("reserving", None)
    assert world.provider.received == []


async def test_a_lost_send_and_another_configurations_unsent_request_both_recover(world):
    """A second process opened the database under a quote another provider
    executes, before any work. The first configuration's send then loses
    its reply (retrieval down), and the second's request is left
    undispatched by an Auth outage. Only the first provider scope may
    resolve the lost send, so its configuration must be able to start: it
    does, keeping the other request pending (never reserved or claimed),
    and resolves its send through its own scope, charged once. Then the
    second configuration starts and runs its request once."""
    alice, bob, provider = world.alice, world.bob, world.provider
    _define_quote_2(world)
    provider_2 = make_provider(model_id=QUOTE_2.model_id, price_version=QUOTE_2.price_version)
    second, _, gateway_2 = open_gateway(world, world.gw_path, QUOTE_2, provider_2)
    try:
        key = await _unresolved_send(world, alice, "r-1")
        await _interrupt(world, bob, "r-2", "reserving", gateway_2, model=QUOTE_2.model_id)
    finally:
        second.close()
    pending = tuple(balance_row(world, bob, "r-2"))

    for _ in range(2):
        restart(world)                              # the lost send's scope: accepted
    assert world.adapter._row(key)["state"] == "sending"
    provider.emit_pending()
    for _ in range(2):
        await world.gateway.reconcile()
        await world.metered.reconcile()
    row = balance_row(world, alice, "r-1")
    assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
        "usage_evidence", COST, 1)
    assert provider.executions == [key]
    assert tuple(balance_row(world, bob, "r-2")) == pending          # nothing taken for it
    assert auth_row(world, bob, "r-2") is None
    assert provider_2.received == []

    close_world(world)
    world.quote, world.provider = QUOTE_2, provider_2
    open_world(world)                               # the other configuration starts
    assert (await world.gateway.reconcile())["resolved"] == 1
    row = balance_row(world, bob, "r-2")
    assert (row["settlement_basis"], row["charged_amount"], row["auth_finalized"]) == (
        "usage_evidence", COST, 1)
    assert len(provider_2.executions) == 1
    assert provider.executions == [key]
    assert ops(world, "capture") == 2


async def test_undelivered_usage_is_kept_and_redelivered_after_the_adapter_reconnects(world):
    """Usage telemetry is the only copy of a request's cost (`retrieve`
    returns only the response). A sink failure, partway through the queue
    or on its first record, and a disconnected sink keep every undelivered
    record, in order, including one executed meanwhile; nothing is lost.
    Once the adapter is reconnected (a restart), the rest is delivered and
    every request settles once at its verified cost."""
    alice, bob, provider = world.alice, world.bob, world.provider
    provider.telemetry = ["delayed", "delayed"]
    for who, rid in ((alice, "r-1"), (bob, "r-2")):
        answer = await infer(world, who, rid)
        assert (answer["charge"]["state"], answer["result"]["outcome"]) == (
            "dispatching", "succeeded")
    queued = list(provider.pending_telemetry)
    assert len(queued) == 2

    def failing(record):
        raise sqlite3.OperationalError("synthetic: database is locked")
    provider.telemetry_sink = failing
    assert provider.emit_pending() == 0
    assert list(provider.pending_telemetry) == queued

    provider.telemetry_sink = None                  # disconnected
    assert provider.emit_pending() == 0
    third = await infer(world, alice, "r-3")        # usage "now", but no sink to take it
    assert third["charge"]["state"] == "dispatching"
    assert len(provider.pending_telemetry) == 3
    queued = list(provider.pending_telemetry)

    delivered = []

    def flaky(record):
        if delivered:
            raise sqlite3.OperationalError("synthetic: database is locked")
        delivered.append(record)
        return world.adapter.ingest_usage(record)
    provider.telemetry_sink = flaky
    assert provider.emit_pending() == 1
    assert list(provider.pending_telemetry) == queued[1:]

    restart(world)                                  # the sink is the reopened adapter
    assert provider.emit_pending() == 2
    assert list(provider.pending_telemetry) == []
    assert (await world.gateway.reconcile())["resolved"] == 3
    for who, rid in ((alice, "r-1"), (bob, "r-2"), (alice, "r-3")):
        row = balance_row(world, who, rid)
        assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
    assert world.adapter.rejections() == []
    assert ops(world, "capture") == 3
    assert len(provider.executions) == 3
    assert_consistent(world)


def test_request_input_is_bounded_before_normalization(monkeypatch):
    """Canonical reordering of a run of combining marks is quadratic in its
    length. Raw input over the raw bound, or with a run of non-starters
    over the stream-safe limit, is refused before whole-string normalization;
    within them, the normalized size policy still applies, and decomposed
    text whose normalized form is within it is accepted."""
    normalized: list[int] = []
    real = unicodedata.normalize

    def observe(form, text):
        if form == "NFKD":
            assert len(text) == 1
        else:
            assert form == "NFC"
            normalized.append(len(text))
        return real(form, text)

    monkeypatch.setattr(unicodedata, "normalize", observe)

    def request(text):
        return {"model": MODEL, "input": text, "max_output_tokens": 4}

    for text in ("a" + "\u0f73" * 16,  # 32 non-starters after decomposition
                 "a" + "̖́" * 50_000,           # one quadratic-cost run
                 "a" + "́" * 31 + " b",               # just over the stream-safe limit
                 "a " * (MAX_RAW_INPUT_CHARS // 2 + 1)):   # over the raw bound
        with pytest.raises(InvalidInferenceRequest):
            normalize_request(request(text))
    assert normalized == []

    assert normalize_request(request("a" + "́" * 30 + " b"))["input"].endswith(" b")
    decomposed = "é " * (MAX_INPUT_CHARS // 3 + 1)     # raw over, NFC within
    assert len(decomposed) > MAX_INPUT_CHARS
    assert normalize_request(request(decomposed))["input"] == "é " * (MAX_INPUT_CHARS // 3 + 1)
    with pytest.raises(InvalidInferenceRequest):
        normalize_request(request("a " * (MAX_INPUT_CHARS // 2 + 1)))   # normalized size
    assert len(normalized) == 3


async def test_an_overlong_combining_run_is_refused_before_anything_is_recorded(world):
    alice = world.alice
    before = recorded(world)
    for prompt in ("a" + "̖́" * 20_000, "a" * (MAX_RAW_INPUT_CHARS + 1)):
        error = await infer_error(world, alice, "r-1", prompt=prompt)
        assert error.code == "bad_request"
    assert recorded(world) == before
    answer = await infer(world, alice, "r-1")
    assert answer["charge"]["charged_amount"] == COST
    assert_consistent(world)


async def test_missing_historical_send_source_preserves_the_original_hold(world):
    provider = world.provider
    provider.telemetry = ["delayed"]
    await infer(world, world.alice, "late-source")
    original = tuple(balance_row(world, world.alice, "late-source"))
    with transaction(world.adapter.db) as db:
        # A store written before this provenance existed.
        db.execute("DROP TRIGGER inference_sending_requires_source")
        db.execute("DROP TABLE inference_send_sources")
    provider.telemetry_source = SOURCE_2
    with pytest.raises(ConfigError, match="send without telemetry source"):
        InferenceAdapter(world.gw_path, world.cfg, quote=QUOTE, provider=provider,
                         authority=world.gateway_auth, trusted_sources=frozenset({SOURCE_2}))
    assert not world.adapter.db.execute(
        "SELECT 1 FROM sqlite_master WHERE name='inference_send_sources'").fetchone()
    assert tuple(balance_row(world, world.alice, "late-source")) == original
    assert len(provider.executions) == 1


async def test_a_writer_cannot_mark_sending_without_the_source(world):
    key, ref, now = "dsp_" + "7" * 40, "irf_" + "7" * 32, utc_now()
    with pytest.raises(sqlite3.IntegrityError, match="requires recorded telemetry source"):
        with transaction(world.adapter.db) as db:
            _bind_request(db, QUOTE, 77, key=key, ref=ref)
            db.execute("INSERT INTO inference_dispatches (dispatch_id, dispatch_digest, "
                       "request_ref, state, reason, created_at, updated_at) "
                       "VALUES (?, 'x', ?, 'accepted', NULL, ?, ?)", (key, ref, now, now))
            db.execute("INSERT INTO inference_sends (dispatch_id, provider_id, provider_scope, "
                       "created_at) VALUES (?, ?, ?, ?)",
                       (key, PROVIDER, world.provider.idempotency_scope, now))
            db.execute("UPDATE inference_dispatches SET state='sending' WHERE dispatch_id=?", (key,))
    assert count(world.adapter.db, "inference_sends") == 0
    assert world.provider.received == []


async def test_unbound_work_cannot_exclude_a_different_model_after_restart(world):
    alice = world.alice
    _define_quote_2(world)
    foreign = await world.metered.metered_submit(ctx(world.cfg, Role.INFER), {
        "token": alice.metered_token, "source_ip": IP, "request_id": "unbound",
        "from_account_id": alice.wallet, "quote_id": QUOTE.quote_id,
        "request_ref": "irf_" + "f" * 32,
    })
    assert (foreign["state"], foreign["hold_id"]) == ("reserving", None)
    provider = make_provider(model_id=QUOTE_2.model_id, price_version=QUOTE_2.price_version)
    adapter, _, gateway = open_gateway(world, world.gw_path, QUOTE_2, provider)
    try:
        answer = await infer(world, world.bob, "legitimate", gateway=gateway,
                             model=QUOTE_2.model_id)
        assert answer["charge"]["state"] == "settled"
        assert len(provider.received) == 1
        assert balance_row(world, alice, "unbound")["hold_id"] is None
    finally:
        adapter.close()


async def test_admission_checks_only_the_new_quote_inside_the_balance_write(world):
    for i in range(9):
        q = dataclasses.replace(QUOTE, quote_id=f"quote-test-{i}")
        define_quote(world.store, ADMIN, q.quote_id, service_id=SVC, asset_code=ASSET,
                     max_cost=MAX, beneficiary_account_id="svc-revenue")
        a, _, gateway = open_gateway(world, world.gw_path, q, make_provider())
        trace, reads = [], []
        world.store.db.set_trace_callback(trace.append)
        a.db.set_trace_callback(lambda s: reads.append((s, world.store.db.in_transaction)))
        try:
            await _interrupt(world, world.alice, f"request-{i}", "reserving", gateway)
        finally:
            world.store.db.set_trace_callback(None)
            a.db.set_trace_callback(None)
            a.close()
        assert sum("ix_metered_unsent_terms" in s for s in trace) == 2
        queries = [s for s, active in reads if active and "FROM inference_quote WHERE" in s]
        assert 1 <= len(queries) <= 2
        assert all(q.quote_id in s for s in queries)


async def test_running_writer_cannot_omit_the_admission_key(world):
    await _interrupt(world, world.alice, "first", "reserving", world.gateway)
    db = world.store.db
    row = dict(balance_row(world, world.alice, "first"))
    del row["admission_key"], row["settled_by"]
    row.update(request_id="other", dispatch_id="dsp_" + "7" * 40)
    with pytest.raises(sqlite3.IntegrityError, match="missing admission check"):
        with transaction(db):
            db.execute(f"INSERT INTO metered_requests ({', '.join(row)}) "
                       f"VALUES ({', '.join('?' for _ in row)})", tuple(row.values()))
    assert count(db, "metered_requests") == 1
    assert world.provider.received == []


async def test_rotation_skips_unbound_work_with_bounded_reads(world):
    w = world
    for i in range(25):
        view = await w.metered.metered_submit(ctx(w.cfg, Role.INFER), dict(
            token=w.alice.metered_token, source_ip=IP, request_id=f"r-{i}",
            from_account_id=w.alice.wallet, quote_id=QUOTE.quote_id, request_ref=f"irf_{i:032x}"))
        assert view["state"] == "reserving"
    gateway_queries, balance_queries = [], []
    w.adapter.db.set_trace_callback(gateway_queries.append)
    w.store.db.set_trace_callback(balance_queries.append)
    try:
        result = await w.gateway.reconcile(limit=1)
    finally:
        w.adapter.db.set_trace_callback(None)
        w.store.db.set_trace_callback(None)
    reads = sum("FROM inference_requests WHERE request_ref =" in q for q in gateway_queries)
    assert result["examined"] == 0 and reads <= 4 and not w.provider.executions
    query = next(q for q in balance_queries if "admission_key <>" in q)
    plan = w.store.db.execute("EXPLAIN QUERY PLAN " + query)
    assert any("ix_metered_unsent_terms" in step[-1] for step in plan)


async def test_balance_rotation_first_pass_keeps_the_ownership_scan_bound(world):
    """Through Balance's own entry point: a group's first round is frozen
    from a sample whose rejected records count against that call's scan
    budget, so a limit-one pass checks at most four records."""
    w = world
    for i in range(8):
        view = await w.metered.metered_submit(ctx(w.cfg, Role.INFER), dict(
            token=w.alice.metered_token, source_ip=IP, request_id=f"r-{i}",
            from_account_id=w.alice.wallet, quote_id=QUOTE.quote_id, request_ref=f"irf_{i:032x}"))
        assert view["state"] == "reserving"
    for _ in range(2):
        queries, balance_queries = [], []
        w.adapter.db.set_trace_callback(queries.append)
        w.store.db.set_trace_callback(balance_queries.append)
        try:
            result = await w.metered.reconcile(limit=1)
        finally:
            w.adapter.db.set_trace_callback(None)
            w.store.db.set_trace_callback(None)
        reads = sum("FROM inference_requests WHERE request_ref =" in q for q in queries)
        assert result["examined"] == 0 and reads <= 4, (result, reads)
        # Balance's own record reads share the same bound: freezing the first
        # round reads index bounds only, never a pending record.
        records = [q for q in balance_queries
                   if re.search(r"SELECT (rowid AS pos, )?\* FROM metered_requests", q)]
        assert len(records) <= 4, records
    assert not w.provider.executions


async def test_balance_recovery_resumes_an_unbound_cancellation(world):
    """An accepted cancellation of a request this Gateway does not bind is
    left in `cancelling` by an Auth outage; registered recovery resumes it
    without another client request (cancellation needs no binding)."""
    w = world
    view = await w.metered.metered_submit(ctx(w.cfg, Role.INFER), dict(
        token=w.alice.metered_token, source_ip=IP, request_id="r-1",
        from_account_id=w.alice.wallet, quote_id=QUOTE.quote_id,
        request_ref="irf_" + "f" * 32))
    assert view["state"] == "reserving"
    payer = await w.metered.verify(w.alice.metered_token, IP)
    w.balance_auth.faults["metered_cancel"] = ["down"]
    assert (await w.metered.cancel(payer, "r-1"))["state"] == "cancelling"
    w.balance_auth.calls.clear()
    await w.metered.reconcile(limit=10)
    assert "metered_cancel" in w.balance_auth.calls
    assert balance_row(w, w.alice, "r-1")["state"] == "cancelled"
    assert not w.provider.executions and ops(w, "capture") == 0


async def test_one_unavailable_gateway_does_not_stop_other_recovery(world, tmp_path, monkeypatch):
    """A registered Gateway whose database cannot be read is skipped; the
    healthy service's pending work is still recovered in the same pass."""
    w = world
    quote = await serve_service(w, OTHER_SVC, "q-other", w.alice)
    adapter, _, _ = open_gateway(w, tmp_path / "other-unavailable.db", quote)
    try:
        await _interrupt(w, w.alice, "r-1", "reserving", w.gateway)
        both = BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                              services={SVC: w.adapter, OTHER_SVC: adapter})

        def unavailable():
            raise sqlite3.OperationalError("database is locked")

        monkeypatch.setattr(adapter, "recovery_scope", unavailable)
        summary = await both.reconcile(limit=10)
        assert summary["examined"] == 1, summary
        assert balance_row(w, w.alice, "r-1")["state"] != "reserving"
    finally:
        adapter.close()


async def test_rotation_rejected_usage_waits_for_matching_sink(world, tmp_path):
    w = world
    quote = await serve_service(w, OTHER_SVC, "q-other", w.alice)
    adapter, _, gateway = open_gateway(w, tmp_path / "other-test.db", quote)
    try:
        result = await infer(w, w.alice, "foreign", gateway=gateway)
        assert result["charge"]["state"] == "dispatching"
        assert len(w.provider.pending_telemetry) == 1 and w.provider.emit_pending() == 0
        assert (await infer(w, w.alice, "mine"))["charge"]["state"] == "settled"
        w.provider.telemetry_sink = adapter.ingest_usage
        assert w.provider.emit_pending() == 1 and w.provider.emit_pending() == 0
        assert (await gateway.reconcile())["resolved"] == 1
        assert ops(w, "capture") == len(w.provider.executions) == 2
    finally:
        adapter.close()


async def test_rotation_cancel_needs_registered_binding(world, tmp_path):
    w = world
    legacy = await _two_legacy_databases(w, tmp_path)
    try:
        reader = BalanceMetered(w.store, w.cfg, services={}, authority=w.balance_auth)
        payer = await reader.verify(w.alice.metered_token, IP)
        before = tuple(balance_row(w, w.alice, "r-held"))
        w.balance_auth.calls.clear()
        await reader.cancel(payer, "r-held")
        assert tuple(balance_row(w, w.alice, "r-held")) == before
        assert not w.balance_auth.calls and ops(w, "void") == 0
    finally:
        legacy.adapter_b.close()


async def test_rotation_guards_survive_restart(world):
    w = world
    for _ in range(2):
        for db, table in ((w.auth.store.db, "wallet_permissions"), (w.store.db, "metered_incidents")):
            sql = db.execute("SELECT sql FROM sqlite_master WHERE type='trigger' AND tbl_name=?",
                             (table,))
            guards = " ".join(row[0] for row in sql).lower()
            assert "new.rowid" in guards
            if table == "metered_incidents":
                assert all(k in guards for k in ("new.dedupe_key", "new.evidence_digest", "new.kind"))
            assert db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
        restart(w)


async def test_rotation_reopen_skips_completed_send_history(world, monkeypatch):
    from services.gateway_service import inference
    w = world
    for i in range(6):
        assert (await infer(w, w.alice, f"paid-{i}"))["charge"]["state"] == "settled"
    statements = []
    connect = inference.connect

    def trace(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(inference, "connect", trace)
    restart(w)
    assert statements and not any("SELECT DISTINCT q.digest" in s for s in statements)
    assert_consistent(w)


@pytest.mark.parametrize("state", ["reserving", "held"])
async def test_rotation_two_configurations_preserve_progress(world, state):
    w = world
    provider = make_provider(model_id=QUOTE_2.model_id, price_version=QUOTE_2.price_version)
    second, other, _ = open_gateway(w, w.gw_path, QUOTE_2, provider)
    try:
        w.provider.telemetry = ["delayed"]
        assert (await infer(w, w.alice, "first"))["charge"]["state"] == "dispatching"
        await _interrupt(w, w.alice, "second", state, w.gateway)
        for _ in range(4):
            for meter in (w.metered, other):
                assert (await meter.reconcile(limit=1))["examined"] <= 1
        assert balance_row(w, w.alice, "second")["state"] == "settled"
        assert balance_row(w, w.alice, "first")["state"] == "dispatching"
        assert ops(w, "capture") == 1 and ops(w, "void") == 0
        w.provider.emit_pending()
        for _ in range(3):
            await w.metered.reconcile(limit=1)
        assert balance_row(w, w.alice, "first")["state"] == "settled"
        assert len(w.provider.executions) == 2 and not provider.executions
        assert ops(w, "capture") == 2 and ops(w, "void") == 0
        assert_consistent(w)
    finally:
        second.close()


async def test_rotation_mixed_recovery_survives_registration_growth(world, tmp_path):
    w = world
    services = {SVC: w.adapter}
    added = []

    def meter():
        return BalanceMetered(w.store, w.cfg, services=services, authority=w.balance_auth)

    async def register(sid, quote):
        await serve_service(w, sid, quote, w.alice)
        services[sid] = SyntheticMeteringService(
            tmp_path / (sid + ".db"), service_id=sid,
            quotes={quote: (ASSET, MAX, f"{sid}-revenue")}, catalog={"job-1": ("succeeded", 11)})
        added.append(services[sid])

    async def interrupt(rid, quote):
        w.balance_auth.faults["metered_reserve"] = ["down"]
        result = await meter().submit(payer, request_id=rid, from_account_id=w.alice.wallet,
                                      quote_id=quote, request_ref="job-1")
        assert result["state"] == "reserving"

    try:
        await register(OTHER_SVC, "quote-other")
        w.provider.telemetry = ["delayed"]
        assert (await infer(w, w.alice, "r-1"))["charge"]["state"] == "dispatching"
        payer = await meter().verify(w.alice.metered_token, IP)
        await interrupt("job-r-1", "quote-other")
        resolved = 0
        for i in range(6):
            name, quote = f"extra-{i}", f"extra-q-{i}"
            await register(name, quote)
            await interrupt(name, quote)
            report = await meter().reconcile(limit=1)
            assert report["examined"] == 1
            resolved += report["resolved"]
        assert len(services[OTHER_SVC].work_runs) == len(w.provider.executions) == 1
        assert balance_row(w, w.alice, "job-r-1")["charged_amount"] == 11
        assert w.store.verify()["ok"] and meter().verify_metered()["ok"]
        assert ops(w, "capture") == resolved and ops(w, "void") == 0
    finally:
        for service in added:
            service.close()


async def test_outside_turn_survives_a_changing_head(world, tmp_path, monkeypatch):
    """The Gateway keeps one request pending (delayed usage). OTHER_SVC has
    an earlier record that stays pending. Coordinators alternate between
    registering OTHER_SVC and not, so the first outside record alternates
    too. With limit=1 the outside queue keeps its durable turn and reaches
    the later unserved record."""
    alice = world.alice
    await serve_service(world, OTHER_SVC, "quote-other", alice)
    await serve_service(world, THIRD_SVC, "quote-third", alice)
    other = SyntheticMeteringService(
        tmp_path / "other.db", service_id=OTHER_SVC,
        quotes={"quote-other": (ASSET, MAX, f"{OTHER_SVC}-revenue")},
        catalog={"job-1": ("succeeded", 11)})
    unserved = SyntheticMeteringService(
        tmp_path / "unserved.db", service_id=THIRD_SVC,
        quotes={"quote-third": (ASSET, MAX, f"{THIRD_SVC}-revenue")},
        catalog={"job-3": ("succeeded", 13)})
    drives: list[str] = []
    drive = BalanceMetered._drive

    async def counted(self, account_id, request_id, **kwargs):
        drives.append(request_id)
        if request_id == "job-early":          # its evidence stays unavailable
            return self._row(account_id, request_id)
        return await drive(self, account_id, request_id, **kwargs)

    try:
        def coordinator(name):
            services = {SVC: world.adapter}
            if name == "a":
                services[OTHER_SVC] = other
            return BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                                  services=services)

        world.provider.telemetry = ["delayed"]
        assert (await infer(world, alice, "r-1"))["charge"]["state"] == "dispatching"
        setup = BalanceMetered(world.store, world.cfg, authority=world.balance_auth,
                               services={THIRD_SVC: unserved})
        payer = await setup.verify(alice.metered_token, IP)
        for who, request_id, quote_id, ref in (
                (coordinator("a"), "job-early", "quote-other", "job-1"),
                (setup, "job-out", "quote-third", "job-3")):
            world.balance_auth.faults["metered_reserve"] = ["down"]
            view = await who.submit(payer, request_id=request_id, from_account_id="wallet-a",
                                    quote_id=quote_id, request_ref=ref)
            assert view["state"] == "reserving"

        monkeypatch.setattr(BalanceMetered, "_drive", counted)
        passes = 0
        while "job-out" not in drives:
            for name in ("a", "b"):
                restart(world)
                before = len(drives)
                summary = await coordinator(name).reconcile(limit=1)
                assert summary["examined"] == 1 and len(drives) == before + 1
            passes += 1
            assert passes <= 4, drives
        turn = world.store.db.execute(
            "SELECT turn FROM metered_reconcile_turn WHERE groups = '|other'").fetchone()
        assert turn is not None and turn[0] == "|other"
        assert balance_row(world, alice, "r-1")["state"] == "dispatching"
        assert len(world.provider.executions) == 1 and not other.work_runs
        assert balance_row(world, alice, "job-early")["state"] == "reserving"
    finally:
        other.close()
        unserved.close()


@pytest.mark.parametrize("state", ["reserving", "held"])
async def test_equivalent_provider_reopens_preserve_pending_position(world, state):
    w = world
    w.provider.telemetry = ["delayed"]
    assert (await infer(w, w.alice, "waiting"))["charge"]["state"] == "dispatching"
    await _interrupt(w, w.alice, "next", state, w.gateway)
    providers = []
    for _ in range(3):
        provider = make_provider()
        providers.append(provider)
        adapter, meter, _ = open_gateway(w, w.gw_path, QUOTE, provider)
        try:
            assert (await meter.reconcile(limit=1))["examined"] == 1
        finally:
            adapter.close()
    assert balance_row(w, w.alice, "next")["state"] == "settled"
    assert balance_row(w, w.alice, "waiting")["state"] == "dispatching"
    assert sum(len(p.executions) for p in providers) == 1
    assert len(w.provider.executions) == 1 and ops(w, "void") == 0
    assert w.provider.emit_pending() == 1
    assert (await w.metered.reconcile(limit=1))["resolved"] == 1
    assert ops(w, "capture") == 2
    assert_consistent(w)


async def test_a_configuration_that_cannot_recover_a_lost_send_keeps_its_own_progress(world):
    """Two equivalent configurations (one quote, distinct provider scopes)
    open the database before any work. The first configuration's first
    request awaits usage; its second loses its reply. Only the first scope
    can recover that send. With alternating `limit=1` passes the other
    configuration never consumes the first one's turn, so the lost send is
    recovered through its own scope, and both requests settle once."""
    w = world
    provider_2 = make_provider()
    second, other, _ = open_gateway(w, w.gw_path, QUOTE, provider_2)
    try:
        shared = w.adapter.recovery_scope()
        assert other.services[SVC].recovery_scope() == shared       # nothing outstanding
        w.provider.telemetry = ["delayed"]
        assert (await infer(w, w.alice, "first"))["charge"]["state"] == "dispatching"
        w.provider.faults["complete"] = ["lost"]
        w.provider.faults["retrieve"] = ["down"]
        w.provider.telemetry = ["delayed"]
        answer = await infer(w, w.alice, "second")
        assert (answer["charge"]["state"], answer["result"]) == ("dispatching", None)
        key = binding(w, w.alice, "second")["dispatch_id"]
        assert w.adapter._row(key)["state"] == "sending"
        assert w.adapter.recovery_scope() == shared
        assert other.services[SVC].recovery_scope() != shared
        for _ in range(3):
            for meter in (w.metered, other):
                assert (await meter.reconcile(limit=1))["examined"] <= 1
        assert w.adapter._row(key)["state"] != "sending"
        assert other.services[SVC].recovery_scope() == shared       # resolved: shared again
        assert w.provider.emit_pending() == 2
        for _ in range(4):
            await w.metered.reconcile(limit=1)
        for rid in ("first", "second"):
            row = balance_row(w, w.alice, rid)
            assert (row["settlement_basis"], row["charged_amount"]) == ("usage_evidence", COST)
        assert len(w.provider.executions) == 2 and not provider_2.executions
        assert ops(w, "capture") == 2 and ops(w, "void") == 0
        assert_consistent(w)
    finally:
        second.close()


def test_freeze_rounds_skips_a_group_emptied_between_its_reads(world):
    """The last pending record is resolved elsewhere after the round's end
    was read: the sample is empty and no round is saved (no IndexError)."""
    meter = world.metered
    db = meter.store.db

    class Racing:
        def execute(self, sql, *args):
            if "ORDER BY rowid DESC LIMIT 1" in sql:
                return SimpleNamespace(fetchone=lambda: (1,))
            return db.execute(sql, *args)

    meter.store.db = Racing()
    try:
        meter._freeze_rounds({"pending|raced": (meter._shared_range, None)})
    finally:
        meter.store.db = db
    assert db.execute("SELECT 1 FROM metered_recovery_progress "
                      "WHERE owner_id = 'pending|raced'").fetchone() is None
