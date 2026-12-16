"""Internal account-to-account transfers: Auth authorization + Balance funds.

Everything is synthetic: generated Auth account ids, a fictional asset code,
invented wallet ids, synthetic uids and loopback IPs. No real funds, no
deployment, no service accounts, no configuration activation.

Harness, as in tests/test_balance_account_reads.py: Auth's handlers are called
in-process with a kernel-shaped CallContext and Auth's own uid policy applied
first (DirectAuth). DirectAuth can also inject faults around an Auth step:
"down" (the call never reaches Auth) and "lost" (Auth commits, the reply is
lost). One test uses real unix sockets in the development config (plumbing,
not isolation).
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
    BALANCE_READ_CAPABILITY,
    BALANCE_TRANSFER_CAPABILITY,
    ConfigError,
    Mode,
    Role,
    balance_account_transfers_enabled,
)
from common.dbutil import transaction
from common.redact import PLACEHOLDER, default_redactor
from common.sockrpc import CallContext, RpcClient, RpcError
from common.transfer_intent import intent_digest
from services.auth_service.accounts import create_account, create_execution
from services.auth_service.service import AuthService
from services.auth_service.store import RESERVATION_TTL_SECONDS
from services.balance_service.store import (
    CAP_ISSUE,
    CAP_SETUP,
    CAP_SYSTEM,
    BalanceStore,
    TrustedCaller,
)
from services.balance_service.transfers import (
    TRANSFER_VERBS,
    BalanceTransfers,
    build_transfer_server,
    check_account_transfers_config,
)

ROOT = Path(__file__).resolve().parent.parent
RESOURCE_ID = "synthetic-host-1"
ASSET = "SYNTH"
OTHER_ASSET = "SYNTHB"
UNIT = 10**9
IP = "127.0.0.1"

ADMIN = TrustedCaller("synthetic-owner", capabilities=frozenset({CAP_SETUP}))
FUNDER = TrustedCaller(
    "synthetic-funding-system", actor="synthetic-owner", capabilities=frozenset({CAP_ISSUE}),
)
SYSTEM = TrustedCaller("synthetic-auditor", capabilities=frozenset({CAP_SYSTEM}))

TRANSFER_VERBS_AUTH = ("transfer_reserve", "transfer_claim", "transfer_cancel", "transfer_complete")
#: Must never appear in a transfer view.
FORBIDDEN_KEYS = frozenset({
    "account_id", "execution_id", "token", "token_id", "reservation_id",
    "intent_digest", "owner_ref", "initiator", "grant_id",
})


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def distinct_uids() -> dict[Role, int]:
    return {role: 22_000 + i for i, role in enumerate(Role)}


def enable(cfg, *, reads: bool = True, **balance):
    raw = dict(cfg.raw)
    raw["resources"] = {RESOURCE_ID: {"type": "agent_host"}}
    section = {"account_transfers": True, **balance}
    if reads:
        section["account_reads"] = True
    raw["balance"] = section
    return dataclasses.replace(cfg, raw=raw)


def ctx(cfg, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


class DirectAuth:
    """Reaches Auth's handlers as the given uid, applying Auth's own uid
    policy first, and behaves like AuthClient: introspection fails closed;
    transfer steps raise RpcError on any failure (unknown outcome).

    `faults[verb]` is a list of modes consumed one per call: "down" (never
    reaches Auth) or "lost" (Auth commits; the reply is lost)."""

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

    async def transfer_call(self, verb, **args):
        self.calls.append(verb)
        pending = self.faults.get(verb) or []
        mode = pending.pop(0) if pending else None
        if mode == "down":
            raise RpcError("unavailable", "synthetic outage")
        if not self._allows(verb):
            raise RpcError("denied")
        # JSON round trip, as over the socket.
        result = await getattr(self.service, verb)(self.caller, json.loads(json.dumps(args)))
        result = json.loads(json.dumps(result))
        if mode == "lost":
            raise RpcError("timeout", "synthetic lost reply")
        return result


@dataclass
class Payer:
    account_id: str
    execution_id: str
    token: str
    wallet: str


async def new_payer(auth: AuthService, cfg, wallet: str) -> Payer:
    with transaction(auth.store.db) as conn:
        account_id = create_account(conn, created_by="OWNER")
        execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
    issued = await auth.issue_token(ctx(cfg, Role.DASH), {
        "capability": BALANCE_TRANSFER_CAPABILITY, "account_id": account_id,
        "execution_id": execution_id, "bound_ip": IP,
    })
    return Payer(account_id, execution_id, issued["token"], wallet)


async def transfer_grant(w, who: Payer, max_total: int, **extra) -> dict:
    return await w.auth.create_grant(ctx(w.cfg, Role.DASH), {
        "capability": BALANCE_TRANSFER_CAPABILITY, "account_id": who.account_id,
        "asset_code": ASSET, "max_total_subunits": max_total, **extra,
    })


def snapshot_balance(store: BalanceStore) -> dict[str, list[tuple]]:
    tables = ("accounts", "balances", "operations", "postings", "posting_lines", "holds",
              "audit_outbox", "transfer_requests")
    return {
        t: [tuple(r) for r in store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in tables
    }


def snapshot_auth(auth: AuthService) -> dict[str, list[tuple]]:
    return {
        t: [tuple(r) for r in auth.store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in ("grants", "transfer_authorizations", "transfer_grant_limits")
    }


def bal(w, wallet: str) -> tuple[int, int, int]:
    b = w.store.get_balance(SYSTEM, wallet)
    return b["posted"], b["held"], b["available"]


def auth_row(w, who: Payer, request_id: str):
    return w.auth.store.db.execute(
        "SELECT * FROM transfer_authorizations WHERE account_id = ? AND request_id = ?",
        (who.account_id, request_id),
    ).fetchone()


def count(store: BalanceStore, table: str) -> int:
    return store.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


async def submit(w, who, request_id, amount, *, to="wallet-b", source=None, asset=ASSET,
                 token=None, **extra):
    return await w.transfers.transfer_submit(ctx(w.cfg, Role.DASH), {
        "token": token if token is not None else who.token, "source_ip": IP,
        "request_id": request_id, "from_account_id": source or who.wallet,
        "to_account_id": to, "asset_code": asset, "amount": amount, **extra,
    })


async def submit_error(w, *args, **kwargs) -> RpcError:
    with pytest.raises(RpcError) as excinfo:
        await submit(w, *args, **kwargs)
    return excinfo.value


async def cancel(w, who, request_id):
    return await w.transfers.transfer_cancel(ctx(w.cfg, Role.DASH), {
        "token": who.token, "source_ip": IP, "request_id": request_id,
    })


async def status(w, who, request_id):
    return await w.transfers.transfer_status(ctx(w.cfg, Role.DASH), {
        "token": who.token, "source_ip": IP, "request_id": request_id,
    })


def assert_consistent(w) -> None:
    result = w.store.verify()
    assert result["ok"], result["problems"]
    checked = w.transfers.verify_transfers()
    assert checked["ok"], checked["problems"]
    # Conservation: agent balances add up to the issued supply, never negative.
    total = sum(
        row["posted"] for row in w.store.db.execute(
            "SELECT b.posted FROM balances b JOIN accounts a USING (account_id) "
            "WHERE a.kind = 'agent'"
        )
    )
    assert total == w.supply
    for row in w.store.db.execute("SELECT kind, posted, held FROM balances"):
        if row["kind"] != "issuance":
            assert 0 <= row["held"] <= row["posted"]


def open_world(w) -> None:
    w.store = BalanceStore(w.db_path)
    w.authority = DirectAuth(w.auth, ctx(w.cfg, Role.BALANCE))
    w.transfers = BalanceTransfers(w.store, w.cfg, authority=w.authority)


@pytest.fixture
async def world(config, tmp_path):
    cfg = enable(dataclasses.replace(config, service_uids=distinct_uids()))
    auth = AuthService(cfg)
    alice = await new_payer(auth, cfg, "wallet-a")
    bob = await new_payer(auth, cfg, "wallet-b")
    carol = await new_payer(auth, cfg, "wallet-c")

    w = SimpleNamespace(cfg=cfg, auth=auth, alice=alice, bob=bob, carol=carol,
                        db_path=tmp_path / "balance" / "balance.db")
    open_world(w)
    store = w.store
    store.define_asset(ADMIN, ASSET)
    store.define_asset(ADMIN, OTHER_ASSET)
    for who in (alice, bob, carol):
        store.open_account(ADMIN, who.wallet, asset_code=ASSET, owner_ref=who.account_id)
    store.open_account(ADMIN, "wallet-a2", asset_code=ASSET, owner_ref=alice.account_id)
    store.open_account(ADMIN, "wallet-a-other", asset_code=OTHER_ASSET,
                       owner_ref=alice.account_id)
    store.open_account(ADMIN, "svc-revenue", asset_code=ASSET, owner_ref="synthetic-service",
                       kind="system")
    store.issue(FUNDER, "fund-a", asset_code=ASSET, amount=10 * UNIT,
                to_account_id="wallet-a", funding_ref="funding-a")
    store.issue(FUNDER, "fund-b", asset_code=ASSET, amount=3 * UNIT,
                to_account_id="wallet-b", funding_ref="funding-b")
    w.supply = 13 * UNIT
    w.grant = await transfer_grant(w, alice, 5 * UNIT)
    yield w
    w.store.close()
    w.auth.store.db.close()


# --------------------------------------------------------------------------
# Off by default; enabling adds exactly the transfer surface
# --------------------------------------------------------------------------


async def test_shipped_config_does_not_enable_transfers(config, tmp_path):
    raw = yaml.safe_load((ROOT / "control-plane/policy/control_plane.yaml").read_text())
    assert "balance" not in raw
    assert not balance_account_transfers_enabled(config)
    with pytest.raises(ConfigError):
        check_account_transfers_config(config)
    store = BalanceStore(tmp_path / "b.db")
    try:
        with pytest.raises(ConfigError):
            BalanceTransfers(store, config)
    finally:
        store.close()

    cfg = dataclasses.replace(config, service_uids=distinct_uids())
    cfg = dataclasses.replace(cfg, raw={**cfg.raw, "resources": {RESOURCE_ID: {"type": "agent_host"}}})
    auth = AuthService(cfg)
    try:
        assert auth.balance_transfers_enabled is False
        policy = auth.build_server().policy
        for verb in TRANSFER_VERBS_AUTH:
            assert not policy.known_verb(verb)
        for allowed in policy.verb_uids.values():
            assert cfg.uid(Role.BALANCE) not in allowed
        with transaction(auth.store.db) as conn:
            account_id = create_account(conn, created_by="OWNER")
            execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
        for verb, args in (
            ("issue_token", {"capability": BALANCE_TRANSFER_CAPABILITY, "account_id": account_id,
                             "execution_id": execution_id, "bound_ip": IP}),
            ("create_grant", {"capability": BALANCE_TRANSFER_CAPABILITY, "account_id": account_id,
                              "asset_code": ASSET, "max_total_subunits": UNIT}),
        ):
            with pytest.raises(RpcError) as excinfo:
                await getattr(auth, verb)(ctx(cfg, Role.DASH), args)
            assert excinfo.value.code == "bad_request"
        for verb in TRANSFER_VERBS_AUTH:
            with pytest.raises(RpcError) as excinfo:
                await getattr(auth, verb)(ctx(cfg, Role.BALANCE), {})
            assert excinfo.value.code == "denied"
        assert auth.store.db.execute(
            "SELECT COUNT(*) FROM grants WHERE capability = ?", (BALANCE_TRANSFER_CAPABILITY,)
        ).fetchone()[0] == 0
        assert auth.store.db.execute(
            "SELECT COUNT(*) FROM tokens WHERE capability = ?", (BALANCE_TRANSFER_CAPABILITY,)
        ).fetchone()[0] == 0
    finally:
        auth.store.db.close()


async def test_enabling_adds_only_the_transfer_surface(config):
    uids = distinct_uids()
    base = dataclasses.replace(config, service_uids=uids)
    base = dataclasses.replace(base, raw={**base.raw, "resources": {RESOURCE_ID: {"type": "agent_host"}}})
    disabled = AuthService(base)
    try:
        before = dict(disabled.build_server().policy.verb_uids)
    finally:
        disabled.store.db.close()

    cfg = enable(base, reads=False)
    enabled = AuthService(cfg)
    try:
        assert enabled.optional_token_capabilities == frozenset({BALANCE_TRANSFER_CAPABILITY})
        policy = enabled.build_server().policy
        assert set(policy.verb_uids) == set(before) | set(TRANSFER_VERBS_AUTH)
        for verb, allowed in policy.verb_uids.items():
            if verb in TRANSFER_VERBS_AUTH:
                assert allowed == {uids[Role.BALANCE]}
            elif verb == "introspect":
                assert allowed == before[verb] | {uids[Role.BALANCE]}
            else:
                assert allowed == before[verb], verb

        # The Balance uid introspects transfer tokens only (reads are off).
        payer = await new_payer(enabled, cfg, "unused")
        for capability in (BALANCE_READ_CAPABILITY, "infer", "cap", None):
            result = await enabled.introspect(ctx(cfg, Role.BALANCE), {
                "token": payer.token, "capability": capability, "source_ip": IP,
            })
            assert result["valid"] is False
        result = await enabled.introspect(ctx(cfg, Role.BALANCE), {
            "token": payer.token, "capability": BALANCE_TRANSFER_CAPABILITY, "source_ip": IP,
        })
        assert result["valid"] is True and result["account_id"] == payer.account_id
    finally:
        enabled.store.db.close()


@pytest.mark.parametrize("value", ["true", 1, None, False, [True]])
def test_enablement_requires_the_boolean_true(config, value):
    cfg = dataclasses.replace(config, raw={**config.raw, "balance": {"account_transfers": value}})
    assert not balance_account_transfers_enabled(cfg)
    with pytest.raises(ConfigError):
        check_account_transfers_config(cfg)
    auth = AuthService(cfg)
    try:
        assert auth.balance_transfers_enabled is False
        assert BALANCE_TRANSFER_CAPABILITY not in auth.optional_token_capabilities
    finally:
        auth.store.db.close()


def test_production_requires_an_exclusive_balance_uid(config):
    uids = distinct_uids()
    prod = enable(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    assert check_account_transfers_config(prod, process_uid=uids[Role.BALANCE]) == uids[Role.BALANCE]
    with pytest.raises(ConfigError):
        check_account_transfers_config(prod, process_uid=uids[Role.CAP])
    shared = dict(uids)
    shared[Role.BALANCE] = uids[Role.DASH]
    shared_cfg = dataclasses.replace(prod, service_uids=shared)
    with pytest.raises(ConfigError):
        check_account_transfers_config(shared_cfg, process_uid=uids[Role.DASH])
    auth = AuthService(shared_cfg)
    try:
        assert auth.balance_transfers_enabled is False
        assert auth.optional_token_capabilities == frozenset()
        assert not auth.build_server().policy.known_verb("transfer_reserve")
    finally:
        auth.store.db.close()


async def test_transfer_tokens_are_owner_issued_and_redacted(world):
    assert world.alice.token.startswith("cpbtx_")
    assert default_redactor.scrub_text(world.alice.token) == PLACEHOLDER
    store = world.auth.store
    cred = store.issue_refresh_credential(
        agent_id=world.alice.account_id, label="supervisor",
        account_id=world.alice.account_id, execution_id=world.alice.execution_id,
    )
    with pytest.raises(ValueError):
        store.refresh_access_tokens(
            credential=cred["credential"], capabilities=[BALANCE_TRANSFER_CAPABILITY],
            bound_ip=IP,
        )


# --------------------------------------------------------------------------
# The contract: one exact debit and credit, receipts, replay, conflict
# --------------------------------------------------------------------------


async def test_transfer_completes_exactly_once(world):
    amount = 2 * UNIT + 7
    ops, events = count(world.store, "operations"), count(world.store, "audit_outbox")
    view = await submit(world, world.alice, "t-1", amount)

    assert view["state"] == "completed" and view["final"] is True
    assert (view["amount"], view["precision"], view["asset_code"]) == (amount, 9, ASSET)
    assert type(view["amount"]) is int
    assert (view["payer_account_id"], view["payee_account_id"]) == ("wallet-a", "wallet-b")
    assert not FORBIDDEN_KEYS & set(view)
    assert world.alice.token not in json.dumps(view)

    assert bal(world, "wallet-a") == (10 * UNIT - amount, 0, 10 * UNIT - amount)
    assert bal(world, "wallet-b") == (3 * UNIT + amount, 0, 3 * UNIT + amount)
    # Existing evidence only: one hold and one capture, each with its event.
    assert count(world.store, "operations") == ops + 2
    assert count(world.store, "audit_outbox") == events + 2
    capture = world.store.get_operation(SYSTEM, view["operation_id"])
    assert (capture["op_type"], capture["amount"], capture["released_amount"]) == (
        "capture", amount, 0,
    )
    assert capture["category"] == "transfer"
    assert capture["refs"] == {"transfer_request": "t-1"}
    hold = world.store.get_hold(SYSTEM, view["hold_id"])
    assert (hold["status"], hold["amount"]) == ("captured", amount)

    row = auth_row(world, world.alice, "t-1")
    assert (row["state"], row["operation_id"], row["grant_id"]) == (
        "completed", view["operation_id"], world.grant["grant_id"],
    )
    limits = world.auth.store.transfer_limits(world.grant["grant_id"])
    assert (limits["committed_subunits"], limits["remaining_subunits"]) == (
        amount, 5 * UNIT - amount,
    )
    assert limits["invocations_used"] == 1
    assert_consistent(world)

    # Replay (lost response, restart): the same answer, nothing new, no
    # authority asked again.
    calls = list(world.authority.calls)
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    assert await submit(world, world.alice, "t-1", amount) == view
    assert await status(world, world.alice, "t-1") == view
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    assert world.authority.calls == calls


async def test_conflicting_retry_is_refused_and_changes_nothing(world):
    view = await submit(world, world.alice, "t-1", UNIT)
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    for kwargs in ({"amount": UNIT + 1}, {"to": "wallet-c"}, {"source": "wallet-a2"}):
        amount = kwargs.pop("amount", UNIT)
        err = await submit_error(world, world.alice, "t-1", amount, **kwargs)
        assert err.code == "conflict"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before
    assert await status(world, world.alice, "t-1") == view

    # Auth refuses a different intent under the same id on its own.
    row = world.store.db.execute("SELECT * FROM transfer_requests").fetchone()
    intent = world.transfers._intent(row)
    for changed in ({"amount": UNIT + 1}, {"payee_account_id": "wallet-c"},
                    {"execution_id": "other-execution"}):
        for call in (
            lambda i: world.auth.store.transfer_reserve(intent=i, token_id="x"),
            lambda i: world.auth.store.transfer_claim(intent=i),
            lambda i: world.auth.store.transfer_cancel(intent=i, reason="probe"),
        ):
            assert call({**intent, **changed})["outcome"] == "conflict"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before

    # Request ids are scoped to the paying account: Bob's "t-1" is his own
    # (and he has no transfer grant).
    other = await submit(world, world.bob, "t-1", UNIT, to="wallet-a")
    assert (other["state"], other["reason"]) == ("denied", "no_active_grant")


async def test_another_execution_of_the_same_account_is_another_intent(world):
    await submit(world, world.alice, "t-1", UNIT)
    with transaction(world.auth.store.db) as conn:
        execution = create_execution(conn, account_id=world.alice.account_id,
                                     resource_id=RESOURCE_ID)
    issued = await world.auth.issue_token(ctx(world.cfg, Role.DASH), {
        "capability": BALANCE_TRANSFER_CAPABILITY, "account_id": world.alice.account_id,
        "execution_id": execution, "bound_ip": IP,
    })
    err = await submit_error(world, world.alice, "t-1", UNIT, token=issued["token"])
    assert err.code == "conflict"
    # A fresh token of the SAME execution is the same intent.
    same = await world.auth.issue_token(ctx(world.cfg, Role.DASH), {
        "capability": BALANCE_TRANSFER_CAPABILITY, "account_id": world.alice.account_id,
        "execution_id": world.alice.execution_id, "bound_ip": IP,
    })
    assert (await submit(world, world.alice, "t-1", UNIT, token=same["token"]))["state"] == "completed"
    assert bal(world, "wallet-b")[0] == 3 * UNIT + UNIT


# --------------------------------------------------------------------------
# Authorization and identity
# --------------------------------------------------------------------------


async def test_no_grant_no_transfer(world):
    before = bal(world, "wallet-b"), bal(world, "wallet-a")
    view = await submit(world, world.bob, "b-1", UNIT, to="wallet-a")
    assert (view["state"], view["reason"], view["hold_id"]) == ("denied", "no_active_grant", None)
    assert (bal(world, "wallet-b"), bal(world, "wallet-a")) == before
    assert auth_row(world, world.bob, "b-1") is None  # refused reservations are not recorded
    assert_consistent(world)


async def test_identity_comes_from_a_transfer_token_only(world):
    cfg, auth, alice = world.cfg, world.auth, world.alice
    read = await auth.issue_token(ctx(cfg, Role.DASH), {
        "capability": BALANCE_READ_CAPABILITY, "account_id": alice.account_id,
        "execution_id": alice.execution_id, "bound_ip": IP,
    })
    infer = await auth.issue_token(ctx(cfg, Role.DASH), {
        "capability": "infer", "account_id": alice.account_id,
        "execution_id": alice.execution_id, "bound_ip": IP,
    })
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    for token in (read["token"], infer["token"], "cpbtx_" + "x" * 43, ""):
        err = await submit_error(world, alice, "t-x", UNIT, token=token)
        assert (err.code, err.detail) == ("unauthorized", "")
    with pytest.raises(RpcError) as excinfo:
        await world.transfers.transfer_submit(ctx(cfg, Role.DASH), {
            "token": alice.token, "source_ip": "10.0.0.9", "request_id": "t-x",
            "from_account_id": "wallet-a", "to_account_id": "wallet-b",
            "asset_code": ASSET, "amount": UNIT,
        })
    assert excinfo.value.code == "unauthorized"

    calls = list(world.authority.calls)
    for extra in ({"account_id": world.bob.account_id}, {"principal": "x"},
                  {"execution_id": "x"}, {"grant_id": world.grant["grant_id"]}):
        err = await submit_error(world, alice, "t-x", UNIT, **extra)
        assert err.code == "bad_request"
    # Not Alice's wallet: indistinguishable from a missing one; nothing recorded.
    for source in ("wallet-b", "wallet-none", "svc-revenue", f"issuance:{ASSET}"):
        err = await submit_error(world, alice, "t-x", UNIT, source=source)
        assert err.code in ("not_found", "bad_request"), source
    for to in ("svc-revenue", f"issuance:{ASSET}", "wallet-none", "wallet-a-other"):
        err = await submit_error(world, alice, "t-x", UNIT, to=to)
        assert err.code in ("invalid_recipient", "bad_request"), to
    err = await submit_error(world, alice, "t-x", UNIT, source="wallet-a-other", to="wallet-a")
    assert err.code in ("bad_request", "invalid_recipient")
    err = await submit_error(world, alice, "t-x", UNIT, to="wallet-a")
    assert err.code == "bad_request"  # payer and recipient must differ
    for amount in (1.0, 0.5, True, "1", 0, -1, 2**63, None):
        err = await submit_error(world, alice, "t-x", amount)
        assert err.code == "bad_request", amount
    for request_id in ("", "has:colon", "x" * 97, 12, None):
        err = await submit_error(world, alice, request_id, UNIT)
        assert err.code == "bad_request", request_id
    assert world.authority.calls == calls
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before


async def test_reads_and_transfers_stay_separate(world):
    """A read token cannot move money, and the read interface has no
    transfer verb (its own suite covers it); the transfer interface has no
    other verb."""
    server = build_transfer_server(
        world.transfers, world.cfg.paths.run_dir / "t.sock", caller_roles=(Role.DASH,),
    )
    assert set(server.policy.verb_uids) == set(TRANSFER_VERBS)
    for role in Role:
        for verb in TRANSFER_VERBS:
            assert server.policy.allows(verb, world.cfg.uid(role)) is (role is Role.DASH)
    for verb in ("issue", "hold", "capture", "void", "compensate", "transfer",
                 "define_asset", "open_account", "account_balance"):
        assert not server.policy.known_verb(verb)
    for roles in ((), (Role.BALANCE,), ("dash",)):
        with pytest.raises(ConfigError):
            build_transfer_server(world.transfers, world.cfg.paths.run_dir / "t.sock",
                                  caller_roles=roles)
    # The coordinator refuses a read-only connection.
    reader = BalanceStore.open_read_only(world.db_path)
    try:
        with pytest.raises(ConfigError):
            BalanceTransfers(reader, world.cfg, authority=world.authority)
    finally:
        reader.close()


# --------------------------------------------------------------------------
# Limits: exact subunits, invocations, asset, unsupported forms
# --------------------------------------------------------------------------


async def test_grant_limit_is_exact_and_released_on_refusal(world):
    grant = world.grant["grant_id"]
    assert (await submit(world, world.alice, "t-1", 3 * UNIT))["state"] == "completed"
    over = await submit(world, world.alice, "t-2", 2 * UNIT + 1)
    assert (over["state"], over["reason"]) == ("denied", "grant_exhausted")

    # A cancelled transfer releases its share of the limit.
    world.authority.faults["transfer_claim"] = ["down"]
    held = await submit(world, world.alice, "t-3", 2 * UNIT)
    assert held["state"] == "held"
    assert world.auth.store.transfer_limits(grant)["remaining_subunits"] == 0
    assert (await cancel(world, world.alice, "t-3"))["state"] == "cancelled"
    assert world.auth.store.transfer_limits(grant)["remaining_subunits"] == 2 * UNIT

    # Exactly up to the limit.
    assert (await submit(world, world.alice, "t-4", 2 * UNIT))["state"] == "completed"
    limits = world.auth.store.transfer_limits(grant)
    assert (limits["committed_subunits"], limits["remaining_subunits"]) == (5 * UNIT, 0)
    last = await submit(world, world.alice, "t-5", 1)
    assert last["reason"] == "grant_exhausted"
    assert bal(world, "wallet-a")[0] == 5 * UNIT
    assert_consistent(world)


async def test_invocations_expiry_and_asset_bind(world):
    await transfer_grant(world, world.bob, 100 * UNIT, max_invocations=1)
    assert (await submit(world, world.bob, "b-1", 1, to="wallet-c"))["state"] == "completed"
    second = await submit(world, world.bob, "b-2", 1, to="wallet-c")
    assert (second["state"], second["reason"]) == ("denied", "grant_exhausted")

    # A grant for another asset does not authorize this one.
    await world.auth.create_grant(ctx(world.cfg, Role.DASH), {
        "capability": BALANCE_TRANSFER_CAPABILITY, "account_id": world.carol.account_id,
        "asset_code": OTHER_ASSET, "max_total_subunits": UNIT,
    })
    world.store.issue(FUNDER, "fund-c", asset_code=ASSET, amount=UNIT,
                      to_account_id="wallet-c", funding_ref="funding-c")
    world.supply += UNIT
    view = await submit(world, world.carol, "c-1", 1, to="wallet-a")
    assert (view["state"], view["reason"]) == ("denied", "no_active_grant")

    # An expired grant authorizes nothing.
    with transaction(world.auth.store.db) as conn:
        conn.execute("UPDATE grants SET expires_at = '2000-01-01T00:00:00+00:00' "
                     "WHERE grant_id = ?", (world.grant["grant_id"],))
    view = await submit(world, world.alice, "t-1", 1)
    assert (view["state"], view["reason"]) == ("denied", "no_active_grant")
    assert_consistent(world)


async def test_unsupported_grant_forms_are_refused_not_ignored(world):
    dash = ctx(world.cfg, Role.DASH)
    base = {"capability": BALANCE_TRANSFER_CAPABILITY, "account_id": world.bob.account_id,
            "asset_code": ASSET, "max_total_subunits": UNIT}
    for bad in ({"max_spend_usd": 10.0}, {"delegatable": True}, {"scope": {"max": 1}},
                {"max_total_subunits": 1.5}, {"max_total_subunits": 0},
                {"max_total_subunits": True}, {"max_total_subunits": None},
                {"max_total_subunits": 2**63}, {"asset_code": "synth"},
                {"expires_in_days": 0}, {"max_invocations": -1}, {"note": "x"}):
        with pytest.raises(RpcError) as excinfo:
            await world.auth.create_grant(dash, {**base, **bad})
        assert excinfo.value.code == "bad_request", bad
    assert world.auth.store.db.execute(
        "SELECT COUNT(*) FROM grants WHERE account_id = ?", (world.bob.account_id,)
    ).fetchone()[0] == 0

    # Grants of the transfer capability written by other paths (legacy USD
    # ceiling, delegatable, no exact limit) are refused at use.
    store = world.auth.store
    store.create_grant(capability=BALANCE_TRANSFER_CAPABILITY, scope={},
                       created_by="OWNER", account_id=world.bob.account_id,
                       max_spend_usd=1000.0)
    delegatable = store.create_grant(capability=BALANCE_TRANSFER_CAPABILITY, scope={},
                                     created_by="OWNER", account_id=world.bob.account_id,
                                     delegatable=True)
    view = await submit(world, world.bob, "b-1", 1, to="wallet-c")
    assert (view["state"], view["reason"]) == ("denied", "unsupported_grant")
    assert bal(world, "wallet-b") == (3 * UNIT, 0, 3 * UNIT)

    # Delegating transfer authority is refused.
    with pytest.raises(ValueError):
        store.delegate_grant(actor_account_id=world.bob.account_id,
                             parent_grant_id=delegatable["grant_id"],
                             recipient_account_id=world.carol.account_id)
    with pytest.raises(ValueError):
        store.delegate_grant(actor_account_id=world.alice.account_id,
                             parent_grant_id=world.grant["grant_id"],
                             recipient_account_id=world.carol.account_id)
    assert world.auth.store.db.execute(
        "SELECT COUNT(*) FROM grants WHERE parent_grant_id IS NOT NULL"
    ).fetchone()[0] == 0
    assert_consistent(world)


# --------------------------------------------------------------------------
# Authority ordering: freeze, revocation, the single-use claim
# --------------------------------------------------------------------------


async def test_freeze_before_the_claim_voids_the_hold(world):
    world.authority.faults["transfer_claim"] = ["down"]
    view = await submit(world, world.alice, "t-1", 2 * UNIT)
    assert view["state"] == "held" and view["final"] is False
    assert bal(world, "wallet-a") == (10 * UNIT, 2 * UNIT, 8 * UNIT)

    world.auth.store.freeze("synthetic freeze", actor="OWNER")
    summary = await world.transfers.reconcile()
    assert summary == {"examined": 1, "resolved": 1, "unresolved": 0}
    row = world.transfers._row(world.alice.account_id, "t-1")
    assert (row["state"], row["reason"]) == ("denied", "frozen")
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert bal(world, "wallet-b") == (3 * UNIT, 0, 3 * UNIT)
    assert auth_row(world, world.alice, "t-1")["state"] == "denied"
    assert world.auth.store.transfer_limits(world.grant["grant_id"])["committed_subunits"] == 0

    # Unfreezing does not revive the denied claim.
    world.auth.store.unfreeze(actor="OWNER", reason="synthetic")
    intent = world.transfers._intent(row)
    assert world.auth.store.transfer_claim(intent=intent)["outcome"] == "denied"
    assert_consistent(world)


async def test_a_claim_made_before_a_freeze_completes(world):
    world.authority.faults["transfer_claim"] = ["lost"]
    view = await submit(world, world.alice, "t-1", 2 * UNIT)
    assert view["state"] == "held"  # the reply was lost; Balance does not know yet
    assert auth_row(world, world.alice, "t-1")["state"] == "claimed"

    world.auth.store.freeze("synthetic freeze", actor="OWNER")
    await world.transfers.reconcile()
    row = world.transfers._row(world.alice.account_id, "t-1")
    assert (row["state"], row["auth_finalized"]) == ("completed", 1)
    assert bal(world, "wallet-a") == (8 * UNIT, 0, 8 * UNIT)
    assert bal(world, "wallet-b") == (5 * UNIT, 0, 5 * UNIT)
    assert auth_row(world, world.alice, "t-1")["state"] == "completed"
    assert_consistent(world)


@pytest.mark.parametrize("revoke", ["grant", "execution", "tokens", "expiry"])
async def test_revocation_before_the_claim_denies(world, revoke):
    world.authority.faults["transfer_claim"] = ["down"]
    assert (await submit(world, world.alice, "t-1", UNIT))["state"] == "held"
    store = world.auth.store
    if revoke == "grant":
        store.revoke_grant(world.grant["grant_id"], "synthetic")
        reason = "grant_inactive"
    elif revoke == "execution":
        store.revoke_execution_credentials(execution_id=world.alice.execution_id,
                                           reason="synthetic")
        reason = "invalid_credential"
    elif revoke == "tokens":
        store.revoke_all_tokens("synthetic")
        reason = "invalid_credential"
    else:
        with transaction(store.db) as conn:
            conn.execute("UPDATE grants SET expires_at = '2000-01-01T00:00:00+00:00' "
                         "WHERE grant_id = ?", (world.grant["grant_id"],))
        reason = "grant_inactive"
    await world.transfers.reconcile()
    row = world.transfers._row(world.alice.account_id, "t-1")
    assert (row["state"], row["reason"]) == ("denied", reason)
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert_consistent(world)


async def test_a_claim_is_single_use_and_for_one_intent(world):
    world.authority.faults["transfer_claim"] = ["lost"]
    await submit(world, world.alice, "t-1", UNIT)
    row = world.transfers._row(world.alice.account_id, "t-1")
    intent = world.transfers._intent(row)
    first = auth_row(world, world.alice, "t-1")
    # Asking again returns the same claim; it is not re-made.
    again = world.auth.store.transfer_claim(intent=intent)
    assert (again["outcome"], again["reservation_id"]) == ("claimed", first["reservation_id"])
    assert auth_row(world, world.alice, "t-1")["claimed_at"] == first["claimed_at"]
    # The claim is no permission for another request or another amount.
    assert world.auth.store.transfer_claim(intent={**intent, "request_id": "t-2"})["outcome"] == "unknown"
    assert world.auth.store.transfer_claim(intent={**intent, "amount": 2 * UNIT})["outcome"] == "conflict"
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(world.auth.store.db) as conn:
            conn.execute("UPDATE transfer_authorizations SET state = 'reserved'")
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(world.auth.store.db) as conn:
            conn.execute("UPDATE transfer_authorizations SET amount = amount + 1")
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(world.auth.store.db) as conn:
            conn.execute("DELETE FROM transfer_authorizations")
    await world.transfers.reconcile()
    assert world.transfers._row(world.alice.account_id, "t-1")["state"] == "completed"


async def test_old_reservations_never_expire_on_a_timer(world):
    world.authority.faults["transfer_claim"] = ["down"]
    await submit(world, world.alice, "t-1", UNIT)
    # Age the row (test-only: the guards are dropped in this disposable
    # database to do so; they are recreated when the store is next opened).
    with transaction(world.auth.store.db) as conn:
        conn.execute("DROP TRIGGER transfer_auth_identity_immutable")
        conn.execute("DROP TRIGGER transfer_auth_transitions")
        conn.execute("UPDATE transfer_authorizations SET created_at = '2000-01-01T00:00:00+00:00'")
    # The legacy reservation sweep (RESERVATION_TTL_SECONDS) runs and leaves it.
    assert RESERVATION_TTL_SECONDS > 0
    world.auth.store.reserve(capability="fetch", amount_usd=0.0)
    assert auth_row(world, world.alice, "t-1")["state"] == "reserved"
    await world.transfers.reconcile()
    assert world.transfers._row(world.alice.account_id, "t-1")["state"] == "completed"


# --------------------------------------------------------------------------
# Unknown outcomes, cancellation, recovery
# --------------------------------------------------------------------------


async def test_lost_reservation_reply_is_recovered_once(world):
    world.authority.faults["transfer_reserve"] = ["lost"]
    view = await submit(world, world.alice, "t-1", UNIT)
    assert view["state"] == "reserving"
    assert auth_row(world, world.alice, "t-1")["state"] == "reserved"
    assert bal(world, "wallet-a")[1] == 0  # no hold before the reservation is known

    assert (await submit(world, world.alice, "t-1", UNIT))["state"] == "completed"
    assert world.auth.store.db.execute(
        "SELECT COUNT(*) FROM transfer_authorizations"
    ).fetchone()[0] == 1
    assert world.auth.store.transfer_limits(world.grant["grant_id"])["invocations_used"] == 1
    assert bal(world, "wallet-b")[0] == 4 * UNIT
    assert_consistent(world)


async def test_unavailable_authority_never_releases_funds(world):
    world.authority.faults["transfer_reserve"] = ["down"]
    view = await submit(world, world.alice, "t-1", UNIT)
    assert (view["state"], view["hold_id"]) == ("reserving", None)
    assert auth_row(world, world.alice, "t-1") is None

    world.authority.faults["transfer_claim"] = ["down"] * 4
    assert (await submit(world, world.alice, "t-1", UNIT))["state"] == "held"
    for _ in range(3):
        summary = await world.transfers.reconcile()
        assert summary["unresolved"] == 1
        assert bal(world, "wallet-a") == (10 * UNIT, UNIT, 9 * UNIT)
        assert world.transfers._row(world.alice.account_id, "t-1")["state"] == "held"
        assert auth_row(world, world.alice, "t-1")["state"] == "reserved"
        assert_consistent(world)

    assert (await world.transfers.reconcile())["resolved"] == 1
    assert bal(world, "wallet-a") == (9 * UNIT, 0, 9 * UNIT)
    assert_consistent(world)


async def test_lost_completion_reply_is_retried_without_moving_money_again(world):
    world.authority.faults["transfer_complete"] = ["down", "lost"]
    view = await submit(world, world.alice, "t-1", UNIT)
    assert view["state"] == "completed"
    assert world.transfers._row(world.alice.account_id, "t-1")["auth_finalized"] == 0
    assert (await world.transfers.reconcile())["unresolved"] == 1  # "lost": Auth has it
    assert auth_row(world, world.alice, "t-1")["state"] == "completed"
    assert (await world.transfers.reconcile())["resolved"] == 1
    assert world.transfers._row(world.alice.account_id, "t-1")["auth_finalized"] == 1
    assert bal(world, "wallet-b")[0] == 4 * UNIT
    assert count(world.store, "operations") == 2 + 2  # two fundings, one hold, one capture
    assert_consistent(world)


async def test_cancel_an_unclaimed_transfer(world):
    world.authority.faults["transfer_claim"] = ["down"]
    assert (await submit(world, world.alice, "t-1", 2 * UNIT))["state"] == "held"
    view = await cancel(world, world.alice, "t-1")
    assert (view["state"], view["reason"], view["final"]) == (
        "cancelled", "cancelled_by_payer", True,
    )
    assert view["void_operation_id"] is not None and view["operation_id"] is None
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert auth_row(world, world.alice, "t-1")["state"] == "cancelled"
    # Nothing can claim it any more.
    row = world.transfers._row(world.alice.account_id, "t-1")
    assert world.auth.store.transfer_claim(intent=world.transfers._intent(row))["outcome"] == "cancelled"
    assert await cancel(world, world.alice, "t-1") == view
    assert await submit(world, world.alice, "t-1", 2 * UNIT) == view
    # Another account cannot see or cancel it.
    with pytest.raises(RpcError) as excinfo:
        await cancel(world, world.bob, "t-1")
    assert excinfo.value.code == "not_found"
    assert_consistent(world)


async def test_cancel_after_the_claim_completes_instead(world):
    world.authority.faults["transfer_claim"] = ["lost"]
    assert (await submit(world, world.alice, "t-1", 2 * UNIT))["state"] == "held"
    view = await cancel(world, world.alice, "t-1")
    assert view["state"] == "completed"
    assert bal(world, "wallet-b")[0] == 5 * UNIT
    assert_consistent(world)


async def test_lost_cancel_reply_keeps_the_hold_until_resolved(world):
    world.authority.faults["transfer_claim"] = ["down"]
    await submit(world, world.alice, "t-1", 2 * UNIT)
    world.authority.faults["transfer_cancel"] = ["lost"]
    view = await cancel(world, world.alice, "t-1")
    assert view["state"] == "cancelling"
    assert auth_row(world, world.alice, "t-1")["state"] == "cancelled"
    assert bal(world, "wallet-a") == (10 * UNIT, 2 * UNIT, 8 * UNIT)  # still held
    await world.transfers.reconcile()
    assert world.transfers._row(world.alice.account_id, "t-1")["state"] == "cancelled"
    assert bal(world, "wallet-a") == (10 * UNIT, 0, 10 * UNIT)
    assert_consistent(world)


async def test_cancel_before_auth_saw_the_reservation_leaves_a_tombstone(world):
    world.authority.faults["transfer_reserve"] = ["down"]
    await submit(world, world.alice, "t-1", UNIT)
    view = await cancel(world, world.alice, "t-1")
    assert view["state"] == "cancelled"
    tomb = auth_row(world, world.alice, "t-1")
    assert (tomb["state"], tomb["token_id"], tomb["grant_id"]) == ("cancelled", None, None)
    # A reservation arriving late cannot revive it.
    row = world.transfers._row(world.alice.account_id, "t-1")
    intent = world.transfers._intent(row)
    late = world.auth.store.transfer_reserve(intent=intent, token_id=row["token_id"])
    assert late["outcome"] == "cancelled"
    assert world.auth.store.transfer_limits(world.grant["grant_id"])["invocations_used"] == 0
    assert_consistent(world)


async def test_funds_checked_before_and_at_the_hold(world):
    before = snapshot_balance(world.store), snapshot_auth(world.auth)
    err = await submit_error(world, world.alice, "t-1", 10 * UNIT + 1)
    assert err.code == "insufficient_funds"
    assert (snapshot_balance(world.store), snapshot_auth(world.auth)) == before

    # Funds leave after the intent was recorded: the hold is refused, the
    # authority reservation is cancelled, nothing moves.
    world.authority.faults["transfer_reserve"] = ["down"]
    assert (await submit(world, world.alice, "t-1", 2 * UNIT))["state"] == "reserving"
    world.store.transfer(TrustedCaller(world.alice.account_id), "drain",
                         from_account_id="wallet-a", to_account_id="wallet-a2",
                         amount=9 * UNIT)
    view = await submit(world, world.alice, "t-1", 2 * UNIT)
    assert (view["state"], view["reason"], view["hold_id"]) == (
        "cancelled", "insufficient_funds", None,
    )
    assert auth_row(world, world.alice, "t-1")["state"] == "cancelled"
    assert world.auth.store.transfer_limits(world.grant["grant_id"])["committed_subunits"] == 0
    assert bal(world, "wallet-a") == (UNIT, 0, UNIT)
    assert_consistent(world)


async def test_recovery_after_restart(world):
    world.authority.faults["transfer_reserve"] = ["down"]
    await submit(world, world.alice, "t-1", UNIT)            # reserving, Auth unaware
    world.authority.faults["transfer_claim"] = ["lost"]
    await submit(world, world.alice, "t-2", UNIT)            # held, Auth claimed
    world.authority.faults["transfer_claim"] = ["down"]
    await submit(world, world.alice, "t-3", UNIT)            # held, Auth reserved
    world.authority.faults["transfer_cancel"] = ["down"]
    await cancel(world, world.alice, "t-3")                  # cancelling
    assert bal(world, "wallet-a") == (10 * UNIT, 2 * UNIT, 8 * UNIT)

    # Both processes restart on the same databases.
    world.store.close()
    world.auth.store.db.close()
    world.auth = AuthService(world.cfg)
    open_world(world)
    summary = await world.transfers.reconcile()
    assert summary == {"examined": 3, "resolved": 3, "unresolved": 0}
    states = {
        rid: world.transfers._row(world.alice.account_id, rid)["state"]
        for rid in ("t-1", "t-2", "t-3")
    }
    assert states == {"t-1": "completed", "t-2": "completed", "t-3": "cancelled"}
    assert bal(world, "wallet-a") == (8 * UNIT, 0, 8 * UNIT)
    assert bal(world, "wallet-b") == (5 * UNIT, 0, 5 * UNIT)
    assert (await world.transfers.reconcile())["examined"] == 0
    assert_consistent(world)


async def test_reconcile_with_transfers_disabled_releases_nothing(world):
    world.authority.faults["transfer_claim"] = ["down"]
    await submit(world, world.alice, "t-1", UNIT)
    # Auth restarted without the opt-in: its transfer verbs do not exist.
    world.auth.store.db.close()
    raw = {k: v for k, v in world.cfg.raw.items() if k != "balance"}
    world.auth = AuthService(dataclasses.replace(world.cfg, raw=raw))
    world.authority.service = world.auth
    assert (await world.transfers.reconcile())["unresolved"] == 1
    assert world.transfers._row(world.alice.account_id, "t-1")["state"] == "held"
    assert bal(world, "wallet-a") == (10 * UNIT, UNIT, 9 * UNIT)
    assert_consistent(world)


# --------------------------------------------------------------------------
# Concurrency
# --------------------------------------------------------------------------


async def test_concurrent_transfers_respect_the_limit(world):
    results = await asyncio.gather(*(
        submit(world, world.alice, f"c-{i}", UNIT) for i in range(12)
    ))
    states = [r["state"] for r in results]
    assert states.count("completed") == 5
    assert all(r["reason"] == "grant_exhausted" for r in results if r["state"] != "completed")
    assert bal(world, "wallet-a") == (5 * UNIT, 0, 5 * UNIT)
    assert bal(world, "wallet-b") == (8 * UNIT, 0, 8 * UNIT)
    assert_consistent(world)


async def test_concurrent_transfers_respect_available_funds(world):
    await transfer_grant(world, world.bob, 100 * UNIT)
    results = await asyncio.gather(*(
        submit(world, world.bob, f"f-{i}", UNIT, to="wallet-c") for i in range(5)
    ), return_exceptions=True)
    completed = [r for r in results if isinstance(r, dict) and r["state"] == "completed"]
    assert len(completed) == 3
    for r in results:
        if isinstance(r, RpcError):
            assert r.code == "insufficient_funds"
        elif r["state"] != "completed":
            assert (r["state"], r["reason"]) == ("cancelled", "insufficient_funds")
    assert bal(world, "wallet-b") == (0, 0, 0)
    assert bal(world, "wallet-c") == (3 * UNIT, 0, 3 * UNIT)
    assert world.auth.store.db.execute(
        "SELECT COUNT(*) FROM transfer_authorizations WHERE state IN ('reserved', 'claimed')"
    ).fetchone()[0] == 0
    assert_consistent(world)


async def test_concurrent_duplicates_move_money_once(world):
    results = await asyncio.gather(*(
        submit(world, world.alice, "same", 2 * UNIT) for _ in range(6)
    ))
    finals = {r["operation_id"] for r in results if r["state"] == "completed"}
    assert len(finals) == 1
    # Every caller converges on the one completed transfer.
    assert (await status(world, world.alice, "same"))["state"] == "completed"
    assert bal(world, "wallet-b")[0] == 5 * UNIT
    assert world.store.db.execute(
        "SELECT COUNT(*) FROM operations WHERE op_type = 'capture'"
    ).fetchone()[0] == 1
    assert_consistent(world)


# --------------------------------------------------------------------------
# Durable records and prior behaviour
# --------------------------------------------------------------------------


async def test_transfer_records_are_immutable(world):
    await submit(world, world.alice, "t-1", UNIT)
    db = world.store.db
    for sql in (
        "UPDATE transfer_requests SET amount = amount + 1",
        "UPDATE transfer_requests SET payee_account_id = 'wallet-c'",
        "UPDATE transfer_requests SET state = 'cancelled'",
        "UPDATE transfer_requests SET capture_operation_id = NULL",
        "UPDATE transfer_requests SET auth_finalized = 0",
        "DELETE FROM transfer_requests",
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(db) as conn:
                conn.execute(sql)
    assert_consistent(world)


def test_version_1_balance_database_gains_transfers(tmp_path):
    path = tmp_path / "balance.db"
    store = BalanceStore(path)
    store.define_asset(ADMIN, ASSET)
    store.open_account(ADMIN, "wallet-x", asset_code=ASSET, owner_ref="someone")
    store.issue(FUNDER, "fund-x", asset_code=ASSET, amount=UNIT,
                to_account_id="wallet-x", funding_ref="funding-x")
    with transaction(store.db) as conn:
        for name in ("transfer_requests_no_delete", "transfer_requests_terminal",
                     "transfer_requests_transitions", "transfer_requests_links_set_once",
                     "transfer_requests_identity_immutable"):
            conn.execute(f"DROP TRIGGER {name}")
        conn.execute("DROP INDEX ix_transfer_requests_state")
        conn.execute("DROP TABLE transfer_requests")
        conn.execute("PRAGMA user_version = 1")
    store.close()

    reopened = BalanceStore(path)
    try:
        assert reopened.db.execute("PRAGMA user_version").fetchone()[0] == 2
        assert reopened.db.execute("SELECT COUNT(*) FROM transfer_requests").fetchone()[0] == 0
        assert reopened.get_balance(SYSTEM, "wallet-x")["posted"] == UNIT
        assert reopened.verify()["ok"] is True
    finally:
        reopened.close()
    BalanceStore.open_read_only(path).close()


def test_intent_digest_binds_every_field():
    intent = {
        "account_id": "acct-1", "execution_id": "exec-1", "request_id": "r-1",
        "payer_account_id": "wallet-a", "payee_account_id": "wallet-b",
        "asset_code": ASSET, "amount": 5,
    }
    digest = intent_digest(intent)
    assert intent_digest(dict(intent)) == digest
    for key, value in (("account_id", "acct-2"), ("execution_id", "exec-2"),
                       ("request_id", "r-2"), ("payer_account_id", "wallet-c"),
                       ("payee_account_id", "wallet-c"), ("asset_code", OTHER_ASSET),
                       ("amount", 6)):
        assert intent_digest({**intent, key: value}) != digest, key
    for bad in ({"amount": 5.0}, {"amount": True}, {"amount": 0}, {"extra": 1},
                {"payee_account_id": "wallet-a"}):
        with pytest.raises(ValueError):
            intent_digest({**intent, **bad})


async def test_authority_events_carry_no_amounts(world):
    await submit(world, world.alice, "t-1", 2 * UNIT + 7)
    rows = world.auth.store.db.execute(
        "SELECT event_type, payload FROM audit_outbox WHERE event_type LIKE 'auth.transfer_%' "
        "ORDER BY stream_seq"
    ).fetchall()
    assert [r["event_type"] for r in rows] == [
        "auth.transfer_reserved", "auth.transfer_claimed", "auth.transfer_completed",
    ]
    for r in rows:
        text = r["payload"]
        assert str(2 * UNIT + 7) not in text
        assert "wallet-" not in text and ASSET not in text
        assert world.alice.token not in text


# --------------------------------------------------------------------------
# Real sockets (development config: plumbing, not isolation)
# --------------------------------------------------------------------------


async def test_transfer_over_real_sockets_in_development(config, tmp_path):
    cfg = enable(config)  # every role is the current uid here
    auth = AuthService(cfg)
    auth_server = auth.build_server()
    await auth_server.start()
    store = BalanceStore(tmp_path / "balance" / "balance.db")
    server = None
    try:
        rpc = RpcClient(cfg.paths.auth_socket)
        accounts = []
        for _ in range(2):
            account = (await rpc.call("create_account"))["account_id"]
            execution = (await rpc.call(
                "create_execution", account_id=account, resource_id=RESOURCE_ID,
            ))["execution_id"]
            accounts.append((account, execution))
        (payer, payer_exec), (payee, _) = accounts
        token = (await rpc.call(
            "issue_token", capability=BALANCE_TRANSFER_CAPABILITY, account_id=payer,
            execution_id=payer_exec, bound_ip=IP,
        ))["token"]
        await rpc.call("create_grant", capability=BALANCE_TRANSFER_CAPABILITY,
                       account_id=payer, asset_code=ASSET, max_total_subunits=2 * UNIT)

        store.define_asset(ADMIN, ASSET)
        store.open_account(ADMIN, "wallet-p", asset_code=ASSET, owner_ref=payer)
        store.open_account(ADMIN, "wallet-q", asset_code=ASSET, owner_ref=payee)
        store.issue(FUNDER, "fund-p", asset_code=ASSET, amount=3 * UNIT,
                    to_account_id="wallet-p", funding_ref="funding-p")

        transfers = BalanceTransfers(store, cfg)  # real AuthClient on the auth socket
        socket_path = cfg.paths.run_dir / "balance-transfer.sock"
        server = build_transfer_server(transfers, socket_path, caller_roles=(Role.DASH,))
        await server.start()
        client = RpcClient(socket_path)
        args = dict(token=token, source_ip=IP, request_id="s-1", from_account_id="wallet-p",
                    to_account_id="wallet-q", asset_code=ASSET, amount=UNIT + 1)

        # Auth down: identity cannot be checked, so nothing is recorded or held.
        await auth_server.stop()
        with pytest.raises(RpcError) as excinfo:
            await client.call("transfer_submit", **args)
        assert excinfo.value.code == "auth_unavailable"
        assert store.db.execute("SELECT COUNT(*) FROM transfer_requests").fetchone()[0] == 0

        await auth_server.start()
        view = await client.call("transfer_submit", **args)
        assert (view["state"], view["amount"]) == ("completed", UNIT + 1)
        assert await client.call("transfer_submit", **args) == view
        assert store.get_balance(SYSTEM, "wallet-q")["posted"] == UNIT + 1
        with pytest.raises(RpcError) as excinfo:
            await client.call("issue", token=token, source_ip=IP)
        assert excinfo.value.code == "denied"
        assert store.verify()["ok"] is True
        assert transfers.verify_transfers()["ok"] is True
    finally:
        if server is not None:
            await server.stop()
        store.close()
        await auth_server.stop()
        auth.store.db.close()
