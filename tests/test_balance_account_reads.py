"""Account-scoped, read-only Balance reads bound to Account & Authority identity.

Everything is synthetic: generated Auth account ids, a fictional asset code,
invented wallet ids, synthetic uids and loopback IPs. No real funds, no
deployment, no service accounts, no configuration activation.

Two harnesses, as in tests/test_balance_log_integration.py:

* Distinct synthetic uids, with Auth's handlers called directly with a
  kernel-shaped CallContext (DirectAuth below mirrors what the RpcServer and
  AuthClient do). This is where the uid rules are shown.
* Real unix sockets in the development config, where every role is the
  current uid. That shows the transport, outage and restart handling. It is
  not evidence of production isolation, which depends on real, separately
  provisioned unix users.
"""

from __future__ import annotations

import dataclasses
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import pytest
import yaml

from common.clients import AuthClient, Introspection
from common.config import (
    BALANCE_READ_CAPABILITY,
    ConfigError,
    Mode,
    Role,
    balance_account_reads_enabled,
)
from common.dbutil import transaction
from common.redact import PLACEHOLDER, default_redactor
from common.sockrpc import CallContext, RpcClient, RpcError
from services.auth_service.accounts import create_account, create_execution
from services.auth_service.service import AuthService
from services.auth_service.store import OPTIONAL_TOKEN_PREFIXES, TOKEN_PREFIXES
from services.balance_service.account_reads import (
    INITIATOR_RECEIPT_FIELDS,
    OPTIONAL_SHARED_FIELDS,
    READ_VERBS,
    SHARED_RECEIPT_FIELDS,
    BalanceAccountReads,
    build_read_server,
    check_account_reads_config,
)
from services.balance_service.amounts import SQLITE_INT_MAX
from services.balance_service.errors import NotAuthorized, SchemaError
from services.balance_service.store import (
    CAP_ISSUE,
    CAP_SETUP,
    BalanceStore,
    TrustedCaller,
)

ROOT = Path(__file__).resolve().parent.parent
RESOURCE_ID = "synthetic-host-1"
ASSET = "SYNTH"
UNIT = 10**9
BIG = SQLITE_INT_MAX - 10 * UNIT
IP = "127.0.0.1"

ADMIN = TrustedCaller("synthetic-owner", capabilities=frozenset({CAP_SETUP}))
FUNDER = TrustedCaller(
    "synthetic-funding-system", actor="synthetic-owner", capabilities=frozenset({CAP_ISSUE}),
)

#: Must never appear in any read response.
FORBIDDEN_KEYS = frozenset({
    "initiator", "actor", "owner_ref", "kind", "posting_id", "event_id",
    "funding_ref", "request_digest", "token", "token_id", "execution_id",
})
BALANCE_KEYS = {"account_id", "asset_code", "precision", "posted", "held", "available"}
PARTICIPANT_KEYS = set(SHARED_RECEIPT_FIELDS) | {"precision", "relation"}
INITIATOR_KEYS = PARTICIPANT_KEYS | set(INITIATOR_RECEIPT_FIELDS)
LEDGER_TABLES = (
    "assets", "accounts", "balances", "operations", "postings", "posting_lines", "holds",
    "audit_outbox",
)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def distinct_uids() -> dict[Role, int]:
    return {role: 21_000 + i for i, role in enumerate(Role)}


def enable(cfg, **balance):
    raw = dict(cfg.raw)
    raw["resources"] = {RESOURCE_ID: {"type": "agent_host"}}
    raw["balance"] = {"account_reads": True, **balance}
    return dataclasses.replace(cfg, raw=raw)


def without_balance(cfg):
    return dataclasses.replace(cfg, raw={k: v for k, v in cfg.raw.items() if k != "balance"})


def ctx(cfg, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


class DirectAuth:
    """Reaches Auth's `introspect` handler as the given uid, applying Auth's
    own uid policy first, and fails closed exactly like AuthClient: a denied
    or unreachable Auth answers `auth_unavailable`."""

    def __init__(self, service: AuthService, caller: CallContext) -> None:
        self.service = service
        self.caller = caller
        self.calls = 0

    async def introspect(self, token, *, capability, source_ip):
        self.calls += 1
        if not self.service.build_server().policy.allows("introspect", self.caller.uid):
            return Introspection(valid=False, reason="auth_unavailable")
        result = await self.service.introspect(
            self.caller, {"token": token, "capability": capability, "source_ip": source_ip},
        )
        return Introspection(**result)


@dataclass
class Identity:
    account_id: str
    execution_id: str
    token: str
    wallet: str


async def new_identity(auth: AuthService, cfg, wallet: str) -> Identity:
    with transaction(auth.store.db) as conn:
        account_id = create_account(conn, created_by="OWNER")
        execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
    issued = await auth.issue_token(ctx(cfg, Role.DASH), {
        "capability": BALANCE_READ_CAPABILITY, "account_id": account_id,
        "execution_id": execution_id, "bound_ip": IP,
    })
    return Identity(account_id, execution_id, issued["token"], wallet)


def populate(store: BalanceStore, alice: Identity, bob: Identity, carol: Identity) -> dict:
    store.define_asset(ADMIN, ASSET)
    for who in (alice, bob, carol):
        store.open_account(ADMIN, who.wallet, asset_code=ASSET, owner_ref=who.account_id)
    store.open_account(
        ADMIN, "svc-revenue", asset_code=ASSET, owner_ref="synthetic-service", kind="system",
    )
    a = TrustedCaller(alice.account_id)
    r = {}
    r["fund_a"] = store.issue(
        FUNDER, "fund-a", asset_code=ASSET, amount=5 * UNIT + 123_456_789,
        to_account_id=alice.wallet, funding_ref="funding-a",
    )
    r["fund_b"] = store.issue(
        FUNDER, "fund-b", asset_code=ASSET, amount=BIG,
        to_account_id=bob.wallet, funding_ref="funding-b",
    )
    r["pay"] = store.transfer(
        a, "pay-1", from_account_id=alice.wallet, to_account_id=bob.wallet,
        amount=UNIT + 1, refs={"invoice": "inv-0001"},
    )
    r["hold"] = store.hold(
        a, "hold-1", from_account_id=alice.wallet, payee_account_id=carol.wallet, amount=2 * UNIT,
    )
    r["capture"] = store.capture(a, "cap-1", hold_id=r["hold"]["hold_id"], amount=UNIT + 5)
    return r


def snapshot(store: BalanceStore) -> dict[str, list[tuple]]:
    return {
        table: [tuple(row) for row in store.db.execute(f"SELECT * FROM {table} ORDER BY rowid")]
        for table in LEDGER_TABLES
    }


async def read(w, verb: str, who, **args):
    token = who.token if isinstance(who, Identity) else who
    handler = getattr(w.reads, verb)
    return await handler(ctx(w.cfg, Role.DASH), {"token": token, "source_ip": IP, **args})


async def read_error(w, verb: str, who, **args) -> RpcError:
    with pytest.raises(RpcError) as excinfo:
        await read(w, verb, who, **args)
    return excinfo.value


def assert_private(view: dict, *others: Identity) -> None:
    assert not FORBIDDEN_KEYS & set(view)
    text = json.dumps(view)
    for other in others:
        assert other.account_id not in text
        assert other.token not in text


@pytest.fixture
async def world(config, tmp_path):
    cfg = enable(dataclasses.replace(config, service_uids=distinct_uids()))
    auth = AuthService(cfg)
    alice = await new_identity(auth, cfg, "wallet-a")
    bob = await new_identity(auth, cfg, "wallet-b")
    carol = await new_identity(auth, cfg, "wallet-c")

    db_path = tmp_path / "balance" / "balance.db"
    writer = BalanceStore(db_path)
    receipts = populate(writer, alice, bob, carol)
    reader = BalanceStore.open_read_only(db_path)
    authority = DirectAuth(auth, ctx(cfg, Role.BALANCE))
    reads = BalanceAccountReads(reader, cfg, authority=authority)
    w = SimpleNamespace(
        cfg=cfg, auth=auth, alice=alice, bob=bob, carol=carol, db_path=db_path,
        writer=writer, reader=reader, authority=authority, reads=reads, receipts=receipts,
    )
    yield w
    w.reader.close()
    w.writer.close()
    w.auth.store.db.close()


# --------------------------------------------------------------------------
# Default configuration and permissions are unchanged
# --------------------------------------------------------------------------


def test_shipped_config_does_not_enable_account_reads(config, tmp_path):
    raw = yaml.safe_load((ROOT / "control-plane/policy/control_plane.yaml").read_text())
    assert "balance" not in raw
    assert "balance" not in (raw.get("service_users") or {})
    assert not balance_account_reads_enabled(config)
    assert set(TOKEN_PREFIXES) == {"infer", "fetch", "cap", "pkg", "git"}
    assert BALANCE_READ_CAPABILITY not in TOKEN_PREFIXES
    # Opt-in capabilities only: reads, and (since internal transfers,
    # fixed-price purchases and metered settlement) the separate transfer,
    # purchase and metered capabilities. None is enabled by the shipped config.
    assert set(OPTIONAL_TOKEN_PREFIXES) == {
        BALANCE_READ_CAPABILITY, "balance_transfer", "balance_purchase", "balance_metered",
    }

    with pytest.raises(ConfigError):
        check_account_reads_config(config)
    BalanceStore(tmp_path / "b.db").close()
    reader = BalanceStore.open_read_only(tmp_path / "b.db")
    try:
        with pytest.raises(ConfigError):
            BalanceAccountReads(reader, config)
    finally:
        reader.close()


async def test_auth_policy_and_token_issue_unchanged_unless_enabled(config):
    uids = distinct_uids()
    base = dataclasses.replace(config, service_uids=uids)
    base = dataclasses.replace(base, raw={**base.raw, "resources": {RESOURCE_ID: {"type": "agent_host"}}})
    disabled = AuthService(base)
    try:
        assert disabled.balance_reader_uid is None
        assert disabled.optional_token_capabilities == frozenset()
        policy = disabled.build_server().policy
        readers = base.uids(Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.DASH, Role.KILLSWITCH)
        assert policy.verb_uids["introspect"] == readers
        for verb, allowed in policy.verb_uids.items():
            assert uids[Role.BALANCE] not in allowed, verb

        with transaction(disabled.store.db) as conn:
            account_id = create_account(conn, created_by="OWNER")
            execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)
        with pytest.raises(RpcError) as excinfo:
            await disabled.issue_token(ctx(base, Role.DASH), {
                "capability": BALANCE_READ_CAPABILITY, "account_id": account_id,
                "execution_id": execution_id, "bound_ip": IP,
            })
        assert excinfo.value.code == "bad_request"
        assert disabled.store.db.execute(
            "SELECT COUNT(*) FROM tokens WHERE capability = ?", (BALANCE_READ_CAPABILITY,)
        ).fetchone()[0] == 0
        disabled_verbs = dict(policy.verb_uids)
    finally:
        disabled.store.db.close()

    enabled_cfg = enable(base)
    enabled = AuthService(enabled_cfg)
    try:
        policy = enabled.build_server().policy
        assert set(policy.verb_uids) == set(disabled_verbs)
        for verb, allowed in policy.verb_uids.items():
            if verb == "introspect":
                # Exactly one added permission: the Balance uid may introspect.
                assert allowed == disabled_verbs[verb] | {uids[Role.BALANCE]}
            else:
                assert allowed == disabled_verbs[verb], verb
                assert not policy.allows(verb, uids[Role.BALANCE])
    finally:
        enabled.store.db.close()


@pytest.mark.parametrize("value", ["true", 1, None, False, "yes", [True]])
def test_enablement_requires_the_boolean_true(config, value):
    cfg = dataclasses.replace(config, raw={**config.raw, "balance": {"account_reads": value}})
    assert not balance_account_reads_enabled(cfg)
    with pytest.raises(ConfigError):
        check_account_reads_config(cfg)
    auth = AuthService(cfg)
    try:
        assert auth.balance_reader_uid is None
        assert auth.optional_token_capabilities == frozenset()
    finally:
        auth.store.db.close()


def test_enablement_requires_the_balance_role(config):
    uids = {role: uid for role, uid in distinct_uids().items() if role is not Role.BALANCE}
    cfg = enable(dataclasses.replace(config, service_uids=uids))
    assert not balance_account_reads_enabled(cfg)
    with pytest.raises(ConfigError) as excinfo:
        check_account_reads_config(cfg)
    assert "service_users.balance" in str(excinfo.value)
    auth = AuthService(cfg)
    try:
        assert auth.balance_reader_uid is None
    finally:
        auth.store.db.close()


def test_production_requires_a_dedicated_balance_uid(config):
    uids = distinct_uids()
    prod = enable(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    assert check_account_reads_config(prod, process_uid=uids[Role.BALANCE]) == uids[Role.BALANCE]
    with pytest.raises(ConfigError):
        check_account_reads_config(prod, process_uid=uids[Role.CAP])
    shared = dict(uids)
    shared[Role.BALANCE] = uids[Role.CAP]
    with pytest.raises(ConfigError) as excinfo:
        check_account_reads_config(
            dataclasses.replace(prod, service_uids=shared), process_uid=uids[Role.CAP],
        )
    assert "shared" in str(excinfo.value)


async def test_auth_refuses_the_opt_in_in_production_with_a_shared_balance_uid(config):
    uids = distinct_uids()
    readers = {uids[r] for r in (Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.DASH,
                                 Role.KILLSWITCH)}
    shared = dict(uids)
    shared[Role.BALANCE] = uids[Role.CAP]
    log_shared = dict(uids)
    log_shared[Role.BALANCE] = uids[Role.LOG]  # not an introspect reader, still shared

    exclusive = enable(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    auth = AuthService(exclusive)
    try:
        assert auth.balance_reader_uid == uids[Role.BALANCE]
        assert auth.optional_token_capabilities == frozenset({BALANCE_READ_CAPABILITY})
    finally:
        auth.store.db.close()

    for service_uids in (shared, log_shared):
        cfg = enable(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=service_uids))
        auth = AuthService(cfg)
        try:
            # Exactly as if the setting were absent.
            assert auth.balance_reader_uid is None
            assert auth.optional_token_capabilities == frozenset()
            assert auth.build_server().policy.verb_uids["introspect"] == readers
            with transaction(auth.store.db) as conn:
                account_id = create_account(conn, created_by="OWNER")
                execution_id = create_execution(
                    conn, account_id=account_id, resource_id=RESOURCE_ID,
                )
            with pytest.raises(RpcError) as excinfo:
                await auth.issue_token(ctx(cfg, Role.DASH), {
                    "capability": BALANCE_READ_CAPABILITY, "account_id": account_id,
                    "execution_id": execution_id, "bound_ip": IP,
                })
            assert excinfo.value.code == "bad_request"
            result = await auth.introspect(ctx(cfg, Role.DASH), {
                "token": "cpbrd_" + "x" * 43, "capability": BALANCE_READ_CAPABILITY,
                "source_ip": IP,
            })
            assert (result["valid"], result["reason"]) == (False, "capability_not_enabled")
        finally:
            auth.store.db.close()

    # Development keeps the shared-uid plumbing (see "Limits of this step").
    dev = enable(dataclasses.replace(config, service_uids=shared))
    auth = AuthService(dev)
    try:
        assert auth.balance_reader_uid == uids[Role.CAP]
    finally:
        auth.store.db.close()


def test_balance_read_tokens_are_never_minted_automatically(config, tmp_path):
    cfg = enable(dataclasses.replace(config, service_uids=distinct_uids()))
    auth = AuthService(cfg)
    try:
        store = auth.store
        with transaction(store.db) as conn:
            account_id = create_account(conn, created_by="OWNER")
            execution_id = create_execution(conn, account_id=account_id, resource_id=RESOURCE_ID)

        # Not without the explicit opt-in, and never unbound.
        with pytest.raises(ValueError):
            store.issue_token(
                capability=BALANCE_READ_CAPABILITY, agent_id=account_id, bound_ip=IP,
                account_id=account_id, execution_id=execution_id,
            )
        with pytest.raises(ValueError):
            store.issue_token(
                capability=BALANCE_READ_CAPABILITY, agent_id="synthetic", bound_ip=IP,
                optional_capabilities=frozenset({BALANCE_READ_CAPABILITY}),
            )
        # Token refresh (the supervisor's automatic path) refuses it.
        cred = store.issue_refresh_credential(
            agent_id=account_id, label="supervisor",
            account_id=account_id, execution_id=execution_id,
        )
        with pytest.raises(ValueError):
            store.refresh_access_tokens(
                credential=cred["credential"], capabilities=[BALANCE_READ_CAPABILITY],
                bound_ip=IP,
            )
        assert store.db.execute(
            "SELECT COUNT(*) FROM tokens WHERE capability = ?", (BALANCE_READ_CAPABILITY,)
        ).fetchone()[0] == 0
    finally:
        auth.store.db.close()


async def test_balance_read_tokens_are_redacted(world):
    assert world.alice.token.startswith(OPTIONAL_TOKEN_PREFIXES[BALANCE_READ_CAPABILITY] + "_")
    assert default_redactor.scrub_text(world.alice.token) == PLACEHOLDER
    assert default_redactor.scrub({"note": f"x {world.bob.token} y"}) == {
        "note": f"x {PLACEHOLDER} y"
    }


# --------------------------------------------------------------------------
# The Balance uid's Auth permission is least privilege
# --------------------------------------------------------------------------


async def test_balance_uid_may_only_introspect_balance_read_tokens(world):
    auth, cfg, alice = world.auth, world.cfg, world.alice
    infer = await auth.issue_token(ctx(cfg, Role.DASH), {
        "capability": "infer", "account_id": alice.account_id,
        "execution_id": alice.execution_id, "bound_ip": IP,
    })
    balance = ctx(cfg, Role.BALANCE)
    for capability in ("infer", "fetch", "cap", "", None):
        result = await auth.introspect(
            balance, {"token": infer["token"], "capability": capability, "source_ip": IP},
        )
        assert result["valid"] is False
        assert result["reason"] == "capability_not_permitted"
        assert result.get("account_id") is None

    result = await auth.introspect(
        balance, {"token": alice.token, "capability": BALANCE_READ_CAPABILITY, "source_ip": IP},
    )
    assert result["valid"] is True
    assert (result["account_id"], result["execution_id"]) == (alice.account_id, alice.execution_id)

    # The existing readers are unaffected.
    result = await auth.introspect(
        ctx(cfg, Role.INFER), {"token": infer["token"], "capability": "infer", "source_ip": IP},
    )
    assert result["valid"] is True

    # The Balance uid holds no other Auth verb.
    policy = auth.build_server().policy
    assert [v for v in policy.verb_uids if policy.allows(v, cfg.uid(Role.BALANCE))] == ["introspect"]


# --------------------------------------------------------------------------
# Valid reads, exact amounts, isolation
# --------------------------------------------------------------------------


async def test_own_balance_is_exact_and_minimal(world):
    alice = await read(world, "account_balance", world.alice, account_id="wallet-a")
    assert alice == {
        "account_id": "wallet-a", "asset_code": ASSET, "precision": 9,
        "posted": 3_123_456_783, "held": 0, "available": 3_123_456_783,
    }
    bob = await read(world, "account_balance", world.bob, account_id="wallet-b")
    assert bob["posted"] == BIG + UNIT + 1 == SQLITE_INT_MAX - 9 * UNIT + 1
    assert set(bob) == BALANCE_KEYS
    for view in (alice, bob):
        assert all(type(view[k]) is int for k in ("posted", "held", "available", "precision"))
    assert_private(alice, world.bob, world.carol)
    assert_private(bob, world.alice, world.carol)

    # A new committed hold is visible to the owner at once.
    world.writer.hold(
        TrustedCaller(world.alice.account_id), "hold-2",
        from_account_id="wallet-a", payee_account_id="wallet-c", amount=UNIT,
    )
    alice = await read(world, "account_balance", world.alice, account_id="wallet-a")
    assert (alice["posted"], alice["held"], alice["available"]) == (
        3_123_456_783, UNIT, 3_123_456_783 - UNIT,
    )


async def test_reads_are_allowed_while_throttled(world):
    world.auth.store.throttle("synthetic throttle")
    view = await read(world, "account_balance", world.carol, account_id="wallet-c")
    assert view["available"] == UNIT + 5


async def test_other_wallets_look_exactly_like_missing_ones(world):
    answers = set()
    for account_id in ("wallet-b", "wallet-c", "svc-revenue", f"issuance:{ASSET}", "wallet-none"):
        err = await read_error(world, "account_balance", world.alice, account_id=account_id)
        answers.add((err.code, err.detail))
    assert answers == {("not_found", "")}


async def test_initiator_receipt_by_request_id(world):
    view = await read(world, "account_receipt", world.alice, request_id="pay-1")
    assert set(view) == INITIATOR_KEYS
    assert view["operation_id"] == world.receipts["pay"]["operation_id"]
    assert view["relation"] == ["initiator", "payer"]
    assert (view["op_type"], view["amount"], view["precision"]) == ("transfer", UNIT + 1, 9)
    assert (view["payer_account_id"], view["payee_account_id"]) == ("wallet-a", "wallet-b")
    assert (view["request_id"], view["category"], view["refs"]) == (
        "pay-1", "transfer", {"invoice": "inv-0001"},
    )
    assert view["hold_id"] is None
    assert_private(view, world.bob, world.carol)

    hold = await read(world, "account_receipt", world.alice, request_id="hold-1")
    assert hold["hold_id"] == world.receipts["hold"]["hold_id"]


async def test_counterparty_sees_a_reduced_receipt(world):
    pay_id = world.receipts["pay"]["operation_id"]
    view = await read(world, "account_operation", world.bob, operation_id=pay_id)
    assert set(view) == PARTICIPANT_KEYS
    assert view["relation"] == ["payee"]
    assert (view["amount"], view["payer_account_id"], view["payee_account_id"]) == (
        UNIT + 1, "wallet-a", "wallet-b",
    )
    assert_private(view, world.alice, world.carol)
    assert "inv-0001" not in json.dumps(view)

    # Funding seen by its recipient: no funding reference, no funder identity.
    fund = await read(world, "account_operation", world.bob,
                      operation_id=world.receipts["fund_b"]["operation_id"])
    assert set(fund) == PARTICIPANT_KEYS
    assert (fund["relation"], fund["amount"], fund["payer_account_id"]) == (
        ["payee"], BIG, f"issuance:{ASSET}",
    )
    text = json.dumps(fund)
    assert "funding-b" not in text and "synthetic-funding-system" not in text

    # Capture seen by the payee: amounts, released remainder, nothing private.
    capture = await read(world, "account_operation", world.carol,
                         operation_id=world.receipts["capture"]["operation_id"])
    assert set(capture) == PARTICIPANT_KEYS | set(OPTIONAL_SHARED_FIELDS)
    assert (capture["amount"], capture["hold_amount"], capture["released_amount"]) == (
        UNIT + 5, 2 * UNIT, UNIT - 5,
    )
    assert capture["relation"] == ["payee"]
    assert_private(capture, world.alice, world.bob)


async def test_receipts_are_isolated_between_accounts(world):
    pay_id = world.receipts["pay"]["operation_id"]
    cases = [
        ("account_operation", world.carol, {"operation_id": pay_id}),
        ("account_operation", world.alice,
         {"operation_id": world.receipts["fund_b"]["operation_id"]}),
        ("account_operation", world.alice, {"operation_id": "op_" + "0" * 32}),
        # Request ids are scoped to the initiator.
        ("account_receipt", world.bob, {"request_id": "pay-1"}),
        ("account_receipt", world.carol, {"request_id": "cap-1"}),
        ("account_receipt", world.bob, {"request_id": "fund-b"}),
        ("account_receipt", world.alice, {"request_id": "no-such-request"}),
    ]
    for verb, who, args in cases:
        err = await read_error(world, verb, who, **args)
        assert (err.code, err.detail) == ("not_found", ""), (verb, args)


async def test_identity_comes_from_the_token_only(world):
    before = world.authority.calls
    for extra in ({"principal": world.bob.account_id}, {"account": "x"},
                  {"execution_id": world.bob.execution_id}, {"capabilities": ["system"]}):
        err = await read_error(world, "account_balance", world.alice,
                               account_id="wallet-b", **extra)
        assert err.code == "bad_request"
    # Refused before Auth was asked anything.
    assert world.authority.calls == before

    for bad in (12, None, "bad id!", ""):
        err = await read_error(world, "account_balance", world.alice, account_id=bad)
        assert err.code == "bad_request"


# --------------------------------------------------------------------------
# Denied and unavailable authority
# --------------------------------------------------------------------------


async def test_invalid_credentials_are_unauthorized(world):
    alice, cfg, auth = world.alice, world.cfg, world.auth
    infer = await auth.issue_token(ctx(cfg, Role.DASH), {
        "capability": "infer", "account_id": alice.account_id,
        "execution_id": alice.execution_id, "bound_ip": IP,
    })
    expired = auth.store.issue_token(
        capability=BALANCE_READ_CAPABILITY, agent_id=alice.account_id, bound_ip=IP,
        ttl_seconds=-60, account_id=alice.account_id, execution_id=alice.execution_id,
        optional_capabilities=frozenset({BALANCE_READ_CAPABILITY}),
    )
    for token in ("", "cpbrd_" + "x" * 43, infer["token"], expired["token"]):
        err = await read_error(world, "account_balance", token, account_id="wallet-a")
        assert (err.code, err.detail) == ("unauthorized", "")

    err = await read_error(world, "account_balance", None, account_id="wallet-a")
    assert err.code == "unauthorized"

    # Bound to its source IP.
    with pytest.raises(RpcError) as excinfo:
        await world.reads.account_balance(ctx(cfg, Role.DASH), {
            "token": alice.token, "source_ip": "10.0.0.9", "account_id": "wallet-a",
        })
    assert excinfo.value.code == "unauthorized"
    with pytest.raises(RpcError) as excinfo:
        await world.reads.account_balance(ctx(cfg, Role.DASH), {
            "token": alice.token, "source_ip": 5, "account_id": "wallet-a",
        })
    assert excinfo.value.code == "bad_request"


async def test_revoked_execution_loses_access_and_others_keep_it(world):
    world.auth.store.revoke_execution_credentials(
        execution_id=world.alice.execution_id, reason="synthetic revocation",
    )
    err = await read_error(world, "account_balance", world.alice, account_id="wallet-a")
    assert err.code == "unauthorized"
    view = await read(world, "account_balance", world.bob, account_id="wallet-b")
    assert view["posted"] == BIG + UNIT + 1


async def test_freeze_stops_reads_and_unfreeze_does_not_revive_tokens(world):
    auth, cfg, bob = world.auth, world.cfg, world.bob
    auth.store.freeze("synthetic freeze", actor="OWNER")
    err = await read_error(world, "account_balance", bob, account_id="wallet-b")
    assert err.code == "unauthorized"
    auth.store.unfreeze(actor="OWNER", reason="synthetic")
    err = await read_error(world, "account_balance", bob, account_id="wallet-b")
    assert err.code == "unauthorized"

    fresh = await auth.issue_token(ctx(cfg, Role.DASH), {
        "capability": BALANCE_READ_CAPABILITY, "account_id": bob.account_id,
        "execution_id": bob.execution_id, "bound_ip": IP,
    })
    view = await read(world, "account_balance", fresh["token"], account_id="wallet-b")
    assert view["account_id"] == "wallet-b"


@pytest.mark.parametrize("balance_section", [None, {"account_reads": False},
                                             {"account_reads": "true"}])
async def test_auth_refuses_previously_issued_tokens_once_not_enabled(world, balance_section):
    # Same Auth database; the tokens were issued while reads were enabled.
    cfg = without_balance(world.cfg)
    if balance_section is not None:
        cfg = dataclasses.replace(cfg, raw={**cfg.raw, "balance": balance_section})
    disabled = AuthService(cfg)
    try:
        for role in (Role.DASH, Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.KILLSWITCH):
            result = await disabled.introspect(ctx(cfg, role), {
                "token": world.alice.token, "capability": BALANCE_READ_CAPABILITY,
                "source_ip": IP,
            })
            assert result["valid"] is False, role
            assert result["reason"] == "capability_not_enabled"
            assert result.get("account_id") is None and result.get("execution_id") is None

        # Even through a uid that Auth's policy still lets introspect (in
        # development the Balance reader shares it), the read is refused.
        reads = BalanceAccountReads(
            world.reader, world.cfg, authority=DirectAuth(disabled, ctx(cfg, Role.DASH)),
        )
        with pytest.raises(RpcError) as excinfo:
            await reads.account_balance(ctx(world.cfg, Role.DASH), {
                "token": world.alice.token, "source_ip": IP, "account_id": "wallet-a",
            })
        assert excinfo.value.code == "unauthorized"
    finally:
        disabled.store.db.close()

    # Nothing was revoked or written: the enabled Auth still accepts them.
    view = await read(world, "account_balance", world.alice, account_id="wallet-a")
    assert view["account_id"] == "wallet-a"


async def test_auth_revalidates_the_binding_of_stored_tokens(world):
    auth, cfg, db = world.auth, world.cfg, world.auth.store.db

    async def introspect(who):
        return await auth.introspect(ctx(cfg, Role.BALANCE), {
            "token": who.token, "capability": BALANCE_READ_CAPABILITY, "source_ip": IP,
        })

    # Execution blocked, token row itself left unrevoked.
    with transaction(db) as conn:
        conn.execute(
            "UPDATE execution_environments SET credentials_blocked = 1 WHERE execution_id = ?",
            (world.alice.execution_id,),
        )
    # A row with no binding at all.
    with transaction(db) as conn:
        conn.execute(
            "UPDATE tokens SET account_id = NULL, execution_id = NULL "
            "WHERE capability = ? AND account_id = ?",
            (BALANCE_READ_CAPABILITY, world.bob.account_id),
        )
    # A row bound to another account's execution.
    with transaction(db) as conn:
        conn.execute(
            "UPDATE tokens SET execution_id = ? WHERE capability = ? AND account_id = ?",
            (world.alice.execution_id, BALANCE_READ_CAPABILITY, world.carol.account_id),
        )

    for who, wallet in ((world.alice, "wallet-a"), (world.bob, "wallet-b"),
                        (world.carol, "wallet-c")):
        result = await introspect(who)
        assert (result["valid"], result["reason"]) == (False, "invalid_binding"), who
        assert result.get("account_id") is None
        err = await read_error(world, "account_balance", who, account_id=wallet)
        assert (err.code, err.detail) == ("unauthorized", "")

    # Restoring the execution restores Alice's (unrevoked, correctly bound)
    # token, so the check is on current state, not a one-way flag.
    with transaction(db) as conn:
        conn.execute(
            "UPDATE execution_environments SET credentials_blocked = 0 WHERE execution_id = ?",
            (world.alice.execution_id,),
        )
    assert (await introspect(world.alice))["valid"] is True
    # Carol's token stays refused: its execution belongs to Alice's account.
    assert (await introspect(world.carol))["reason"] == "invalid_binding"


async def test_unreachable_or_unwilling_auth_fails_closed(world, tmp_path):
    down = BalanceAccountReads(
        world.reader, world.cfg, authority=AuthClient(tmp_path / "missing" / "auth.sock"),
    )
    with pytest.raises(RpcError) as excinfo:
        await down.account_balance(ctx(world.cfg, Role.DASH), {
            "token": world.alice.token, "source_ip": IP, "account_id": "wallet-a",
        })
    assert excinfo.value.code == "auth_unavailable"

    # Auth itself not opted in: the Balance uid is refused by Auth's policy.
    unwilling = AuthService(without_balance(world.cfg))
    try:
        reads = BalanceAccountReads(
            world.reader, world.cfg,
            authority=DirectAuth(unwilling, ctx(world.cfg, Role.BALANCE)),
        )
        with pytest.raises(RpcError) as excinfo:
            await reads.account_balance(ctx(world.cfg, Role.DASH), {
                "token": world.alice.token, "source_ip": IP, "account_id": "wallet-a",
            })
        assert excinfo.value.code == "auth_unavailable"
    finally:
        unwilling.store.db.close()


# --------------------------------------------------------------------------
# Read-only
# --------------------------------------------------------------------------


async def test_reads_change_nothing(world):
    before = snapshot(world.writer)
    for who, wallet in ((world.alice, "wallet-a"), (world.bob, "wallet-b"),
                        (world.carol, "wallet-c")):
        await read(world, "account_balance", who, account_id=wallet)
        await read_error(world, "account_balance", who, account_id="svc-revenue")
    await read(world, "account_receipt", world.alice, request_id="pay-1")
    await read(world, "account_operation", world.bob,
               operation_id=world.receipts["pay"]["operation_id"])
    assert snapshot(world.writer) == before
    assert world.writer.verify()["ok"] is True


async def test_read_only_store_refuses_every_write(world, tmp_path):
    ro = world.reader
    alice = TrustedCaller(world.alice.account_id)
    with pytest.raises(NotAuthorized):
        ro.define_asset(ADMIN, "OTHER")
    with pytest.raises(NotAuthorized):
        ro.open_account(ADMIN, "wallet-x", asset_code=ASSET, owner_ref="someone")
    with pytest.raises(NotAuthorized):
        ro.issue(FUNDER, "fund-x", asset_code=ASSET, amount=1,
                 to_account_id="wallet-a", funding_ref="funding-x")
    with pytest.raises(NotAuthorized):
        ro.transfer(alice, "pay-x", from_account_id="wallet-a", to_account_id="wallet-b", amount=1)
    with pytest.raises(NotAuthorized):
        ro.hold(alice, "hold-x", from_account_id="wallet-a", payee_account_id="wallet-b", amount=1)
    # SQLite refuses too, whatever the caller.
    with pytest.raises(sqlite3.OperationalError):
        ro.db.execute("CREATE TABLE synthetic_probe (x INTEGER)")
    assert world.writer.verify()["ok"] is True

    # The read interface refuses a writable connection.
    with pytest.raises(ConfigError):
        BalanceAccountReads(world.writer, world.cfg, authority=world.authority)

    # Opening read-only never creates or migrates a database.
    missing = tmp_path / "absent" / "balance.db"
    with pytest.raises(SchemaError):
        BalanceStore.open_read_only(missing)
    assert not missing.parent.exists()
    empty = tmp_path / "empty.db"
    empty.write_bytes(b"")  # a valid, empty SQLite database
    with pytest.raises(SchemaError):
        BalanceStore.open_read_only(empty)
    probe = sqlite3.connect(empty)
    try:
        assert probe.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] == 0
    finally:
        probe.close()
    assert empty.stat().st_size == 0


async def test_read_only_store_is_read_only_without_query_only(world):
    ro = world.reader
    before = snapshot(world.writer)
    assert ro.db.execute("PRAGMA query_only").fetchone()[0] == 1
    # Defence in depth removed: the connection itself (mode=ro) still refuses.
    ro.db.execute("PRAGMA query_only = OFF")
    try:
        assert ro.db.execute("PRAGMA query_only").fetchone()[0] == 0
        for sql in (
            "CREATE TABLE synthetic_probe (x INTEGER)",
            "UPDATE balances SET held = held",
            "DELETE FROM audit_outbox",
            "INSERT INTO assets (asset_code) VALUES ('PROBE')",
        ):
            with pytest.raises(sqlite3.OperationalError) as excinfo:
                ro.db.execute(sql)
            assert "readonly" in str(excinfo.value), sql
        # Reads still work.
        assert ro.db.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] > 0
    finally:
        ro.db.execute("PRAGMA query_only = ON")
    assert snapshot(world.writer) == before
    assert world.writer.verify()["ok"] is True


def test_read_only_uri_is_built_from_an_escaped_path(tmp_path):
    # URI metacharacters in the path must not add or drop parameters.
    odd = tmp_path / "odd ?mode=rwc&x=1#%41 dir" / "balance.db"
    odd.parent.mkdir(parents=True)
    BalanceStore(odd).close()
    siblings = sorted(p.name for p in tmp_path.iterdir())
    reader = BalanceStore.open_read_only(odd)
    try:
        assert reader.db.execute("PRAGMA user_version").fetchone()[0] > 0
        reader.db.execute("PRAGMA query_only = OFF")
        with pytest.raises(sqlite3.OperationalError) as excinfo:
            reader.db.execute("CREATE TABLE synthetic_probe (x INTEGER)")
        assert "readonly" in str(excinfo.value)
    finally:
        reader.close()
    # Nothing was created next to it (e.g. a truncated "odd " database).
    assert sorted(p.name for p in tmp_path.iterdir()) == siblings


async def test_read_server_exposes_only_read_verbs_to_named_callers(world, tmp_path):
    with pytest.raises(ConfigError):
        build_read_server(world.reads, tmp_path / "r.sock", caller_roles=())
    policy = build_read_server(
        world.reads, tmp_path / "r.sock", caller_roles=(Role.DASH,),
    ).policy
    assert set(policy.verb_uids) == set(READ_VERBS)
    for role in Role:
        for verb in READ_VERBS:
            assert policy.allows(verb, world.cfg.uid(role)) is (role is Role.DASH)
    for verb in ("transfer", "issue", "hold", "capture", "void", "compensate",
                 "define_asset", "open_account"):
        assert not policy.known_verb(verb)

    # Balance can never be named as a caller of its own read interface, and
    # only real roles are accepted.
    for roles in ((Role.BALANCE,), (Role.DASH, Role.BALANCE), ("dash",)):
        with pytest.raises(ConfigError):
            build_read_server(world.reads, tmp_path / "r.sock", caller_roles=roles)


def test_read_server_caller_roles_must_be_exclusive_in_production(world, tmp_path):
    uids = distinct_uids()
    balance_uid = uids[Role.BALANCE]

    def prod_reads(service_uids):
        cfg = dataclasses.replace(world.cfg, mode=Mode.PRODUCTION, service_uids=service_uids)
        return BalanceAccountReads(
            world.reader, cfg, authority=world.authority, process_uid=balance_uid,
        )

    policy = build_read_server(
        prod_reads(uids), tmp_path / "r.sock", caller_roles=(Role.DASH,),
    ).policy
    for role in Role:
        for verb in READ_VERBS:
            assert policy.allows(verb, uids[role]) is (role is Role.DASH)

    # A caller role whose uid also belongs to another role is refused, in
    # either direction of the sharing.
    shared = dict(uids)
    shared[Role.DASH] = uids[Role.KILLSWITCH]
    reads = prod_reads(shared)
    for caller in (Role.DASH, Role.KILLSWITCH):
        with pytest.raises(ConfigError) as excinfo:
            build_read_server(reads, tmp_path / "r.sock", caller_roles=(caller,))
        assert "shared" in str(excinfo.value)
    with pytest.raises(ConfigError):
        build_read_server(reads, tmp_path / "r.sock", caller_roles=(Role.CAP, Role.DASH))
    # Unaffected roles are still accepted.
    assert build_read_server(
        reads, tmp_path / "r.sock", caller_roles=(Role.CAP,),
    ).policy.allows("account_balance", uids[Role.CAP])

    # A caller sharing the Balance uid: the reader itself refuses to exist.
    with_balance = dict(uids)
    with_balance[Role.DASH] = balance_uid
    with pytest.raises(ConfigError):
        prod_reads(with_balance)
    for roles in ((Role.BALANCE,), ("dash",)):
        with pytest.raises(ConfigError):
            build_read_server(prod_reads(uids), tmp_path / "r.sock", caller_roles=roles)


# --------------------------------------------------------------------------
# Stable receipts, recovery and restart
# --------------------------------------------------------------------------


async def test_receipts_are_stable_across_reads_restarts_and_new_operations(world):
    pay_id = world.receipts["pay"]["operation_id"]

    async def views():
        return (
            await read(world, "account_receipt", world.alice, request_id="pay-1"),
            await read(world, "account_operation", world.bob, operation_id=pay_id),
            await read(world, "account_receipt", world.alice, request_id="cap-1"),
            await read(world, "account_balance", world.carol, account_id="wallet-c"),
        )

    first = await views()
    assert await views() == first

    # A lost response is recovered by replaying the same request: the
    # monetary store returns the original receipt, and the read view of it
    # is unchanged.
    replay = world.writer.transfer(
        TrustedCaller(world.alice.account_id), "pay-1", from_account_id="wallet-a",
        to_account_id="wallet-b", amount=UNIT + 1, refs={"invoice": "inv-0001"},
    )
    assert replay == world.receipts["pay"]
    assert await views() == first

    # Balance restarts (writer and reader), Auth restarts.
    world.reader.close()
    world.writer.close()
    world.auth.store.db.close()
    world.auth = AuthService(world.cfg)
    world.writer = BalanceStore(world.db_path)
    world.reader = BalanceStore.open_read_only(world.db_path)
    world.authority = DirectAuth(world.auth, ctx(world.cfg, Role.BALANCE))
    world.reads = BalanceAccountReads(world.reader, world.cfg, authority=world.authority)
    assert await views() == first

    # Later operations leave earlier receipts untouched.
    world.writer.transfer(
        TrustedCaller(world.bob.account_id), "pay-back", from_account_id="wallet-b",
        to_account_id="wallet-a", amount=7,
    )
    later = await views()
    assert later[:3] == first[:3]
    assert world.writer.verify()["ok"] is True


# --------------------------------------------------------------------------
# Real sockets (development config: plumbing, not isolation)
# --------------------------------------------------------------------------


async def test_internal_boundary_over_real_sockets_in_development(config, tmp_path):
    cfg = enable(config)  # every role is the current uid here
    db_path = tmp_path / "balance" / "balance.db"
    auth = AuthService(cfg)
    auth_server = auth.build_server()
    await auth_server.start()
    writer = BalanceStore(db_path)
    reader = None
    read_server = None
    try:
        rpc = RpcClient(cfg.paths.auth_socket)
        account = (await rpc.call("create_account"))["account_id"]
        execution = (await rpc.call(
            "create_execution", account_id=account, resource_id=RESOURCE_ID,
        ))["execution_id"]
        token = (await rpc.call(
            "issue_token", capability=BALANCE_READ_CAPABILITY, account_id=account,
            execution_id=execution, bound_ip=IP,
        ))["token"]

        writer.define_asset(ADMIN, ASSET)
        writer.open_account(ADMIN, "wallet-a", asset_code=ASSET, owner_ref=account)
        writer.issue(FUNDER, "fund-a", asset_code=ASSET, amount=7 * UNIT + 1,
                     to_account_id="wallet-a", funding_ref="funding-a")

        reader = BalanceStore.open_read_only(db_path)
        reads = BalanceAccountReads(reader, cfg)  # real AuthClient on the auth socket
        socket_path = cfg.paths.run_dir / "balance-read.sock"
        read_server = build_read_server(reads, socket_path, caller_roles=(Role.DASH,))
        await read_server.start()
        client = RpcClient(socket_path)

        expected = {
            "account_id": "wallet-a", "asset_code": ASSET, "precision": 9,
            "posted": 7 * UNIT + 1, "held": 0, "available": 7 * UNIT + 1,
        }
        assert await client.call(
            "account_balance", token=token, source_ip=IP, account_id="wallet-a",
        ) == expected
        with pytest.raises(RpcError) as excinfo:
            await client.call("transfer", token=token, source_ip=IP)
        assert excinfo.value.code == "denied"

        # Auth down: fail closed, nothing read.
        await auth_server.stop()
        auth.store.db.close()
        with pytest.raises(RpcError) as excinfo:
            await client.call("account_balance", token=token, source_ip=IP, account_id="wallet-a")
        assert excinfo.value.code == "auth_unavailable"

        # Auth back (same database): the token and the answer are unchanged.
        auth = AuthService(cfg)
        auth_server = auth.build_server()
        await auth_server.start()
        assert await client.call(
            "account_balance", token=token, source_ip=IP, account_id="wallet-a",
        ) == expected
        assert writer.verify()["ok"] is True
    finally:
        if read_server is not None:
            await read_server.stop()
        if reader is not None:
            reader.close()
        writer.close()
        await auth_server.stop()
        auth.store.db.close()
