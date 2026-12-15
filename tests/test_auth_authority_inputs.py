"""Reserve/freeze ordering and fail-closed numerical authority inputs.

Part 1 places a commit from a *separate* SQLite connection at an exact point
inside `reserve()` (a wrapped connection runs a one-shot callback before a
chosen statement). No sleeps, no timing: each interleaving is forced.

Part 2 sends malformed numbers through the store, the unix-socket RPC (also as
raw JSON literals on the wire, since Python's json accepts NaN, Infinity and
arbitrarily large integers) and the HTTP delegation endpoint, and checks that
each is refused with nothing changed.

Everything is synthetic: generated ids, a fictional resource, loopback IPs.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import math
import sqlite3

import pytest

from common.dbutil import transaction
from common.sockrpc import RpcClient, RpcError
from services.auth_service.accounts import create_account, create_execution
from services.auth_service.authority_inputs import (
    MAX_EXACT_AMOUNT,
    InvalidAuthorityInput,
    check_amount,
)
from services.auth_service.outbox import audit_hook
from services.auth_service.service import AuthService, build_http_app
from services.auth_service.store import (
    STATE_ACTIVE,
    STATE_FROZEN,
    AuthStore,
    limits_from_config,
)

from test_audit_outbox import http  # ASGI driver; no HTTP client is installed

RESOURCE_ID = "synthetic-host-1"
MODEL = "synthetic-model"
NAN = float("nan")
INF = float("inf")


# --------------------------------------------------------------------------
# Harness
# --------------------------------------------------------------------------


def open_store(config) -> AuthStore:
    return AuthStore(
        config.paths.auth_db, limits=limits_from_config(config.raw), config_raw=config.raw,
    )


@pytest.fixture
def store(config):
    s = open_store(config)
    yield s
    s.db.close()


@pytest.fixture
def other(config):
    """A second store on its own connection to the same database."""
    s = open_store(config)
    yield s
    s.db.close()


class HookedConnection:
    """The store's real connection with a one-shot callback that runs just
    before the first statement starting with `prefix`."""

    def __init__(self, real: sqlite3.Connection, prefix: str, callback) -> None:
        self._real = real
        self._prefix = prefix.upper()
        self._callback = callback

    def execute(self, sql, *params):
        if self._callback is not None and sql.lstrip().upper().startswith(self._prefix):
            callback, self._callback = self._callback, None
            callback()
        return self._real.execute(sql, *params)

    def __getattr__(self, name):
        return getattr(self._real, name)


def run_hooked(store: AuthStore, prefix: str, callback, action):
    fired = []

    def wrapped():
        callback()
        fired.append(True)

    real = store.db
    store.db = HookedConnection(real, prefix, wrapped)
    try:
        return action()
    finally:
        store.db = real
        assert fired, f"hook on {prefix!r} never ran"


def seed(store: AuthStore) -> dict:
    with transaction(store.db) as conn:
        account = create_account(conn, created_by="OWNER")
        recipient = create_account(conn, created_by="OWNER")
        execution = create_execution(conn, account_id=account, resource_id=RESOURCE_ID)
    grant = store.create_grant(
        capability="infer", scope={}, created_by="OWNER", account_id=account,
        max_spend_usd=10.0, max_invocations=5, delegatable=True,
    )
    token = store.issue_token(
        capability="infer", agent_id=account, bound_ip="127.0.0.1",
        account_id=account, execution_id=execution,
    )
    return {
        "account": account, "recipient": recipient, "execution": execution,
        "grant_id": grant["grant_id"], "token_id": token["token_id"],
        "detail": {
            "token_id": token["token_id"], "agent_id": account,
            "model": MODEL, "max_tokens": 100,
        },
    }


def reserve(store: AuthStore, ids: dict, amount=1.0) -> dict:
    return store.reserve(
        capability="infer", amount_usd=amount, detail=ids["detail"], token_id=ids["token_id"],
    )


def claim(store: AuthStore, reservation_id: str) -> dict:
    return store.claim_reservation(
        reservation_id, expected_model=MODEL, max_output_tokens=10, required_usd=0.5,
    )


def authority(db: sqlite3.Connection) -> dict:
    """Everything a refused input must leave untouched."""
    def rows(sql):
        return [tuple(r) for r in db.execute(sql)]

    return {
        "grants": rows(
            "SELECT grant_id, max_spend_usd, max_invocations, invocations_used, "
            "expires_at, revoked_at FROM grants ORDER BY grant_id"
        ),
        "reservations": rows(
            "SELECT reservation_id, state, amount_usd, settled_usd, claimed_at "
            "FROM reservations ORDER BY reservation_id"
        ),
        "usage": rows("SELECT id, capability, meter, amount FROM usage_events ORDER BY id"),
        "outbox": rows("SELECT event_id FROM audit_outbox ORDER BY stream_seq"),
        "gaps": rows("SELECT gap_id FROM audit_gaps"),
        "state": rows("SELECT key, value FROM system_state ORDER BY key"),
    }


def invocations_used(db, grant_id) -> int:
    return db.execute(
        "SELECT invocations_used FROM grants WHERE grant_id=?", (grant_id,)
    ).fetchone()[0]


# --------------------------------------------------------------------------
# Part 1: reserve and freeze
# --------------------------------------------------------------------------


def test_freeze_committed_just_before_the_reserve_transaction_denies_it(store, other):
    """Standing capability, no token: before the fix the state was read
    outside the transaction, so this exact interleaving was GRANTED while
    frozen."""
    before = authority(store.db)

    result = run_hooked(
        store, "BEGIN IMMEDIATE",
        lambda: other.freeze("synthetic", actor="OWNER"),
        lambda: store.reserve(capability="infer", amount_usd=1.0),
    )

    assert result["granted"] is False and result["reason"] == "frozen"
    assert store.system_state()["state"] == STATE_FROZEN
    after = authority(store.db)
    assert after["reservations"] == before["reservations"] == []
    assert after["usage"] == before["usage"]


def test_freeze_before_token_reservation_denies_with_no_grant_consumption(store, other):
    """Token path. The authoritative state check comes first, so the denial
    is `frozen`, not a side effect of the freeze's token revocation (which
    is what used to mask this window on the RPC path)."""
    ids = seed(store)
    before = authority(store.db)

    result = run_hooked(
        store, "BEGIN IMMEDIATE",
        lambda: other.freeze("synthetic", actor="OWNER"),
        lambda: reserve(store, ids),
    )

    assert result == {
        "granted": False, "reservation_id": None, "reason": "frozen",
        "remaining_usd": 0.0, "window": "", "grant_id": None,
    }
    after = authority(store.db)
    assert after["reservations"] == [] and after["grants"] == before["grants"]
    assert invocations_used(store.db, ids["grant_id"]) == 0


def test_serial_freeze_then_reserve(store):
    ids = seed(store)
    store.freeze("synthetic", actor="OWNER")
    assert reserve(store, ids)["reason"] == "frozen"
    assert store.reserve(capability="infer", amount_usd=0.0)["reason"] == "frozen"
    assert store.db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0] == 0
    assert invocations_used(store.db, ids["grant_id"]) == 0


def test_freeze_cannot_commit_inside_the_reserve_transaction(store, other):
    """A freeze attempted while reserve() holds the write lock cannot commit
    until reserve() does: the two are strictly ordered. busy_timeout=0 makes
    the refusal immediate and deterministic instead of a wait."""
    ids = seed(store)
    attempted = []

    def freeze_while_locked():
        other.db.execute("PRAGMA busy_timeout=0")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            other.freeze("synthetic", actor="OWNER")
        attempted.append(True)

    result = run_hooked(
        store, "INSERT INTO reservations", freeze_while_locked,
        lambda: reserve(store, ids),
    )
    assert attempted and result["granted"] is True
    assert store.system_state()["state"] == STATE_ACTIVE

    # The freeze now goes through, ordered after the reservation.
    other.db.execute("PRAGMA busy_timeout=30000")
    other.freeze("synthetic", actor="OWNER")
    _assert_reserved_then_frozen(store, ids, result["reservation_id"])


def test_serial_reserve_then_freeze_cannot_be_claimed(store):
    ids = seed(store)
    result = reserve(store, ids)
    assert result["granted"] is True
    store.freeze("synthetic", actor="OWNER")
    _assert_reserved_then_frozen(store, ids, result["reservation_id"])


def _assert_reserved_then_frozen(store, ids, reservation_id):
    # Consumed once, by the reservation that preceded the freeze.
    assert invocations_used(store.db, ids["grant_id"]) == 1
    # Not permission to dispatch: the claim re-checks state (and the token).
    assert claim(store, reservation_id) == {"ok": False}
    row = store.db.execute(
        "SELECT state, claimed_at FROM reservations WHERE reservation_id=?",
        (reservation_id,),
    ).fetchone()
    assert (row["state"], row["claimed_at"]) == ("open", None)
    # Existing behaviour kept: a cost that was really incurred still settles.
    assert store.settle(reservation_id, 0.25)["ok"] is True


def test_claim_rechecks_frozen_state_independently_of_tokens(store):
    """Set only the state, leaving the token live, so the denial can only
    come from the claim-time state check."""
    ids = seed(store)
    result = reserve(store, ids)
    with transaction(store.db) as conn:
        store._set_state("state", STATE_FROZEN, "synthetic", conn)
    assert claim(store, result["reservation_id"]) == {"ok": False}
    with transaction(store.db) as conn:
        store._set_state("state", STATE_ACTIVE, "synthetic", conn)
    assert claim(store, result["reservation_id"]) == {"ok": True}


def test_grant_revoked_just_before_reserve_is_denied_without_consumption(store, other):
    ids = seed(store)
    result = run_hooked(
        store, "BEGIN IMMEDIATE",
        lambda: other.revoke_grant(ids["grant_id"], "synthetic"),
        lambda: reserve(store, ids),
    )
    assert result["granted"] is False and result["reason"] == "no_active_grant"
    assert store.db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0] == 0
    assert invocations_used(store.db, ids["grant_id"]) == 0


def test_credentials_revoked_just_before_reserve_are_denied(store, other):
    ids = seed(store)
    result = run_hooked(
        store, "BEGIN IMMEDIATE",
        lambda: other.revoke_execution_credentials(
            execution_id=ids["execution"], reason="synthetic",
        ),
        lambda: reserve(store, ids),
    )
    assert result["granted"] is False and result["reason"] == "invalid_credential"
    assert store.db.execute("SELECT COUNT(*) FROM reservations").fetchone()[0] == 0
    assert invocations_used(store.db, ids["grant_id"]) == 0


def test_grant_revoked_after_reserve_blocks_the_claim(store):
    ids = seed(store)
    result = reserve(store, ids)
    assert result["granted"] is True
    store.revoke_grant(ids["grant_id"], "synthetic")
    assert claim(store, result["reservation_id"]) == {"ok": False}


# --------------------------------------------------------------------------
# Part 2a: the shared validator
# --------------------------------------------------------------------------


@pytest.mark.parametrize("value", [
    NAN, INF, -INF, -0.01, -1, True, False, "1", "nan", None, [1], {"x": 1},
    MAX_EXACT_AMOUNT + 1, float(MAX_EXACT_AMOUNT) * 2, 10**400, -(10**400),
])
def test_check_amount_refuses(value):
    with pytest.raises(InvalidAuthorityInput):
        check_amount(value, name="x")


@pytest.mark.parametrize("value, expected", [
    (0, 0.0), (0.0, 0.0), (-0.0, 0.0), (1, 1.0), (2.5, 2.5), (MAX_EXACT_AMOUNT, 2.0**53),
])
def test_check_amount_accepts(value, expected):
    result = check_amount(value, name="x")
    assert result == expected and type(result) is float
    assert math.copysign(1.0, result) == 1.0


def test_python_json_really_accepts_these_literals():
    """The premise of this module: the wire parser does not reject them."""
    parsed = json.loads('[NaN, Infinity, -Infinity, 1e999, 123456789012345678901234567890]')
    assert math.isnan(parsed[0]) and parsed[1] == INF and parsed[2] == -INF
    assert parsed[3] == INF and parsed[4] == 123456789012345678901234567890


def test_sqlite_stores_nan_as_null(store):
    """Why an unvalidated NaN ceiling meant unlimited."""
    assert store.db.execute("SELECT ? IS NULL", (NAN,)).fetchone()[0] == 1


# --------------------------------------------------------------------------
# Part 2b: store entry points
# --------------------------------------------------------------------------


BAD_SPEND = [NAN, INF, -INF, -1, -0.5, True, "10", "nan", MAX_EXACT_AMOUNT + 1, 10**400]
BAD_COUNT = [NAN, INF, 1.5, -1, True, "3", 2**63, 10**400]
BAD_DAYS = [0, -1, 1.5, NAN, True, "30", 10**9, 10**400]


@pytest.mark.parametrize("field, value", (
    [("max_spend_usd", v) for v in BAD_SPEND]
    + [("max_invocations", v) for v in BAD_COUNT]
    + [("expires_in_days", v) for v in BAD_DAYS]
    + [("delegatable", v) for v in (1, "true", None)]
))
def test_create_grant_refuses_invalid_bounds_and_writes_nothing(store, field, value):
    before = authority(store.db)
    with pytest.raises(InvalidAuthorityInput):
        store.create_grant(
            capability="infer", scope={}, created_by="OWNER", **{field: value},
            audit=audit_hook("grant.created", actor="OWNER"),
        )
    assert authority(store.db) == before


def test_create_grant_keeps_valid_bounds_and_explicit_unlimited(store):
    zero = store.create_grant(
        capability="infer", scope={}, created_by="OWNER",
        max_spend_usd=0, max_invocations=0, expires_in_days=1,
    )
    unlimited = store.create_grant(
        capability="infer", scope={}, created_by="OWNER",
        max_spend_usd=None, max_invocations=None, expires_in_days=None,
    )
    exact = store.create_grant(
        capability="infer", scope={}, created_by="OWNER", max_spend_usd=20.5,
    )
    rows = {
        r["grant_id"]: r for r in store.db.execute(
            "SELECT grant_id, max_spend_usd, max_invocations, expires_at FROM grants"
        )
    }
    z = rows[zero["grant_id"]]
    assert (z["max_spend_usd"], z["max_invocations"]) == (0.0, 0)
    assert z["expires_at"] is not None
    u = rows[unlimited["grant_id"]]
    assert (u["max_spend_usd"], u["max_invocations"], u["expires_at"]) == (None, None, None)
    assert rows[exact["grant_id"]]["max_spend_usd"] == 20.5


@pytest.mark.parametrize("field, value", (
    [("max_spend_usd", v) for v in BAD_SPEND]
    + [("max_invocations", v) for v in BAD_COUNT]
    + [("expires_in_days", v) for v in BAD_DAYS]
))
def test_delegate_grant_refuses_invalid_bounds_and_writes_nothing(store, field, value):
    ids = seed(store)
    before = authority(store.db)
    with pytest.raises(InvalidAuthorityInput):
        store.delegate_grant(
            actor_account_id=ids["account"], parent_grant_id=ids["grant_id"],
            recipient_account_id=ids["recipient"], **{field: value},
            audit=audit_hook("grant.delegated", actor=ids["account"]),
        )
    assert authority(store.db) == before


def test_delegate_grant_still_accepts_valid_bounds(store):
    ids = seed(store)
    child = store.delegate_grant(
        actor_account_id=ids["account"], parent_grant_id=ids["grant_id"],
        recipient_account_id=ids["recipient"],
        max_spend_usd=0, max_invocations=2, expires_in_days=1,
    )
    row = store.db.execute(
        "SELECT max_spend_usd, max_invocations FROM grants WHERE grant_id=?",
        (child["grant_id"],),
    ).fetchone()
    assert (row["max_spend_usd"], row["max_invocations"]) == (0.0, 2)


@pytest.mark.parametrize("value", [NAN, INF, -INF, -0.01, True, "1", None, 10**400])
def test_reserve_refuses_invalid_amounts_before_touching_anything(store, value):
    ids = seed(store)
    before = authority(store.db)
    with pytest.raises(InvalidAuthorityInput):
        reserve(store, ids, amount=value)
    with pytest.raises(InvalidAuthorityInput):
        store.reserve(capability="infer", amount_usd=value)
    assert authority(store.db) == before


def test_reserve_accepts_zero_and_integers(store):
    ids = seed(store)
    assert reserve(store, ids, amount=0)["granted"] is True
    assert reserve(store, ids, amount=1)["granted"] is True
    assert invocations_used(store.db, ids["grant_id"]) == 2


@pytest.mark.parametrize("value", [NAN, INF, -INF, -0.01, True, "1", None, 10**400])
def test_settle_refuses_invalid_amounts_and_changes_nothing(store, value):
    ids = seed(store)
    rid = reserve(store, ids)["reservation_id"]
    before = authority(store.db)
    with pytest.raises(InvalidAuthorityInput):
        store.settle(rid, value, audit=audit_hook("inference.settled", actor="AUTH"))
    assert authority(store.db) == before


def test_settle_keeps_zero_and_late_incurred_spend(store):
    ids = seed(store)
    zero = reserve(store, ids)["reservation_id"]
    over = reserve(store, ids)["reservation_id"]
    assert store.settle(zero, 0)["ok"] is True
    # Real spend above the reservation is recorded, as before.
    assert store.settle(over, 3)["settled_usd"] == 3.0


@pytest.mark.parametrize("value", [NAN, INF, -1, True, "1", None, 10**400])
def test_meters_refuse_invalid_amounts(store, value):
    before = authority(store.db)
    with pytest.raises(InvalidAuthorityInput):
        store.consume_rate(capability="fetch", meter="fetches", cost=value)
    with pytest.raises(InvalidAuthorityInput):
        store.record_meter(capability="infer", meter="usd", amount=value)
    assert authority(store.db) == before


def test_negative_meter_amount_can_no_longer_reduce_recorded_spend(store):
    ids = seed(store)
    rid = reserve(store, ids, amount=5.0)["reservation_id"]
    store.settle(rid, 5.0)
    with pytest.raises(InvalidAuthorityInput):
        store.record_meter(capability="infer", meter="usd", amount=-5.0)
    budgets = store.usage_summary()["capabilities"]["infer"]["budgets"]
    assert all(b["used_usd"] == 5.0 for b in budgets)


@pytest.mark.parametrize("override", [
    {"required_usd": "0.5"}, {"required_usd": True}, {"required_usd": None},
    {"required_usd": INF}, {"max_output_tokens": 1.0}, {"max_output_tokens": True},
    {"expected_model": None}, {"expected_model": ""},
])
def test_claim_refuses_malformed_constraints_without_raising(store, override):
    ids = seed(store)
    rid = reserve(store, ids)["reservation_id"]
    args = {"expected_model": MODEL, "max_output_tokens": 10, "required_usd": 0.5, **override}
    assert store.claim_reservation(rid, **args) == {"ok": False}
    assert claim(store, rid) == {"ok": True}


# --------------------------------------------------------------------------
# Part 2c: configured limits
# --------------------------------------------------------------------------


@pytest.mark.parametrize("section, key, value", [
    ("inference", "daily_usd", NAN),
    ("inference", "total_usd", INF),
    ("inference", "total_usd", -1),
    ("inference", "daily_usd", True),
    ("inference", "daily_usd", "40"),
    ("inference", "max_concurrent", 4.5),
    ("inference", "max_concurrent", None),
    ("inference", "max_concurrent", True),
    ("research", "fetches_per_hour", NAN),
    ("package", "requests_per_day", -5),
    ("git", "ops_per_hour", "120"),
    ("capability", "requests_per_day", INF),
])
def test_invalid_configured_limits_stop_startup(config, section, key, value):
    raw = {**config.raw, section: {**(config.raw.get(section) or {}), key: value}}
    with pytest.raises(ValueError, match="invalid configured limit"):
        limits_from_config(raw)


def test_shipped_configuration_still_loads_unchanged(config):
    limits = limits_from_config(config.raw)
    assert dict(limits["infer"].budgets) == {"24h": 40.0, "total": 600.0}
    assert limits["infer"].max_concurrent == 4


# --------------------------------------------------------------------------
# Part 2d: unix-socket RPC and HTTP delegation
# --------------------------------------------------------------------------


@pytest.fixture
def stack_config(config):
    raw = dict(config.raw)
    raw["resources"] = {RESOURCE_ID: {"type": "agent_host"}}
    return dataclasses.replace(config, raw=raw)


@pytest.fixture
async def rpc(stack_config):
    """Auth service on a real socket. No Trusted Log runs: events stay
    pending in the outbox, which these tests count."""
    service = AuthService(stack_config)
    server = service.build_server()
    await server.start()
    try:
        yield service, RpcClient(stack_config.paths.auth_socket)
    finally:
        await service.stop_relay()
        await server.stop()
        service.store.db.close()


async def provision(auth: RpcClient) -> dict:
    a = (await auth.call("create_account"))["account_id"]
    b = (await auth.call("create_account"))["account_id"]
    execution = (await auth.call(
        "create_execution", account_id=a, resource_id=RESOURCE_ID,
    ))["execution_id"]
    grant = await auth.call(
        "create_grant", account_id=a, capability="infer",
        max_spend_usd=10.0, max_invocations=5, delegatable=True,
    )
    token = await auth.call(
        "issue_token", capability="infer", account_id=a,
        execution_id=execution, bound_ip="127.0.0.1",
    )
    cap = await auth.call(
        "issue_token", capability="cap", account_id=a,
        execution_id=execution, bound_ip="127.0.0.1",
    )
    return {
        "account": a, "recipient": b, "grant_id": grant["grant_id"],
        "cap_token": cap["token"],
        "detail": {"token_id": token["token_id"], "agent_id": a,
                   "model": MODEL, "max_tokens": 100},
    }


async def raw_call(path, line: str) -> dict:
    """Send exactly these bytes, bypassing the client's json.dumps."""
    reader, writer = await asyncio.open_unix_connection(str(path))
    try:
        writer.write(line.encode() + b"\n")
        await writer.drain()
        return json.loads(await reader.readline())
    finally:
        writer.close()
        await writer.wait_closed()


BAD_AMOUNT_LITERALS = [
    "NaN", "Infinity", "-Infinity", "1e999", "-1", "-0.01", "true", "false",
    '"1"', '"nan"', "null", "[1]", "123456789012345678901234567890",
]


@pytest.mark.parametrize("literal", BAD_AMOUNT_LITERALS)
async def test_reserve_rpc_refuses_bad_wire_amounts_without_side_effects(
    rpc, stack_config, literal,
):
    service, auth = rpc
    ids = await provision(auth)
    before = authority(service.store.db)

    line = (
        '{"verb":"usage_reserve","args":{"capability":"infer","amount_usd":%s,'
        '"detail":%s}}' % (literal, json.dumps(ids["detail"]))
    )
    response = await raw_call(stack_config.paths.auth_socket, line)

    assert response["ok"] is False and response["error"] == "bad_request", response
    # In particular: no reservation, no denial meter, no automatic freeze
    # (Infinity used to be denied as budget_exceeded and freeze the system).
    assert authority(service.store.db) == before
    assert service.store.system_state()["state"] == STATE_ACTIVE


async def test_reserve_and_settle_rpc_require_their_amounts(rpc):
    service, auth = rpc
    ids = await provision(auth)
    before = authority(service.store.db)
    with pytest.raises(RpcError) as exc:
        await auth.call("usage_reserve", capability="infer", detail=ids["detail"])
    assert exc.value.code == "bad_request"
    assert authority(service.store.db) == before

    reservation = await auth.call(
        "usage_reserve", capability="infer", amount_usd=1, detail=ids["detail"],
    )
    assert reservation["granted"] is True
    before = authority(service.store.db)
    for args in ({}, {"actual_usd": None}, {"actual_usd": NAN}, {"actual_usd": "0.5"},
                 {"actual_usd": -1}, {"actual_usd": True}):
        with pytest.raises(RpcError) as exc:
            await auth.call(
                "usage_settle", reservation_id=reservation["reservation_id"],
                expected_model=MODEL, **args,
            )
        assert exc.value.code == "bad_request", args
    assert authority(service.store.db) == before

    settled = await auth.call(
        "usage_settle", reservation_id=reservation["reservation_id"],
        actual_usd=0, expected_model=MODEL,
    )
    assert settled["ok"] is True and settled["settled_usd"] == 0.0


@pytest.mark.parametrize("field, literal", (
    [("max_spend_usd", v) for v in
     ["NaN", "Infinity", "-1", "true", '"10"', "1e999", "123456789012345678901234567890"]]
    + [("max_invocations", v) for v in
       ["NaN", "1.5", "-1", "true", '"3"', "99999999999999999999"]]
    + [("expires_in_days", v) for v in
       ["0", "-1", "1.5", "NaN", "true", '"30"', "1000000000"]]
))
async def test_create_grant_rpc_refuses_bad_bounds_without_side_effects(
    rpc, stack_config, field, literal,
):
    service, auth = rpc
    account = (await auth.call("create_account"))["account_id"]
    before = authority(service.store.db)

    line = (
        '{"verb":"create_grant","args":{"account_id":"%s","capability":"infer","%s":%s}}'
        % (account, field, literal)
    )
    response = await raw_call(stack_config.paths.auth_socket, line)

    assert response["ok"] is False and response["error"] == "bad_request", response
    # No grant, and no grant.created event claiming one.
    assert authority(service.store.db) == before


async def test_create_grant_rpc_keeps_valid_and_null_bounds(rpc):
    service, auth = rpc
    account = (await auth.call("create_account"))["account_id"]
    zero = await auth.call(
        "create_grant", account_id=account, capability="fetch",
        max_spend_usd=0, max_invocations=0, expires_in_days=1,
    )
    unlimited = await auth.call(
        "create_grant", account_id=account, capability="fetch",
        max_spend_usd=None, max_invocations=None, expires_in_days=None,
    )
    rows = {
        r["grant_id"]: tuple(r)[1:] for r in service.store.db.execute(
            "SELECT grant_id, max_spend_usd, max_invocations FROM grants"
        )
    }
    assert rows[zero["grant_id"]] == (0.0, 0)
    assert rows[unlimited["grant_id"]] == (None, None)


@pytest.mark.parametrize("verb, args", [
    ("rate_consume", {"capability": "cap", "meter": "requests", "cost": -5}),
    ("rate_consume", {"capability": "cap", "meter": "requests", "cost": NAN}),
    ("rate_consume", {"capability": "cap", "meter": "requests", "cost": True}),
    ("rate_consume", {"capability": "cap", "meter": "requests", "cost": "1"}),
    ("record_meter", {"capability": "infer", "meter": "usd", "amount": -1000}),
    ("record_meter", {"capability": "infer", "meter": "usd", "amount": NAN}),
])
async def test_meter_rpcs_refuse_bad_amounts_without_side_effects(rpc, verb, args):
    service, auth = rpc
    before = authority(service.store.db)
    with pytest.raises(RpcError) as exc:
        await auth.call(verb, **args)
    assert exc.value.code == "bad_request"
    # Nothing recorded, and no automatic throttle.
    assert authority(service.store.db) == before


async def test_rate_consume_rpc_default_cost_is_still_one(rpc):
    service, auth = rpc
    assert (await auth.call("rate_consume", capability="cap", meter="requests"))["allowed"]
    [row] = service.store.db.execute(
        "SELECT amount FROM usage_events WHERE meter='requests'"
    ).fetchall()
    assert row["amount"] == 1.0


async def test_claim_rpc_refuses_malformed_constraints_as_not_ok(rpc):
    service, auth = rpc
    ids = await provision(auth)
    reservation = await auth.call(
        "usage_reserve", capability="infer", amount_usd=1, detail=ids["detail"],
    )
    rid = reservation["reservation_id"]
    for args in (
        {"expected_model": MODEL, "max_output_tokens": 10, "required_usd": "0.5"},
        {"expected_model": MODEL, "max_output_tokens": 10},
        {"max_output_tokens": 10, "required_usd": 0.5},
    ):
        assert await auth.call("usage_claim", reservation_id=rid, **args) == {"ok": False}


@pytest.mark.parametrize("field, value", [
    ("max_spend_usd", NAN), ("max_spend_usd", INF), ("max_spend_usd", True),
    ("max_spend_usd", 10**400), ("max_invocations", 10**30),
    ("max_invocations", 1.5), ("expires_in_days", 10**12), ("expires_in_days", 0),
])
async def test_http_delegation_refuses_bad_bounds_without_side_effects(
    rpc, field, value,
):
    service, auth = rpc
    ids = await provision(auth)
    before = authority(service.store.db)
    status, body = await http(
        build_http_app(service), "POST", "/authority/delegate",
        headers={"authorization": f"Bearer {ids['cap_token']}"},
        body={"parent_grant_id": ids["grant_id"],
              "recipient_account_id": ids["recipient"], field: value},
    )
    assert status == 400, body
    assert authority(service.store.db) == before
