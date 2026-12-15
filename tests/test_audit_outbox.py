"""Transactional outbox: Account & Authority events reach the Trusted Log
durably, once, in order, without secrets.

The auth and log services run for real on unix sockets in a temporary
directory and can be started and stopped independently to simulate outages
and restarts. The HTTP endpoints are driven by calling the ASGI app directly
(no HTTP client package is installed); that exercises routing, request parsing
and the handlers, but not a real network listener or TLS.

Everything is synthetic: generated ids, a fictional resource, loopback IPs.
In the development config every role is the current uid; uid-boundary cases
use distinct synthetic uids and call handlers directly.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import sqlite3

import pytest

from common.config import Role
from common.dbutil import transaction, utc_now
from common.hashchain import GENESIS_HASH, entry_hash
from common.sockrpc import CallContext, RpcClient, RpcError
from services.auth_service.accounts import create_account
from services.auth_service.outbox import (
    OutboxError,
    OutboxRelay,
    audit_hook,
    enqueue,
)
from services.auth_service.service import AuthService, build_http_app
from services.auth_service.store import AuthStore, limits_from_config
from services.log_service import service as log_module
from services.log_service.service import LogService

RESOURCE_ID = "synthetic-host-1"
MODEL = "synthetic-model"
BEARER = "Bearer abcdefghijklmnopqrstuvwxyz0123"


# --------------------------------------------------------------------------
# Harness
# --------------------------------------------------------------------------


@pytest.fixture
def stack_config(config):
    raw = dict(config.raw)
    raw["resources"] = {RESOURCE_ID: {"type": "agent_host"}}
    return dataclasses.replace(config, raw=raw)


class Stack:
    """Auth and log services that can be stopped and restarted separately."""

    def __init__(self, cfg) -> None:
        self.cfg = cfg
        self.auth_service: AuthService | None = None
        self.auth_server = None
        self.log_service: LogService | None = None
        self.log_server = None

    async def start_log(self) -> LogService:
        self.log_service = LogService(self.cfg)
        self.log_server = self.log_service.build_server()
        await self.log_server.start()
        return self.log_service

    async def stop_log(self) -> None:
        if self.log_server is not None:
            await self.log_server.stop()
            self.log_service.db.close()
        self.log_server = self.log_service = None

    async def start_auth(self) -> AuthService:
        self.auth_service = AuthService(self.cfg)
        self.auth_server = self.auth_service.build_server()
        await self.auth_server.start()
        return self.auth_service

    async def stop_auth(self) -> None:
        if self.auth_server is not None:
            await self.auth_service.stop_relay()
            await self.auth_server.stop()
            self.auth_service.store.db.close()
        self.auth_server = self.auth_service = None

    async def close(self) -> None:
        await self.stop_auth()
        await self.stop_log()

    @property
    def auth(self) -> RpcClient:
        return RpcClient(self.cfg.paths.auth_socket)

    @property
    def log(self) -> RpcClient:
        return RpcClient(self.cfg.paths.log_socket)

    @property
    def db(self) -> sqlite3.Connection:
        return self.auth_service.store.db


@pytest.fixture
async def stack(stack_config):
    s = Stack(stack_config)
    yield s
    await s.close()


def outbox_rows(db: sqlite3.Connection) -> list[dict]:
    return [
        dict(row)
        for row in db.execute("SELECT * FROM audit_outbox ORDER BY stream_seq")
    ]


def end_backoff(db: sqlite3.Connection) -> None:
    """Pretend the retry delay has passed (only the schedule changes)."""
    with transaction(db) as conn:
        conn.execute("UPDATE audit_outbox SET next_attempt_at = '' WHERE status = 'pending'")


async def outbox_events(log: RpcClient) -> list[dict]:
    """Trusted events that came through an outbox, in log order."""
    events = await log.call("query", ascending=True, limit=1000)
    return [e for e in events if "_event" in e["payload"]]


async def provision(auth: RpcClient) -> dict[str, str]:
    a = (await auth.call("create_account"))["account_id"]
    b = (await auth.call("create_account"))["account_id"]
    execution = (await auth.call(
        "create_execution", account_id=a, resource_id=RESOURCE_ID
    ))["execution_id"]
    grant = await auth.call(
        "create_grant", account_id=a, capability="infer",
        max_spend_usd=10.0, delegatable=True,
    )
    token = await auth.call(
        "issue_token", capability="infer", account_id=a,
        execution_id=execution, bound_ip="127.0.0.1",
    )
    cap = await auth.call(
        "issue_token", capability="cap", account_id=a,
        execution_id=execution, bound_ip="127.0.0.1",
    )
    refresh = await auth.call(
        "issue_refresh_credential", account_id=a, execution_id=execution,
    )
    return {
        "account_a": a, "account_b": b, "execution_id": execution,
        "grant_id": grant["grant_id"],
        "token": token["token"], "token_id": token["token_id"],
        "cap_token": cap["token"],
        "refresh_credential": refresh["credential"], "cred_id": refresh["cred_id"],
    }


async def http(app, method: str, path: str, *, body=None, headers=None):
    """Drive the ASGI app directly, as a loopback client would."""
    raw = b"" if body is None else json.dumps(body).encode()
    all_headers = {
        "host": "testserver",
        "content-type": "application/json",
        "content-length": str(len(raw)),
        **(headers or {}),
    }
    scope = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "root_path": "",
        "query_string": b"",
        "headers": [
            (k.lower().encode("latin-1"), v.encode("latin-1"))
            for k, v in all_headers.items()
        ],
        "client": ("127.0.0.1", 40000),
        "server": ("127.0.0.1", 8448),
    }
    pending = [{"type": "http.request", "body": raw, "more_body": False}]

    async def receive():
        return pending.pop(0) if pending else {"type": "http.disconnect"}

    sent: list[dict] = []

    async def send(message):
        sent.append(message)

    try:
        await app(scope, receive, send)
    except Exception:
        # Starlette re-raises an unhandled error after sending its 500.
        if not sent:
            raise
    start = next(m for m in sent if m["type"] == "http.response.start")
    content = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    try:
        parsed = json.loads(content) if content else None
    except ValueError:
        parsed = content.decode(errors="replace")
    return start["status"], parsed


def raw_files(db_path) -> bytes:
    return b"".join(
        p.read_bytes() for p in db_path.parent.glob(db_path.name + "*") if p.is_file()
    )


# --------------------------------------------------------------------------
# Normal delivery and coverage
# --------------------------------------------------------------------------


async def test_delivered_events_carry_stable_ids_and_occurrence_time(stack):
    await stack.start_log()
    await stack.start_auth()
    await provision(stack.auth)

    rows = outbox_rows(stack.db)
    assert rows and all(r["status"] == "delivered" for r in rows)

    events = await outbox_events(stack.log)
    assert [e["payload"]["_event"]["id"] for e in events] == [r["event_id"] for r in rows]
    for row, event in zip(rows, events):
        envelope = event["payload"]["_event"]
        assert envelope == {
            "id": row["event_id"], "occurred_at": row["occurred_at"], "version": 1,
        }
        assert event["seq"] == row["log_seq"]
        assert event["entry_hash"] == row["log_entry_hash"]
        # Occurrence time (authority clock, at the change) is distinct from
        # append time (log clock, when it arrived).
        assert event["ts"] == row["log_ts"]
        assert row["occurred_at"] <= event["ts"]

    assert (await stack.log.call("verify", from_seq=1))["ok"] is True


async def test_every_material_rpc_path_writes_an_outbox_event(stack):
    await stack.start_log()
    service = await stack.start_auth()
    auth = stack.auth

    a = (await auth.call("create_account"))["account_id"]
    await auth.call("create_account")
    execution = (await auth.call(
        "create_execution", account_id=a, resource_id=RESOURCE_ID
    ))["execution_id"]
    grant = await auth.call("create_grant", account_id=a, capability="infer")
    token = await auth.call(
        "issue_token", capability="infer", account_id=a,
        execution_id=execution, bound_ip="127.0.0.1",
    )
    refresh = await auth.call(
        "issue_refresh_credential", account_id=a, execution_id=execution,
    )
    detail = {"token_id": token["token_id"], "agent_id": a, "model": MODEL, "max_tokens": 100}
    reservation = await auth.call(
        "usage_reserve", capability="infer", amount_usd=1.0, detail=detail,
    )
    assert reservation["granted"]
    await auth.call(
        "usage_settle", reservation_id=reservation["reservation_id"],
        actual_usd=0.5, expected_model=MODEL,
    )
    # Rate anomaly -> automatic throttle; budget breach -> automatic freeze.
    assert not (await auth.call("rate_consume", capability="cap", meter="requests", cost=100))["allowed"]
    assert not (await auth.call(
        "usage_reserve", capability="infer", amount_usd=10_000.0, detail=detail,
    ))["granted"]
    await auth.call("unfreeze", reason="synthetic drill", actor="OWNER")
    await auth.call("freeze", reason="synthetic drill", actor="OWNER")
    await auth.call("unfreeze", reason="synthetic drill over", actor="OWNER")
    await auth.call("revoke_refresh_credential", cred_id=refresh["cred_id"])
    await auth.call("revoke_grant", grant_id=grant["grant_id"], reason="synthetic")
    await auth.call("mark_commit_trusted", sha="a" * 40, note="synthetic")
    await auth.call("revoke_commit_trust", sha="a" * 40, reason="synthetic")
    await auth.call(
        "revoke_execution_credentials", execution_id=execution, reason="synthetic",
    )
    await auth.call("revoke_all_tokens", reason="synthetic")

    rows = outbox_rows(service.store.db)
    assert [r["event_type"] for r in rows] == [
        "account.created",
        "account.created",
        "execution.created",
        "grant.created",
        "auth.token_issued",
        "auth.refresh_credential_issued",
        "inference.settled",
        "auth.auto_throttle",
        "auth.auto_freeze",
        "system.unfreeze",
        "system.freeze",
        "system.unfreeze",
        "auth.refresh_credential_revoked",
        "grant.revoked",
        "git.commit_trusted",
        "git.commit_trust_revoked",
        "execution.credentials_revoked",
        "auth.tokens_revoked",
    ]
    assert all(r["status"] == "delivered" for r in rows)

    by_type = {r["event_type"]: json.loads(r["payload"]) for r in rows}
    assert by_type["inference.settled"] == {
        "reservation_id": reservation["reservation_id"], "model": MODEL, "cost_usd": 0.5,
    }
    assert by_type["auth.auto_freeze"]["state"] == "FROZEN"
    assert by_type["auth.token_issued"]["execution_id"] == execution
    assert "token" not in by_type["auth.token_issued"]
    assert by_type["auth.refresh_credential_issued"]["account_id"] == a
    assert "credential" not in by_type["auth.refresh_credential_issued"]
    # The freeze had already revoked it; the attempt is still recorded.
    assert by_type["auth.refresh_credential_revoked"]["revoked"] is False

    # Log order of outbox events equals authority stream order.
    assert [e["payload"]["_event"]["id"] for e in await outbox_events(stack.log)] == [
        r["event_id"] for r in rows
    ]
    # Denials are still sent directly and best-effort; they are not outbox rows.
    all_types = [e["event_type"] for e in await stack.log.call("query", limit=1000)]
    assert "auth.rate_denied" in all_types and "auth.reserve_denied" in all_types
    assert (await stack.log.call("verify", from_seq=1))["ok"] is True


async def test_denials_stay_best_effort_while_their_state_change_is_durable(stack):
    """With the log down, a rate denial is lost (as before) but the automatic
    throttle it caused is kept in the outbox."""
    service = await stack.start_auth()
    result = await stack.auth.call("rate_consume", capability="cap", meter="requests", cost=100)
    assert result["allowed"] is False
    assert [r["event_type"] for r in outbox_rows(service.store.db)] == ["auth.auto_throttle"]


# --------------------------------------------------------------------------
# Atomicity: the event and the change commit together or not at all
# --------------------------------------------------------------------------


@pytest.fixture
def store(config):
    s = AuthStore(config.paths.auth_db, limits=limits_from_config(config.raw), config_raw=config.raw)
    yield s
    s.db.close()


def test_rolled_back_mutation_leaves_no_event(store):
    with pytest.raises(ValueError):
        store.revoke_execution_credentials(
            execution_id="missing", reason="synthetic",
            audit=audit_hook("execution.credentials_revoked", actor="OWNER"),
        )

    def enqueue_then_fail(conn, result):
        enqueue(conn, "grant.created", actor="OWNER", payload=result)
        raise RuntimeError("synthetic failure after enqueue")

    with pytest.raises(RuntimeError):
        store.create_grant(
            capability="infer", scope={}, created_by="OWNER", audit=enqueue_then_fail,
        )

    assert store.db.execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 0
    assert outbox_rows(store.db) == []


def test_enqueue_refuses_to_run_outside_a_transaction(store):
    with pytest.raises(OutboxError):
        enqueue(store.db, "account.created", actor="OWNER", payload={})
    with transaction(store.db) as conn:
        with pytest.raises(OutboxError):
            enqueue(conn, "Account.Created", actor="OWNER", payload={})
        with pytest.raises(OutboxError):
            enqueue(conn, "account.created", actor="OWNER", payload={"_event": {}})
    assert outbox_rows(store.db) == []


async def test_outbox_insert_failure_rolls_back_the_action(stack):
    await stack.start_log()
    service = await stack.start_auth()
    ids = await provision(stack.auth)
    app = build_http_app(service)
    events_before = len(await stack.log.call("query", limit=1000))

    with transaction(service.store.db) as conn:
        conn.execute(
            "CREATE TRIGGER synthetic_outbox_failure BEFORE INSERT ON audit_outbox "
            "BEGIN SELECT RAISE(ABORT, 'synthetic outbox failure'); END"
        )
    db = service.store.db
    accounts_before = db.execute("SELECT COUNT(*) FROM accounts").fetchone()[0]

    for verb, args in (
        ("create_account", {}),
        ("freeze", {"reason": "synthetic", "actor": "OWNER"}),
        ("revoke_all_tokens", {"reason": "synthetic"}),
        ("create_grant", {"account_id": ids["account_a"], "capability": "fetch"}),
    ):
        with pytest.raises(RpcError) as excinfo:
            await stack.auth.call(verb, **args)
        assert excinfo.value.code == "internal_error"

    status, _ = await http(
        app, "POST", "/authority/delegate",
        body={"parent_grant_id": ids["grant_id"], "recipient_account_id": ids["account_b"]},
        headers={"authorization": f"Bearer {ids['cap_token']}"},
    )
    assert status == 500

    assert db.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == accounts_before
    assert service.store.system_state()["state"] == "ACTIVE"
    assert service.store.introspect(ids["token"], capability="infer", source_ip="127.0.0.1")["valid"]
    assert db.execute("SELECT COUNT(*) FROM grants").fetchone()[0] == 1
    assert len(await stack.log.call("query", limit=1000)) == events_before


# --------------------------------------------------------------------------
# Outage, recovery, restart, lost acknowledgement, shutdown
# --------------------------------------------------------------------------


async def test_events_survive_a_log_outage_and_an_auth_restart(stack):
    service = await stack.start_auth()
    created = [(await stack.auth.call("create_account"))["account_id"] for _ in range(3)]

    rows = outbox_rows(service.store.db)
    assert [r["status"] for r in rows] == ["pending"] * 3
    # Head of line was tried once; later events wait behind it.
    assert [r["attempts"] for r in rows] == [1, 0, 0]

    await stack.stop_auth()
    service = await stack.start_auth()
    assert (await stack.auth.call("audit_outbox_status"))["pending"] == 3

    await stack.start_log()
    service.relay.poll_interval = 0.05
    service.start_relay()
    for _ in range(200):
        if (await stack.auth.call("audit_outbox_status"))["pending"] == 0:
            break
        await asyncio.sleep(0.05)
    assert (await stack.auth.call("audit_outbox_status"))["delivered"] == 3

    events = await outbox_events(stack.log)
    assert [e["payload"]["account_id"] for e in events] == created
    assert [e["payload"]["_event"]["id"] for e in events] == [r["event_id"] for r in rows]
    assert (await stack.log.call("verify", from_seq=1))["ok"] is True


class LoseAcknowledgement:
    """The log commits the append, then the reply never arrives."""

    def __init__(self, real) -> None:
        self.real = real

    async def deliver(self, **kwargs):
        await self.real.deliver(**kwargs)
        raise RpcError("no_response", "append")


async def test_lost_acknowledgement_after_log_commit_is_recorded_once(stack):
    await stack.start_log()
    service = await stack.start_auth()
    service.relay.log_client = LoseAcknowledgement(service.log)

    await stack.auth.call("create_account")
    [row] = outbox_rows(service.store.db)
    assert row["status"] == "pending"
    assert row["last_error"].startswith("no_response")
    assert len(await outbox_events(stack.log)) == 1

    service.relay.log_client = service.log
    end_backoff(service.store.db)
    assert (await service.relay.deliver_pending())["delivered"] == 1

    [row] = outbox_rows(service.store.db)
    [event] = await outbox_events(stack.log)
    assert row["status"] == "delivered"
    assert row["log_seq"] == event["seq"]
    assert row["log_entry_hash"] == event["entry_hash"]
    assert (await stack.log.call("verify", from_seq=1))["ok"] is True


class HangAfterCommit:
    def __init__(self, real) -> None:
        self.real = real
        self.appended = asyncio.Event()

    async def deliver(self, **kwargs):
        await self.real.deliver(**kwargs)
        self.appended.set()
        await asyncio.Event().wait()


async def test_shutdown_during_delivery_is_resent_without_a_copy(stack):
    await stack.start_log()
    service = await stack.start_auth()
    with transaction(service.store.db) as conn:
        account_id = create_account(conn, created_by="OWNER")
        enqueue(conn, "account.created", actor="OWNER", payload={"account_id": account_id})

    hang = HangAfterCommit(service.log)
    service.relay.log_client = hang
    service.start_relay()
    await asyncio.wait_for(hang.appended.wait(), timeout=5)
    await service.stop_relay()  # shutdown lands between log commit and ack

    assert [r["status"] for r in outbox_rows(service.store.db)] == ["pending"]

    await stack.stop_auth()
    service = await stack.start_auth()
    assert (await service.relay.deliver_pending())["delivered"] == 1
    events = await outbox_events(stack.log)
    assert len(events) == 1 and events[0]["payload"]["account_id"] == account_id


# --------------------------------------------------------------------------
# Retry policy, permanent rejection, visibility
# --------------------------------------------------------------------------


class AlwaysFails:
    def __init__(self, exc) -> None:
        self.exc = exc
        self.calls = 0

    async def deliver(self, **kwargs):
        self.calls += 1
        raise self.exc


def _enqueue_accounts(db, n: int) -> None:
    for _ in range(n):
        with transaction(db) as conn:
            account_id = create_account(conn, created_by="OWNER")
            enqueue(conn, "account.created", actor="OWNER", payload={"account_id": account_id})


@pytest.mark.parametrize(
    "exc",
    [RpcError("unavailable", "synthetic"), RpcError("internal_error"),
     RpcError("denied"), ConnectionResetError("synthetic")],
)
async def test_transient_failures_back_off_and_hold_the_line(store, exc):
    _enqueue_accounts(store.db, 3)
    client = AlwaysFails(exc)
    relay = OutboxRelay(store.db, client, base_backoff=60, max_backoff=600)

    assert (await relay.deliver_pending())["failed"] == 1
    assert (await relay.deliver_pending())["failed"] == 0  # still backing off
    assert client.calls == 1

    rows = outbox_rows(store.db)
    assert [r["status"] for r in rows] == ["pending"] * 3
    assert [r["attempts"] for r in rows] == [1, 0, 0]
    assert rows[0]["next_attempt_at"] > utc_now()
    status = relay.status()
    assert status["pending"] == 3
    assert status["oldest_pending"]["stream_seq"] == rows[0]["stream_seq"]
    assert status["oldest_pending"]["last_error"]

    assert [relay._backoff(n) for n in (1, 2, 3, 5)] == [60, 120, 240, 600]


async def test_malformed_receipt_is_not_treated_as_delivery(store):
    _enqueue_accounts(store.db, 1)

    class Garbage:
        async def deliver(self, **kwargs):
            return {"seq": "1"}

    relay = OutboxRelay(store.db, Garbage())
    assert (await relay.deliver_pending())["failed"] == 1
    [row] = outbox_rows(store.db)
    assert row["status"] == "pending" and row["last_error"] == "malformed_receipt"


async def test_permanent_rejection_is_retained_visible_and_skipped(stack):
    await stack.start_log()
    service = await stack.start_auth()
    _enqueue_accounts(service.store.db, 3)
    first, second, third = outbox_rows(service.store.db)

    # Someone already recorded this id with different content.
    await service.log.deliver(
        event_id=first["event_id"], event_type="account.created", actor="OWNER",
        payload={"account_id": "00000000-0000-4000-8000-0000000000ff"},
        occurred_at=first["occurred_at"], event_version=1,
    )

    assert await service.relay.deliver_pending() == {"delivered": 2, "rejected": 1, "failed": 0}
    rows = outbox_rows(service.store.db)
    assert [r["status"] for r in rows] == ["rejected", "delivered", "delivered"]
    assert rows[0]["last_error"].startswith("event_id_conflict")

    status = await stack.auth.call("audit_outbox_status")
    assert status["rejected"] == 1 and status["pending"] == 0
    [rejected] = status["rejected_events"]
    assert rejected["event_id"] == first["event_id"]
    assert "payload" not in rejected

    # Not retried, not deletable, not editable.
    await service.relay.deliver_pending()
    assert outbox_rows(service.store.db)[0]["attempts"] == 1
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(service.store.db) as conn:
            conn.execute("DELETE FROM audit_outbox WHERE stream_seq = ?", (first["stream_seq"],))
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(service.store.db) as conn:
            conn.execute(
                "UPDATE audit_outbox SET status = 'pending' WHERE stream_seq = ?",
                (first["stream_seq"],),
            )
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(service.store.db) as conn:
            conn.execute(
                "UPDATE audit_outbox SET payload = '{}' WHERE stream_seq = ?",
                (second["stream_seq"],),
            )
    assert len(outbox_rows(service.store.db)) == 3


async def test_status_verb_is_owner_only(stack_config):
    uids = {role: 20_000 + i for i, role in enumerate(Role)}
    service = AuthService(dataclasses.replace(stack_config, service_uids=uids))
    try:
        policy = service.build_server().policy
        for role in Role:
            assert policy.allows("audit_outbox_status", uids[role]) is (role is Role.DASH)
    finally:
        service.store.db.close()


# --------------------------------------------------------------------------
# Concurrency and order
# --------------------------------------------------------------------------


async def test_concurrent_actions_and_relay_passes_keep_stream_order(stack):
    service = await stack.start_auth()
    created = await asyncio.gather(*(stack.auth.call("create_account") for _ in range(20)))
    assert len({c["account_id"] for c in created}) == 20

    await stack.start_log()
    end_backoff(service.store.db)
    await asyncio.gather(*(service.relay.deliver_pending() for _ in range(5)))

    rows = outbox_rows(service.store.db)
    assert len(rows) == 20 and all(r["status"] == "delivered" for r in rows)
    events = await outbox_events(stack.log)
    assert [e["payload"]["_event"]["id"] for e in events] == [r["event_id"] for r in rows]

    # More actions while the log is up, concurrently with relay passes.
    await asyncio.gather(
        *(stack.auth.call("create_account") for _ in range(10)),
        *(service.relay.deliver_pending() for _ in range(3)),
    )
    await service.relay.deliver_pending()
    rows = outbox_rows(service.store.db)
    events = await outbox_events(stack.log)
    assert len(rows) == 30 and all(r["status"] == "delivered" for r in rows)
    assert [e["payload"]["_event"]["id"] for e in events] == [r["event_id"] for r in rows]
    assert (await stack.log.call("verify", from_seq=1))["ok"] is True


# --------------------------------------------------------------------------
# HTTP paths: delegation, revocation, token refresh
# --------------------------------------------------------------------------


async def test_http_delegation_and_revocation_are_recorded(stack):
    await stack.start_log()
    service = await stack.start_auth()
    ids = await provision(stack.auth)
    app = build_http_app(service)
    auth_header = {"authorization": f"Bearer {ids['cap_token']}"}

    status, delegated = await http(
        app, "POST", "/authority/delegate", headers=auth_header,
        body={"parent_grant_id": ids["grant_id"],
              "recipient_account_id": ids["account_b"], "max_spend_usd": 2.0},
    )
    assert status == 200, delegated
    rows_before_denial = len(outbox_rows(service.store.db))

    status, body = await http(
        app, "POST", "/authority/revoke", headers=auth_header,
        body={"grant_id": "grant_doesnotexist"},
    )
    assert status == 403 and body == {"error": "revocation_denied"}
    assert len(outbox_rows(service.store.db)) == rows_before_denial  # refusal changes nothing

    status, revoked = await http(
        app, "POST", "/authority/revoke", headers=auth_header,
        body={"grant_id": delegated["grant_id"]},
    )
    assert status == 200 and revoked == {"grant_id": delegated["grant_id"], "ok": True}

    events = {e["event_type"]: e for e in await outbox_events(stack.log)}
    d = events["grant.delegated"]
    assert d["actor"] == ids["account_a"]
    assert d["payload"]["account_id"] == ids["account_b"]
    assert d["payload"]["parent_grant_id"] == ids["grant_id"]
    assert d["payload"]["actor_execution_id"] == ids["execution_id"]
    r = events["grant.delegation_revoked"]
    assert r["actor"] == ids["account_a"]
    assert r["payload"]["grant_id"] == delegated["grant_id"]
    assert all(row["status"] == "delivered" for row in outbox_rows(service.store.db))
    assert (await stack.log.call("verify", from_seq=1))["ok"] is True


async def test_http_delegation_while_the_log_is_down_is_delivered_later(stack):
    await stack.start_log()
    service = await stack.start_auth()
    ids = await provision(stack.auth)
    await stack.stop_log()

    status, delegated = await http(
        build_http_app(service), "POST", "/authority/delegate",
        headers={"authorization": f"Bearer {ids['cap_token']}"},
        body={"parent_grant_id": ids["grant_id"], "recipient_account_id": ids["account_b"]},
    )
    assert status == 200
    assert outbox_rows(service.store.db)[-1]["status"] == "pending"

    await stack.start_log()
    end_backoff(service.store.db)
    await service.relay.deliver_pending()
    [event] = [e for e in await outbox_events(stack.log) if e["event_type"] == "grant.delegated"]
    assert event["payload"]["grant_id"] == delegated["grant_id"]


async def test_http_token_refresh_is_recorded_per_token(stack):
    await stack.start_log()
    service = await stack.start_auth()
    ids = await provision(stack.auth)

    status, body = await http(
        build_http_app(service), "POST", "/token/refresh",
        headers={"authorization": f"Bearer {ids['refresh_credential']}"},
        body={"capabilities": ["infer", "fetch"]},
    )
    assert status == 200, body
    supervisor = [
        e for e in await outbox_events(stack.log)
        if e["event_type"] == "auth.token_issued" and e["actor"] == "SUPERVISOR"
    ]
    assert sorted(e["payload"]["capability"] for e in supervisor) == ["fetch", "infer"]
    for e in supervisor:
        assert e["payload"]["account_id"] == ids["account_a"]
        assert e["payload"]["execution_id"] == ids["execution_id"]
        assert e["payload"]["cred_id"] == ids["cred_id"]
        assert e["payload"]["bound_ip"] == "127.0.0.1"
    rendered = repr(supervisor)
    assert body["tokens"]["infer"]["token"] not in rendered
    assert body["tokens"]["fetch"]["token"] not in rendered


# --------------------------------------------------------------------------
# Redaction before durable storage
# --------------------------------------------------------------------------


async def test_no_plaintext_secret_reaches_the_outbox_or_database_files(stack, stack_config):
    await stack.start_log()
    service = await stack.start_auth()
    ids = await provision(stack.auth)
    status, refreshed = await http(
        build_http_app(service), "POST", "/token/refresh",
        headers={"authorization": f"Bearer {ids['refresh_credential']}"},
        body={"capabilities": ["infer"]},
    )
    assert status == 200
    # Free-text owner input that looks like a credential. revoke_grant keeps
    # the reason only in its audit event, so it must be redacted there.
    await stack.auth.call("revoke_grant", grant_id=ids["grant_id"], reason=f"leaked {BEARER}")
    await stack.auth.call(
        "create_grant", account_id=ids["account_a"], capability="fetch",
        scope={"api_key": "synthetic-api-key-value-0001"},
    )

    secrets_issued = [
        ids["token"], ids["cap_token"], ids["refresh_credential"],
        refreshed["tokens"]["infer"]["token"],
    ]
    rendered = json.dumps(outbox_rows(service.store.db))
    for secret in secrets_issued + ["abcdefghijklmnopqrstuvwxyz0123", "synthetic-api-key-value-0001"]:
        assert secret not in rendered

    # Raw files, WAL included, before and after a checkpoint.
    for checkpoint in (False, True):
        if checkpoint:
            service.store.db.execute("PRAGMA wal_checkpoint(FULL)")
            stack.log_service.db.execute("PRAGMA wal_checkpoint(FULL)")
        auth_raw = raw_files(stack_config.paths.auth_db)
        ledger_raw = raw_files(stack_config.paths.ledger_db)
        assert auth_raw and ledger_raw
        for secret in secrets_issued:
            assert secret.encode() not in auth_raw
            assert secret.encode() not in ledger_raw
        assert b"abcdefghijklmnopqrstuvwxyz0123" not in auth_raw
        assert b"abcdefghijklmnopqrstuvwxyz0123" not in ledger_raw


# --------------------------------------------------------------------------
# Trusted Log: deduplication by stable id
# --------------------------------------------------------------------------


@pytest.fixture
def separated_config(config):
    return dataclasses.replace(config, service_uids={role: 20_000 + i for i, role in enumerate(Role)})


def _ctx(cfg, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


def _event(event_id="evt_0123456789abcdef", **overrides):
    args = {
        "producer": "auth_service", "event_type": "account.created", "actor": "OWNER",
        "payload": {"account_id": "00000000-0000-4000-8000-00000000000a"},
        "event_id": event_id, "occurred_at": "2026-12-15T10:00:00.000000+00:00",
        "event_version": 1,
    }
    args.update(overrides)
    return args


async def test_same_id_and_content_returns_the_original_receipt(separated_config):
    service = LogService(separated_config)
    auth = _ctx(separated_config, Role.AUTH)

    first = await service.append(auth, _event())
    again = await service.append(auth, _event())

    assert first["duplicate"] is False and again["duplicate"] is True
    assert {k: again[k] for k in ("seq", "entry_hash", "ts", "event_id")} == {
        k: first[k] for k in ("seq", "entry_hash", "ts", "event_id")
    }
    assert service.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 1
    assert (await service.verify(_ctx(separated_config, Role.DASH), {}))["ok"] is True


@pytest.mark.parametrize(
    "change",
    [
        {"payload": {"account_id": "00000000-0000-4000-8000-00000000000b"}},
        {"actor": "SYSTEM"},
        {"event_type": "account.renamed"},
        {"occurred_at": "2026-12-15T10:00:01.000000+00:00"},
        {"event_version": 2},
    ],
)
async def test_same_id_with_different_content_is_refused(separated_config, change):
    service = LogService(separated_config)
    auth = _ctx(separated_config, Role.AUTH)
    await service.append(auth, _event())

    with pytest.raises(RpcError) as excinfo:
        await service.append(auth, _event(**change))
    assert excinfo.value.code == "event_id_conflict"
    assert service.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 1
    assert service.db.execute("SELECT COUNT(*) FROM event_receipts").fetchone()[0] == 1


async def test_event_ids_are_scoped_to_the_authenticated_producer(separated_config):
    service = LogService(separated_config)
    args = _event(event_type="test.event")
    a = await service.append(_ctx(separated_config, Role.CAP), dict(args))
    b = await service.append(_ctx(separated_config, Role.INFER), dict(args, producer="cap"))
    assert a["seq"] != b["seq"] and not b["duplicate"]
    producers = [r["producer"] for r in service.db.execute(
        "SELECT producer FROM event_receipts ORDER BY seq"
    )]
    assert producers == ["cap", "infer"]


async def test_reserved_type_check_runs_before_deduplication(separated_config):
    service = LogService(separated_config)
    await service.append(_ctx(separated_config, Role.AUTH), _event())
    for role in (Role.CAP, Role.DASH, Role.KILLSWITCH):
        with pytest.raises(RpcError) as excinfo:
            await service.append(_ctx(separated_config, role), _event())
        assert excinfo.value.code == "denied"
    assert service.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 1


@pytest.mark.parametrize(
    "args",
    [
        _event(event_id="short"),
        _event(event_id="has space in it"),
        _event(event_id="cpinf_" + "a" * 43),
        _event(event_id=123),
        _event(occurred_at=None),
        _event(occurred_at="yesterday"),
        _event(event_version=0),
        _event(event_version=True),
        _event(event_id=None),
        _event(payload={"_event": {"id": "evt_forged000000"}}),
        {"event_type": "account.created", "payload": {"_event": {}}},
    ],
)
async def test_malformed_delivery_fields_are_refused(separated_config, args):
    service = LogService(separated_config)
    with pytest.raises(RpcError) as excinfo:
        await service.append(_ctx(separated_config, Role.AUTH), args)
    assert excinfo.value.code == "bad_request"
    assert service.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 0


async def test_receipt_and_append_commit_together(separated_config):
    service = LogService(separated_config)
    auth = _ctx(separated_config, Role.AUTH)
    with transaction(service.db) as conn:
        conn.execute(
            "CREATE TRIGGER synthetic_receipt_failure BEFORE INSERT ON event_receipts "
            "BEGIN SELECT RAISE(ABORT, 'synthetic receipt failure'); END"
        )
    with pytest.raises(sqlite3.DatabaseError):
        await service.append(auth, _event())
    assert service.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 0
    assert service._head_hash() == GENESIS_HASH


async def test_delivery_envelope_is_covered_by_the_hash_chain(separated_config):
    service = LogService(separated_config)
    await service.append(_ctx(separated_config, Role.AUTH), _event())
    with transaction(service.db) as conn:
        conn.execute(
            "UPDATE trusted_events SET payload = replace(payload, '10:00:00', '09:00:00')"
        )
    result = await service.verify(_ctx(separated_config, Role.DASH), {})
    assert result["ok"] is False and result["first_bad_seq"] == 1


async def test_existing_callers_without_ids_are_unchanged(separated_config):
    service = LogService(separated_config)
    result = await service.append(
        _ctx(separated_config, Role.CAP),
        {"event_type": "test.event", "payload": {"i": 1}},
    )
    assert set(result) == {"seq", "entry_hash", "ts"}
    row = service.db.execute("SELECT payload FROM trusted_events").fetchone()
    assert json.loads(row["payload"]) == {"i": 1}
    assert service.db.execute("SELECT COUNT(*) FROM event_receipts").fetchone()[0] == 0


# --------------------------------------------------------------------------
# Trusted Log: migration of a pre-outbox ledger
# --------------------------------------------------------------------------


def _write_pre_outbox_ledger(path) -> list[tuple]:
    """A ledger as the baseline code left it: user_version 0, no receipts."""
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.executescript(log_module.SCHEMA)  # unchanged pre-outbox tables
    prev = GENESIS_HASH
    for i in range(3):
        ts = f"2026-12-14T12:00:0{i}.000000+00:00"
        payload = {"i": i}
        digest = entry_hash(
            prev_hash=prev, ts=ts, producer="auth", event_type="account.created",
            actor="OWNER", payload=payload,
        )
        conn.execute(
            "INSERT INTO trusted_events (ts, producer, event_type, actor, payload, "
            "prev_hash, entry_hash) VALUES (?,?,?,?,?,?,?)",
            (ts, "auth", "account.created", "OWNER",
             json.dumps(payload, sort_keys=True, separators=(",", ":")), prev, digest),
        )
        prev = digest
    conn.commit()
    rows = conn.execute("SELECT * FROM trusted_events ORDER BY seq").fetchall()
    assert conn.execute("PRAGMA user_version").fetchone()[0] == 0
    assert conn.execute(
        "SELECT COUNT(*) FROM sqlite_master WHERE name = 'event_receipts'"
    ).fetchone()[0] == 0
    conn.close()
    return rows


async def test_pre_outbox_ledger_is_migrated_without_rewriting_history(separated_config):
    old_rows = _write_pre_outbox_ledger(separated_config.paths.ledger_db)

    service = LogService(separated_config)
    dash = _ctx(separated_config, Role.DASH)
    assert service.db.execute("PRAGMA user_version").fetchone()[0] == 1
    assert [tuple(r) for r in service.db.execute(
        "SELECT * FROM trusted_events ORDER BY seq"
    )] == [tuple(r) for r in old_rows]
    assert (await service.verify(dash, {}))["ok"] is True
    assert (await service.stats(dash, {}))["head_hash"] == old_rows[-1][7]

    receipt = await service.append(_ctx(separated_config, Role.AUTH), _event())
    assert receipt["seq"] == 4
    row = service.db.execute("SELECT prev_hash FROM trusted_events WHERE seq = 4").fetchone()
    assert row["prev_hash"] == old_rows[-1][7]
    assert (await service.verify(dash, {}))["checked"] == 4
    assert (await service.verify(dash, {}))["ok"] is True
    service.db.close()

    # Reopening is a no-op.
    reopened = LogService(separated_config)
    assert reopened.db.execute("PRAGMA user_version").fetchone()[0] == 1
    assert (await reopened.append(_ctx(separated_config, Role.AUTH), _event()))["duplicate"] is True
    reopened.db.close()


async def test_newer_ledger_schema_is_refused(separated_config):
    path = separated_config.paths.ledger_db
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(RuntimeError, match="Unsupported ledger schema"):
        LogService(separated_config)
