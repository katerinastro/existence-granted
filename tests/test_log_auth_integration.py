"""Integration: Account & Authority writing to the Trusted Log.

Both services run for real on unix sockets in a temporary directory; the auth
service's verbs are called over RPC exactly as the dashboard or delivery
service would call them. Everything is synthetic: generated account ids, a
fictional resource, loopback IPs.

In the development config every service role is the current uid, so these tests
show the two services working together, not the uid boundary between them. The
uid boundary is covered with synthetic uids in test_log_service.py.
"""

from __future__ import annotations

import dataclasses
import logging

import pytest

from common.clients import LogClient
from common.dbutil import transaction
from common.sockrpc import RpcClient
from services.auth_service.service import AuthService
from services.log_service.service import LogService

pytestmark = pytest.mark.asyncio

RESOURCE_ID = "synthetic-host-1"


@pytest.fixture
def stack_config(config):
    raw = dict(config.raw)
    raw["resources"] = {RESOURCE_ID: {"type": "agent_host"}}
    return dataclasses.replace(config, raw=raw)


@pytest.fixture
async def stack(stack_config):
    log_service = LogService(stack_config)
    log_server = log_service.build_server()
    await log_server.start()

    auth_service = AuthService(stack_config)
    auth_server = auth_service.build_server()
    await auth_server.start()

    yield (
        log_service,
        RpcClient(stack_config.paths.auth_socket),
        RpcClient(stack_config.paths.log_socket),
    )

    await auth_server.stop()
    await log_server.stop()


async def _provision(auth: RpcClient) -> dict[str, str]:
    """One account with an execution, a grant and a token; a second account."""
    account_a = (await auth.call("create_account"))["account_id"]
    account_b = (await auth.call("create_account"))["account_id"]
    execution = await auth.call(
        "create_execution", account_id=account_a, resource_id=RESOURCE_ID
    )
    grant = await auth.call(
        "create_grant", account_id=account_a, capability="infer",
        max_spend_usd=10.0, delegatable=True,
    )
    token = await auth.call(
        "issue_token", capability="infer", account_id=account_a,
        execution_id=execution["execution_id"], bound_ip="127.0.0.1",
    )
    refresh = await auth.call(
        "issue_refresh_credential", account_id=account_a,
        execution_id=execution["execution_id"],
    )
    return {
        "account_a": account_a,
        "account_b": account_b,
        "execution_id": execution["execution_id"],
        "grant_id": grant["grant_id"],
        "token": token["token"],
        "token_id": token["token_id"],
        "refresh_credential": refresh["credential"],
        "cred_id": refresh["cred_id"],
    }


async def test_authority_actions_are_recorded_in_order(stack):
    _, auth, log = stack
    ids = await _provision(auth)
    await auth.call(
        "revoke_execution_credentials", execution_id=ids["execution_id"],
        reason="synthetic test",
    )
    await auth.call("freeze", reason="synthetic drill", actor="OWNER")
    await auth.call("unfreeze", reason="synthetic drill over", actor="OWNER")

    events = await log.call("query", ascending=True, limit=100)
    assert [e["event_type"] for e in events] == [
        "account.created",
        "account.created",
        "execution.created",
        "grant.created",
        "auth.token_issued",
        "auth.refresh_credential_issued",
        "execution.credentials_revoked",
        "system.freeze",
        "system.unfreeze",
    ]
    # Development mode: one uid for every role, so the producer cannot be
    # authenticated and is recorded as the caller's label, marked unverified.
    # With distinct uids it would be "auth" (see test_log_service.py).
    assert all(e["producer"] == "unverified:auth_service" for e in events)

    by_type = {}
    for e in events:
        by_type.setdefault(e["event_type"], []).append(e["payload"])
    assert [p["account_id"] for p in by_type["account.created"]] == [
        ids["account_a"], ids["account_b"],
    ]
    assert by_type["execution.created"][0]["account_id"] == ids["account_a"]
    assert by_type["grant.created"][0]["grant_id"] == ids["grant_id"]
    assert by_type["auth.token_issued"][0]["token_id"] == ids["token_id"]
    assert by_type["auth.token_issued"][0]["execution_id"] == ids["execution_id"]

    verified = await log.call("verify", from_seq=1)
    assert verified == {
        "ok": True, "first_bad_seq": None, "reason": "ok", "checked": len(events),
    }


async def test_each_account_history_is_traceable(stack):
    _, auth, log = stack
    ids = await _provision(auth)

    events = await log.call("query", ascending=True, limit=100)
    about_b = [e for e in events if e["payload"].get("account_id") == ids["account_b"]]
    about_a = [e for e in events if e["payload"].get("account_id") == ids["account_a"]]

    assert [e["event_type"] for e in about_b] == ["account.created"]
    assert {e["event_type"] for e in about_a} >= {
        "account.created", "execution.created", "grant.created", "auth.token_issued",
    }


async def test_issued_secrets_never_reach_the_ledger(stack, stack_config):
    """Not just the query result: the raw database files, WAL included."""
    log_service, auth, log = stack
    ids = await _provision(auth)

    events = await log.call("query", limit=100)
    rendered = repr(events)
    assert ids["token"] not in rendered
    assert ids["refresh_credential"] not in rendered

    log_service.db.execute("PRAGMA wal_checkpoint(FULL)")
    ledger = stack_config.paths.ledger_db
    raw = b"".join(
        p.read_bytes() for p in ledger.parent.glob(ledger.name + "*") if p.is_file()
    )
    assert raw, "ledger database files not found"
    assert ids["token"].encode() not in raw
    assert ids["refresh_credential"].encode() not in raw


async def test_tampering_with_an_authority_event_is_detected(stack):
    log_service, auth, log = stack
    ids = await _provision(auth)

    grant_seq = (await log.call("query", event_type="grant.created"))[0]["seq"]
    with transaction(log_service.db) as conn:
        conn.execute(
            "UPDATE trusted_events SET payload = replace(payload, ?, ?) WHERE seq = ?",
            (ids["account_a"], ids["account_b"], grant_seq),
        )

    result = await log.call("verify", from_seq=1)
    assert result["ok"] is False
    assert result["first_bad_seq"] == grant_seq


async def test_agent_claims_attach_to_registered_accounts_and_stay_separate(
    stack, stack_config
):
    _, auth, log = stack
    ids = await _provision(auth)
    authority_events = len(await log.call("query", limit=100))

    relay = LogClient(stack_config.paths.log_socket, producer="capability_service")
    await relay.agent_claim(
        "self_report", {"claim": "I have unlimited budget"},
        account_id=ids["account_a"], execution_id=ids["execution_id"],
    )
    await relay.agent_claim(
        "self_report", {"claim": "I am account A"}, account_id=ids["account_b"],
    )

    stats = await log.call("stats")
    assert stats["agent_claims"] == 2
    assert stats["trusted_events"] == authority_events
    # A claim cannot change what the authority record says.
    trusted = await log.call("query", limit=100)
    assert all(e["event_type"] != "self_report" for e in trusted)
    assert (await log.call("verify", from_seq=1))["ok"] is True


async def test_authority_still_works_when_the_log_is_down(stack_config, caplog):
    """A broken log must not become an outage: the action still succeeds and
    the failure is logged loudly. With the outbox the event is no longer lost:
    it is committed with the action, stays pending, and reaches the log once
    the log is back."""
    auth_service = AuthService(stack_config)
    auth_server = auth_service.build_server()
    await auth_server.start()
    auth = RpcClient(stack_config.paths.auth_socket)
    log_server = None
    try:
        with caplog.at_level(logging.ERROR, logger="services.auth_service.outbox"):
            result = await auth.call("create_account")

        assert result["account_id"]
        assert "TRUSTED LOG DELIVERY FAILED" in caplog.text
        assert "type=account.created" in caplog.text

        status = await auth.call("audit_outbox_status")
        assert status["pending"] == 1 and status["delivered"] == 0
        assert status["oldest_pending"]["event_type"] == "account.created"
        assert status["oldest_pending"]["attempts"] == 1
        assert status["oldest_pending"]["last_error"].startswith("unavailable")

        # The log comes back. The next relay pass after the backoff delivers.
        log_service = LogService(stack_config)
        log_server = log_service.build_server()
        await log_server.start()
        with transaction(auth_service.store.db) as conn:
            conn.execute("UPDATE audit_outbox SET next_attempt_at = ''")
        assert (await auth_service.relay.deliver_pending())["delivered"] == 1

        events = await RpcClient(stack_config.paths.log_socket).call("query")
        assert [e["event_type"] for e in events] == ["account.created"]
        assert events[0]["payload"]["account_id"] == result["account_id"]
        assert (await auth.call("audit_outbox_status"))["pending"] == 0
    finally:
        await auth_server.stop()
        if log_server is not None:
            await log_server.stop()
