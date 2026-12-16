"""Balance & Transactions as a Trusted Log producer (synthetic integration).

The Balance store, its opt-in delivery and the Trusted Log run against
temporary databases. Everything is synthetic: invented principals, a
fictional asset code, generated ids, synthetic uids. No real funds, no
deployment, no service accounts.

Two harnesses:

* Real unix sockets in the development config. Every role is the current
  uid there, so these show the transport, outage and restart handling, not
  producer isolation.
* Distinct synthetic uids, with the log's handlers called directly with a
  kernel-shaped CallContext (as tests/test_log_service.py does). This is
  where the uid rules (who may write and read monetary records) are shown.
  It is still not proof of production isolation: that depends on real,
  separately provisioned unix users.
"""

from __future__ import annotations

import asyncio
import dataclasses
import json
import os
import sqlite3
from pathlib import Path

import pytest
import yaml

from common import config as config_module
from common.config import ConfigError, Mode, Role, balance_log_delivery_enabled, load_config
from common.dbutil import transaction
from common.external_receipt_events import EXTERNAL_EVENT_TYPES
from common.metered_incident_events import INCIDENT_EVENT_TYPES
from common.sockrpc import CallContext, RpcClient, RpcError
from services.auth_service.outbox import OutboxRelay as AuthOutboxRelay
from services.auth_service.service import AuthService
from services.balance_service.amounts import SQLITE_INT_MAX
from services.balance_service.delivery import (
    DELIVERABLE_EVENT_TYPES,
    REJECT_REDACTION,
    TUNING_DEFAULTS,
    BalanceLogDelivery,
    check_delivery_config,
    delivery_settings,
)
from services.balance_service.store import (
    CAP_CORRECT,
    CAP_ISSUE,
    CAP_SETUP,
    CAP_SYSTEM,
    BalanceStore,
    TrustedCaller,
)
from services.log_service import service as log_module
from services.log_service.service import LogService

# No module-level `pytest.mark.asyncio`: this suite mixes sync and async tests,
# and pytest-asyncio warns about the mark on every sync test. With
# `asyncio_mode = auto` (pytest.ini) async tests run without it.

ASSET = "SYNTH"
UNIT = 10**9

ADMIN = TrustedCaller(
    "synthetic-owner",
    capabilities=frozenset({CAP_SETUP, CAP_ISSUE, CAP_CORRECT, CAP_SYSTEM}),
)
FUNDER = TrustedCaller(
    "synthetic-funding-system", actor="synthetic-owner", capabilities=frozenset({CAP_ISSUE}),
)
ALICE = TrustedCaller("agent-alice")

#: Event types in the order run_all_operations produces them.
ALL_TYPES_IN_ORDER = [
    "balance.asset_defined",
    "balance.account_opened",
    "balance.account_opened",
    "balance.account_opened",
    "balance.issued",
    "balance.issued",
    "balance.transferred",
    "balance.hold_placed",
    "balance.hold_captured",
    "balance.hold_placed",
    "balance.hold_voided",
    "balance.compensated",
]

LEDGER_TABLES = (
    "assets", "accounts", "balances", "operations", "postings", "posting_lines", "holds",
)
OUTBOX_CONTENT = (
    "stream_seq", "event_id", "event_version", "event_type", "actor", "payload", "occurred_at",
)
OTHER_WRITERS = (Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.AUTH, Role.DASH, Role.KILLSWITCH)
NON_FINANCIAL_READERS = (Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.AUTH, Role.KILLSWITCH)


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


def with_delivery(cfg, **extra):
    raw = dict(cfg.raw)
    raw["balance"] = {"trusted_log_delivery": True, **extra}
    return dataclasses.replace(cfg, raw=raw)


def distinct_uids() -> dict[Role, int]:
    return {role: 20_000 + i for i, role in enumerate(Role)}


@pytest.fixture
def separated_config(config):
    """Distinct synthetic uids for every role, Balance included."""
    return with_delivery(dataclasses.replace(config, service_uids=distinct_uids()))


def ctx(cfg, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


class DirectLog:
    """A log client that reaches the log's handler with a fixed, kernel-shaped
    caller identity, as the real socket would."""

    def __init__(self, service: LogService, caller: CallContext, label="balance_service"):
        self.service = service
        self.caller = caller
        self.label = label
        self.calls = 0

    async def deliver(self, **kwargs):
        self.calls += 1
        return await self.service.append(self.caller, {"producer": self.label, **kwargs})


class LoseAcknowledgement:
    """The log commits the append, then the reply never arrives."""

    def __init__(self, real) -> None:
        self.real = real

    async def deliver(self, **kwargs):
        await self.real.deliver(**kwargs)
        raise RpcError("no_response", "append")


class AlwaysFails:
    def __init__(self, exc) -> None:
        self.exc = exc
        self.calls = 0

    async def deliver(self, **kwargs):
        self.calls += 1
        raise self.exc


class Stalls:
    async def deliver(self, **kwargs):
        await asyncio.Event().wait()


class FixedReceipt:
    def __init__(self, make) -> None:
        self.make = make

    async def deliver(self, **kwargs):
        return self.make(kwargs["event_id"])


def run_all_operations(store: BalanceStore) -> dict[str, dict]:
    """Setup plus one of every monetary operation. Returns the receipts."""
    store.define_asset(ADMIN, ASSET)
    store.open_account(ADMIN, "wallet-alice", asset_code=ASSET, owner_ref="agent-alice")
    store.open_account(ADMIN, "wallet-bob", asset_code=ASSET, owner_ref="agent-bob")
    store.open_account(
        ADMIN, "svc-revenue", asset_code=ASSET, owner_ref="synthetic-service", kind="system",
    )
    r: dict[str, dict] = {}
    r["issue"] = store.issue(
        FUNDER, "fund-1", asset_code=ASSET, amount=5 * UNIT + 123_456_789,
        to_account_id="wallet-alice", funding_ref="funding-1",
    )
    # Exact at the top of the range: no float anywhere on the way.
    r["issue_big"] = store.issue(
        FUNDER, "fund-2", asset_code=ASSET, amount=SQLITE_INT_MAX - 10 * UNIT,
        to_account_id="wallet-bob", funding_ref="funding-2",
    )
    r["transfer"] = store.transfer(
        ALICE, "pay-1", from_account_id="wallet-alice", to_account_id="wallet-bob",
        amount=UNIT + 1, refs={"invoice": "inv-0001"},
    )
    r["hold"] = store.hold(
        ALICE, "hold-1", from_account_id="wallet-alice", payee_account_id="svc-revenue",
        amount=2 * UNIT,
    )
    r["capture"] = store.capture(
        ALICE, "capture-1", hold_id=r["hold"]["hold_id"], amount=UNIT + 7,
    )
    r["hold2"] = store.hold(
        ALICE, "hold-2", from_account_id="wallet-alice", payee_account_id="svc-revenue",
        amount=3,
    )
    r["void"] = store.void(ALICE, "void-1", hold_id=r["hold2"]["hold_id"])
    r["compensate"] = store.compensate(
        ADMIN, "fix-1", operation_id=r["transfer"]["operation_id"], amount=1,
    )
    return r


def ledger_snapshot(store: BalanceStore) -> dict:
    return {
        t: [tuple(row) for row in store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
        for t in LEDGER_TABLES
    }


def outbox_content(store: BalanceStore) -> list[tuple]:
    cols = ", ".join(OUTBOX_CONTENT)
    return [tuple(r) for r in store.db.execute(f"SELECT {cols} FROM audit_outbox ORDER BY stream_seq")]


def outbox_rows(store: BalanceStore) -> list[dict]:
    return [dict(r) for r in store.db.execute("SELECT * FROM audit_outbox ORDER BY stream_seq")]


def end_backoff(store: BalanceStore) -> None:
    with transaction(store.db) as conn:
        conn.execute("UPDATE audit_outbox SET next_attempt_at = '' WHERE status = 'pending'")


def trusted_count(log: LogService) -> int:
    return log.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0]


def balance_rows_in_log(log: LogService) -> list[dict]:
    return [
        {**dict(r), "payload": json.loads(r["payload"])}
        for r in log.db.execute(
            "SELECT * FROM trusted_events WHERE event_type LIKE 'balance.%' ORDER BY seq"
        )
    ]


@pytest.fixture
def store(tmp_path):
    s = BalanceStore(tmp_path / "balance" / "balance.db")
    yield s
    s.close()


@pytest.fixture
def separated(separated_config, store):
    """(log service, balance store, delivery) with distinct synthetic uids."""
    log = LogService(separated_config)
    client = DirectLog(log, ctx(separated_config, Role.BALANCE))
    delivery = BalanceLogDelivery(store, separated_config, log_client=client)
    yield log, store, delivery
    log.db.close()


# --------------------------------------------------------------------------
# Every event delivered, exact, attributed, chained
# --------------------------------------------------------------------------


async def test_every_event_type_is_delivered_exactly_and_attributed(separated, separated_config):
    log, store, delivery = separated
    receipts = run_all_operations(store)
    before = ledger_snapshot(store)

    assert await delivery.deliver_pending() == {"delivered": 12, "rejected": 0, "failed": 0}

    rows = outbox_rows(store)
    events = balance_rows_in_log(log)
    assert [e["event_type"] for e in events] == ALL_TYPES_IN_ORDER
    # Every ledger and setup type; the metered incident types are delivered
    # in tests/test_balance_metered.py, the external receipt types in
    # tests/test_balance_external_receipts.py.
    assert set(ALL_TYPES_IN_ORDER) == (
        DELIVERABLE_EVENT_TYPES - INCIDENT_EVENT_TYPES - EXTERNAL_EVENT_TYPES
    )
    # Stream order is log order, one entry per outbox row.
    assert [e["payload"]["_event"]["id"] for e in events] == [r["event_id"] for r in rows]

    for row, event in zip(rows, events):
        assert row["status"] == "delivered"
        assert (row["log_seq"], row["log_entry_hash"], row["log_ts"]) == (
            event["seq"], event["entry_hash"], event["ts"],
        )
        # Producer from the uid, not from the label the client sent.
        assert event["producer"] == "balance"
        assert event["actor"] == row["actor"]
        sent = json.loads(row["payload"])
        assert {k: v for k, v in event["payload"].items() if k != "_event"} == sent
        assert event["payload"]["_event"] == {
            "id": row["event_id"], "occurred_at": row["occurred_at"], "version": 1,
        }

    by_id = {e["payload"]["_event"]["id"]: e for e in events}
    for name, receipt in receipts.items():
        payload = by_id[receipt["event_id"]]["payload"]
        assert payload["operation_id"] == receipt["operation_id"]
        assert payload["amount"] == receipt["amount"]
        assert type(payload["amount"]) is int
        assert payload["payer_account_id"] == receipt["payer_account_id"]
        assert payload["payee_account_id"] == receipt["payee_account_id"]
        assert payload["initiator"] == receipt["initiator"]
        assert by_id[receipt["event_id"]]["actor"] == receipt["actor"]
    assert by_id[receipts["issue_big"]["event_id"]]["payload"]["amount"] == SQLITE_INT_MAX - 10 * UNIT
    assert by_id[receipts["capture"]["event_id"]]["payload"]["released_amount"] == UNIT - 7

    dash = ctx(separated_config, Role.DASH)
    assert (await log.verify(dash, {"from_seq": 1}))["ok"] is True
    assert ledger_snapshot(store) == before
    assert store.verify()["ok"] is True

    status = delivery.status()
    assert status["producer"] == "balance"
    assert (status["pending"], status["delivered"], status["rejected"]) == (0, 12, 0)
    assert status["oldest_pending"] is None


async def test_tampering_with_a_delivered_amount_is_detected(separated, separated_config):
    log, store, delivery = separated
    receipts = run_all_operations(store)
    await delivery.deliver_pending()

    seq = outbox_rows(store)[4]["log_seq"]  # the first issue
    amount = str(receipts["issue"]["amount"])
    with transaction(log.db) as conn:
        conn.execute(
            "UPDATE trusted_events SET payload = replace(payload, ?, ?) WHERE seq = ?",
            (amount, amount[:-1] + "0", seq),
        )
    result = await log.verify(ctx(separated_config, Role.DASH), {"from_seq": 1})
    assert result["ok"] is False and result["first_bad_seq"] == seq


async def test_existing_history_and_chain_are_preserved(separated, separated_config):
    """Events already in the log, before Balance writes anything, keep their
    rows and hashes; the chain verifies across both."""
    log, store, delivery = separated
    for role, event_type in ((Role.AUTH, "account.created"), (Role.CAP, "payment.executed")):
        await log.append(ctx(separated_config, role), {"event_type": event_type, "payload": {"i": 1}})
    history = [tuple(r) for r in log.db.execute("SELECT * FROM trusted_events ORDER BY seq")]

    run_all_operations(store)
    await delivery.deliver_pending()

    after = [tuple(r) for r in log.db.execute("SELECT * FROM trusted_events ORDER BY seq")]
    assert after[: len(history)] == history
    assert len(after) == len(history) + 12
    assert (await log.verify(ctx(separated_config, Role.DASH), {"from_seq": 1}))["ok"] is True


# --------------------------------------------------------------------------
# Duplicates, conflicts, invalid receipts
# --------------------------------------------------------------------------


async def test_resending_a_delivered_event_returns_the_original_receipt(separated):
    log, store, delivery = separated
    run_all_operations(store)
    await delivery.deliver_pending()
    count = trusted_count(log)

    row = outbox_rows(store)[6]
    again = await delivery.log_client.deliver(
        event_id=row["event_id"], event_type=row["event_type"], actor=row["actor"],
        payload=json.loads(row["payload"]), occurred_at=row["occurred_at"],
        event_version=row["event_version"],
    )
    assert again["duplicate"] is True
    assert (again["seq"], again["entry_hash"]) == (row["log_seq"], row["log_entry_hash"])
    assert trusted_count(log) == count


async def test_conflicting_event_id_is_rejected_kept_and_skipped(separated, separated_config):
    log, store, delivery = separated
    run_all_operations(store)
    first = outbox_rows(store)[0]
    before = ledger_snapshot(store)

    # The same id already recorded for this producer with other content.
    forged = json.loads(first["payload"])
    forged["precision"] = 2
    await delivery.log_client.deliver(
        event_id=first["event_id"], event_type=first["event_type"], actor=first["actor"],
        payload=forged, occurred_at=first["occurred_at"], event_version=1,
    )

    assert await delivery.deliver_pending() == {"delivered": 11, "rejected": 1, "failed": 0}
    rows = outbox_rows(store)
    assert rows[0]["status"] == "rejected"
    assert rows[0]["last_error"].startswith("event_id_conflict")
    assert all(r["status"] == "delivered" for r in rows[1:])

    status = delivery.status()
    assert status["rejected"] == 1
    [rejected] = status["rejected_events"]
    assert rejected["event_id"] == first["event_id"]
    assert "payload" not in rejected and "actor" not in rejected

    # Terminal and retained: not retried, not deletable, not editable.
    await delivery.deliver_pending()
    assert outbox_rows(store)[0]["attempts"] == 1
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(store.db) as conn:
            conn.execute("DELETE FROM audit_outbox WHERE stream_seq = ?", (first["stream_seq"],))
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(store.db) as conn:
            conn.execute(
                "UPDATE audit_outbox SET status = 'pending' WHERE stream_seq = ?",
                (first["stream_seq"],),
            )
    assert ledger_snapshot(store) == before
    assert store.verify()["ok"] is True


VALID_HASH = "a" * 64
VALID_TS = "2026-12-15T10:00:00.000000+00:00"


@pytest.mark.parametrize(
    "make, expected",
    [
        (lambda eid: {"seq": 7, "entry_hash": VALID_HASH, "ts": VALID_TS,
                      "event_id": "evt_bal_" + "0" * 32}, "receipt_mismatch"),
        (lambda eid: {"seq": 7, "entry_hash": VALID_HASH, "ts": VALID_TS}, "receipt_mismatch"),
        (lambda eid: {"seq": "7", "entry_hash": VALID_HASH, "ts": VALID_TS,
                      "event_id": eid}, "malformed_receipt"),
        (lambda eid: {"seq": 7, "entry_hash": "nope", "ts": VALID_TS,
                      "event_id": eid}, "malformed_receipt"),
        (lambda eid: None, "malformed_receipt"),
    ],
)
async def test_invalid_receipt_is_not_delivery(separated_config, store, make, expected):
    run_all_operations(store)
    before = ledger_snapshot(store)
    delivery = BalanceLogDelivery(store, separated_config, log_client=FixedReceipt(make))

    assert await delivery.deliver_pending() == {"delivered": 0, "rejected": 0, "failed": 1}
    first, second, *_ = outbox_rows(store)
    assert first["status"] == "pending" and first["last_error"] == expected
    assert first["log_seq"] is None
    assert second["attempts"] == 0  # the line is held
    assert ledger_snapshot(store) == before


# --------------------------------------------------------------------------
# Outage, lost acknowledgement, status-write failure, restart, bounds
# --------------------------------------------------------------------------


async def test_log_failure_never_changes_the_ledger(separated_config, store):
    run_all_operations(store)
    before, content = ledger_snapshot(store), outbox_content(store)

    for exc in (RpcError("unavailable", "synthetic"), RpcError("denied"),
                RpcError("internal_error"), ConnectionResetError("synthetic")):
        client = AlwaysFails(exc)
        delivery = BalanceLogDelivery(store, separated_config, log_client=client)
        end_backoff(store)
        assert (await delivery.deliver_pending())["failed"] == 1
        assert client.calls == 1

    rows = outbox_rows(store)
    assert all(r["status"] == "pending" for r in rows)
    assert rows[0]["attempts"] == 4 and all(r["attempts"] == 0 for r in rows[1:])
    assert ledger_snapshot(store) == before
    assert outbox_content(store) == content
    assert store.verify()["ok"] is True

    # The store keeps working while the log is out.
    store.transfer(ALICE, "pay-during-outage", from_account_id="wallet-alice",
                   to_account_id="wallet-bob", amount=5)
    assert store.verify()["ok"] is True


async def test_lost_acknowledgement_is_recorded_once(separated):
    log, store, delivery = separated
    run_all_operations(store)
    real = delivery.relay.log_client
    delivery.relay.log_client = LoseAcknowledgement(real)

    assert (await delivery.deliver_pending())["failed"] == 1
    first = outbox_rows(store)[0]
    assert first["status"] == "pending" and first["last_error"].startswith("no_response")
    assert trusted_count(log) == 1  # the log did commit it

    delivery.relay.log_client = real
    end_backoff(store)
    assert (await delivery.deliver_pending())["delivered"] == 12
    assert trusted_count(log) == 12
    assert outbox_rows(store)[0]["log_seq"] == 1


STATUS_WRITE_FAILURE = (
    "CREATE TRIGGER synthetic_status_failure BEFORE UPDATE OF status ON audit_outbox "
    "WHEN NEW.status = 'delivered' "
    "BEGIN SELECT RAISE(ABORT, 'synthetic status write failure'); END"
)


async def test_failure_writing_delivered_status_is_recovered_without_a_copy(separated):
    log, store, delivery = separated
    run_all_operations(store)
    before = ledger_snapshot(store)
    with transaction(store.db) as conn:
        conn.execute(STATUS_WRITE_FAILURE)

    with pytest.raises(sqlite3.DatabaseError):
        await delivery.deliver_pending()
    assert not store.db.in_transaction
    first = outbox_rows(store)[0]
    assert first["status"] == "pending" and first["log_seq"] is None
    assert trusted_count(log) == 1
    seq = log.db.execute("SELECT seq FROM trusted_events").fetchone()[0]

    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER synthetic_status_failure")
    assert (await delivery.deliver_pending())["delivered"] == 12
    assert trusted_count(log) == 12
    assert outbox_rows(store)[0]["log_seq"] == seq
    assert ledger_snapshot(store) == before


async def test_after_status_write_nothing_is_resent_even_after_restart(
    separated, separated_config, tmp_path
):
    log, store, delivery = separated
    run_all_operations(store)
    await delivery.deliver_pending()
    client = delivery.relay.log_client
    calls = client.calls

    assert await delivery.deliver_pending() == {"delivered": 0, "rejected": 0, "failed": 0}
    store.close()
    reopened = BalanceStore(tmp_path / "balance" / "balance.db")
    try:
        again = BalanceLogDelivery(reopened, separated_config, log_client=client)
        assert await again.deliver_pending() == {"delivered": 0, "rejected": 0, "failed": 0}
        assert client.calls == calls
        assert trusted_count(log) == 12
        assert reopened.verify()["ok"] is True
    finally:
        reopened.close()  # the fixture's second close() of `store` is a no-op


async def test_passes_are_bounded_and_sends_time_out(separated_config, store):
    run_all_operations(store)
    cfg = with_delivery(separated_config, outbox_send_timeout_seconds=0.05)
    log = LogService(cfg)
    try:
        delivery = BalanceLogDelivery(
            store, cfg, log_client=DirectLog(log, ctx(cfg, Role.BALANCE)),
        )
        assert (await delivery.deliver_pending(limit=2))["delivered"] == 2
        assert [r["status"] for r in outbox_rows(store)][:3] == ["delivered", "delivered", "pending"]

        delivery.relay.log_client = Stalls()
        result = await asyncio.wait_for(delivery.deliver_pending(), timeout=5)
        assert result == {"delivered": 0, "rejected": 0, "failed": 1}
        row = outbox_rows(store)[2]
        assert row["status"] == "pending" and row["last_error"].startswith("timeout")
        assert row["next_attempt_at"] > row["last_attempt_at"]
    finally:
        log.db.close()


# --------------------------------------------------------------------------
# Real sockets (development config): outage, restart, Auth alongside
# --------------------------------------------------------------------------


async def test_outage_and_restarts_over_real_sockets_with_auth_alongside(config, tmp_path):
    cfg = with_delivery(config)
    db_path = tmp_path / "balance" / "balance.db"

    # Log down: operations commit, events stay pending.
    store = BalanceStore(db_path)
    receipts = run_all_operations(store)
    delivery = BalanceLogDelivery(store, cfg)
    assert (await delivery.deliver_pending())["failed"] == 1
    assert delivery.status()["pending"] == 12
    assert delivery.status()["oldest_pending"]["last_error"].startswith("unavailable")
    before = ledger_snapshot(store)
    store.close()

    log_service = LogService(cfg)
    log_server = log_service.build_server()
    await log_server.start()
    auth_service = AuthService(cfg)
    auth_server = auth_service.build_server()
    await auth_server.start()
    store = BalanceStore(db_path)  # Balance restarted
    try:
        account = await RpcClient(cfg.paths.auth_socket).call("create_account")
        delivery = BalanceLogDelivery(store, cfg)
        end_backoff(store)
        assert (await delivery.deliver_pending())["delivered"] == 12

        log = RpcClient(cfg.paths.log_socket)
        events = await log.call("query", ascending=True, limit=1000)
        balance_events = [e for e in events if e["event_type"].startswith("balance.")]
        assert [e["event_type"] for e in balance_events] == ALL_TYPES_IN_ORDER
        # One shared uid: the producer cannot be authenticated here.
        assert {e["producer"] for e in balance_events} == {"unverified:balance_service"}
        by_id = {e["payload"]["_event"]["id"]: e["payload"] for e in balance_events}
        assert by_id[receipts["issue_big"]["event_id"]]["amount"] == SQLITE_INT_MAX - 10 * UNIT

        # Auth delivery is unaffected.
        auth_events = [e for e in events if e["event_type"] == "account.created"]
        assert [e["payload"]["account_id"] for e in auth_events] == [account["account_id"]]
        assert auth_events[0]["producer"] == "unverified:auth_service"
        assert (await RpcClient(cfg.paths.auth_socket).call("audit_outbox_status"))["delivered"] == 1
        assert isinstance(auth_service.relay, AuthOutboxRelay)

        assert (await log.call("verify", from_seq=1))["ok"] is True
        assert ledger_snapshot(store) == before
        assert store.verify()["ok"] is True
    finally:
        store.close()
        await auth_server.stop()
        auth_service.store.db.close()
        await log_server.stop()
        log_service.db.close()


async def test_log_restart_mid_stream_keeps_order(config, tmp_path):
    cfg = with_delivery(config)
    store = BalanceStore(tmp_path / "balance" / "balance.db")
    log_service = LogService(cfg)
    server = log_service.build_server()
    await server.start()
    try:
        run_all_operations(store)
        delivery = BalanceLogDelivery(store, cfg)
        assert (await delivery.deliver_pending(limit=5))["delivered"] == 5

        await server.stop()
        log_service.db.close()
        assert (await delivery.deliver_pending())["failed"] == 1

        log_service = LogService(cfg)  # same ledger file
        server = log_service.build_server()
        await server.start()
        end_backoff(store)
        assert (await delivery.deliver_pending())["delivered"] == 7

        events = await RpcClient(cfg.paths.log_socket).call("query", ascending=True, limit=100)
        assert [e["payload"]["_event"]["id"] for e in events] == [
            r["event_id"] for r in outbox_rows(store)
        ]
        assert (await RpcClient(cfg.paths.log_socket).call("verify", from_seq=1))["ok"] is True
    finally:
        store.close()
        await server.stop()
        log_service.db.close()


# --------------------------------------------------------------------------
# Confidentiality: who may read monetary records
# --------------------------------------------------------------------------


async def test_financial_records_are_hidden_from_other_readers(separated, separated_config):
    log, store, delivery = separated
    await log.append(ctx(separated_config, Role.AUTH), {"event_type": "account.created",
                                                         "payload": {"account_id": "acct-1"}})
    await log.append(ctx(separated_config, Role.CAP), {"event_type": "payment.executed",
                                                        "payload": {"usd": 1}})
    run_all_operations(store)
    await delivery.deliver_pending()

    probes = [
        {}, {"limit": 1000}, {"ascending": True},
        {"event_type": "balance.issued"},
        {"event_type_prefix": "balance."}, {"event_type_prefix": "bal"},
        {"event_type_prefix": "%"}, {"event_type_prefix": "_alance"},
        {"actor": "synthetic-owner"}, {"after_seq": 1},
    ]
    for role in NON_FINANCIAL_READERS:
        for args in probes:
            rows = await log.query(ctx(separated_config, role), dict(args))
            assert not any(r["event_type"].startswith("balance.") for r in rows), (role, args)
        visible = {r["event_type"] for r in await log.query(ctx(separated_config, role), {})}
        assert visible == {"account.created", "payment.executed"}

    for role in (Role.DASH, Role.LOG):
        rows = await log.query(ctx(separated_config, role), {"event_type_prefix": "balance."})
        assert len(rows) == 12

    policy = log.build_server().policy
    balance_uid = separated_config.uid(Role.BALANCE)
    for verb in ("query", "verify", "stats", "fetched_urls", "append_claim"):
        assert not policy.allows(verb, balance_uid), verb
    assert policy.allows("append", balance_uid)


async def test_no_credential_or_free_text_in_delivered_records(separated):
    """Monetary payloads hold the receipt's identifiers and integers only."""
    log, store, delivery = separated
    receipts = run_all_operations(store)
    await delivery.deliver_pending()
    allowed = set(receipts["transfer"]) - {"event_id"}
    for event in balance_rows_in_log(log):
        payload = {k: v for k, v in event["payload"].items() if k != "_event"}
        if event["event_type"] in ("balance.asset_defined", "balance.account_opened"):
            continue
        assert set(payload) <= allowed | {"hold_amount", "released_amount"}
        for value in payload.values():
            assert value is None or isinstance(value, (int, str, dict))


# --------------------------------------------------------------------------
# Non-spoofing: who may write monetary records, and what
# --------------------------------------------------------------------------


def monetary_args(**overrides):
    args = {
        "producer": "balance_service", "event_type": "balance.issued", "actor": "synthetic-owner",
        "payload": {"operation_id": "op_synthetic", "amount": 5},
        "event_id": "evt_bal_" + "1" * 32, "occurred_at": VALID_TS, "event_version": 1,
    }
    args.update(overrides)
    return args


async def test_only_the_balance_producer_may_write_monetary_records(separated_config):
    log = LogService(separated_config)
    try:
        for role in (*OTHER_WRITERS, Role.LOG, Role.TELEMETRY, Role.DELIVERY):
            with pytest.raises(RpcError) as excinfo:
                await log.append(ctx(separated_config, role), monetary_args())
            assert excinfo.value.code == "denied", role
        assert trusted_count(log) == 0

        result = await log.append(
            ctx(separated_config, Role.BALANCE), monetary_args(producer="auth_service"),
        )
        assert result["duplicate"] is False
        producer = log.db.execute("SELECT producer FROM trusted_events").fetchone()[0]
        assert producer == "balance"

        # A refused caller learns nothing about the existing id.
        with pytest.raises(RpcError) as excinfo:
            await log.append(ctx(separated_config, Role.DASH), monetary_args())
        assert excinfo.value.code == "denied"
    finally:
        log.db.close()


@pytest.mark.parametrize(
    "event_type",
    ["test.event", "payment.executed", "account.created", "grant.created",
     "system.freeze", "research.fetch", "balance.minted", "balance"],
)
async def test_balance_producer_may_write_only_approved_monetary_types(
    separated_config, event_type,
):
    log = LogService(separated_config)
    try:
        with pytest.raises(RpcError) as excinfo:
            await log.append(
                ctx(separated_config, Role.BALANCE), monetary_args(event_type=event_type),
            )
        assert excinfo.value.code == "denied"
        assert trusted_count(log) == 0
    finally:
        log.db.close()


@pytest.mark.parametrize(
    "overrides",
    [
        {"event_id": None, "occurred_at": None, "event_version": None},
        {"actor": ""},
        {"actor": "Bearer abcdefghijklmnopqrstuvwxyz0123"},
        {"payload": {"amount": 5, "refs": {"token": "synthetic-ref-0001"}}},
        {"payload": {"amount": 5, "refs": {"invoice": "ghp_" + "A" * 20}}},
    ],
)
async def test_monetary_records_are_refused_not_rewritten(separated_config, overrides):
    log = LogService(separated_config)
    try:
        args = {k: v for k, v in monetary_args(**overrides).items() if v is not None}
        with pytest.raises(RpcError) as excinfo:
            await log.append(ctx(separated_config, Role.BALANCE), args)
        assert excinfo.value.code == "bad_request"
        assert trusted_count(log) == 0
    finally:
        log.db.close()


async def test_event_that_redaction_would_alter_is_rejected_locally(separated):
    log, store, delivery = separated
    store.define_asset(ADMIN, ASSET)
    store.open_account(ADMIN, "wallet-alice", asset_code=ASSET, owner_ref="agent-alice")
    store.open_account(ADMIN, "wallet-bob", asset_code=ASSET, owner_ref="agent-bob")
    store.issue(FUNDER, "fund-1", asset_code=ASSET, amount=10, to_account_id="wallet-alice",
                funding_ref="funding-1")
    store.transfer(ALICE, "pay-1", from_account_id="wallet-alice", to_account_id="wallet-bob",
                   amount=3, refs={"invoice": "ghp_" + "A" * 20})
    store.transfer(ALICE, "pay-2", from_account_id="wallet-alice", to_account_id="wallet-bob",
                   amount=2)
    before = ledger_snapshot(store)
    calls_before = delivery.relay.log_client.calls

    assert await delivery.deliver_pending() == {"delivered": 5, "rejected": 1, "failed": 0}
    rows = outbox_rows(store)
    assert rows[4]["status"] == "rejected" and rows[4]["last_error"] == REJECT_REDACTION
    assert delivery.relay.log_client.calls == calls_before + 5  # never sent
    assert rows[5]["status"] == "delivered"
    assert "ghp_" not in json.dumps(balance_rows_in_log(log))
    assert ledger_snapshot(store) == before
    assert store.verify()["ok"] is True


async def test_unconfigured_balance_role_means_nobody_writes_monetary_records(config):
    uids = distinct_uids()
    del uids[Role.BALANCE]
    cfg = dataclasses.replace(config, service_uids=uids)
    log = LogService(cfg)
    try:
        for role in uids:
            with pytest.raises(RpcError) as excinfo:
                await log.append(CallContext(uid=uids[role], gid=None, pid=None), monetary_args())
            assert excinfo.value.code == "denied"
        stray = CallContext(uid=29_999, gid=None, pid=None)
        assert not log.build_server().policy.allows("append", stray.uid)
        # Policy is exactly what it was before the Balance role existed.
        policy = log.build_server().policy
        assert policy.verb_uids["append"] == cfg.uids(*log_module.WRITER_ROLES)
        # Other producers keep writing as before.
        assert (await log.append(CallContext(uid=uids[Role.CAP], gid=None, pid=None),
                                 {"event_type": "payment.executed", "payload": {}}))["seq"] == 1
    finally:
        log.db.close()


# --------------------------------------------------------------------------
# Configuration: opt-in, fail closed
# --------------------------------------------------------------------------


def test_log_event_types_match_what_the_store_writes():
    assert log_module.BALANCE_EVENT_TYPES == DELIVERABLE_EVENT_TYPES
    assert all(log_module.reserved_role(t) is Role.BALANCE for t in DELIVERABLE_EVENT_TYPES)


def test_delivery_requires_explicit_enablement(config, store):
    with pytest.raises(ConfigError):
        BalanceLogDelivery(store, config)  # no `balance` section
    for flag in (False, "true", 1, None):
        raw = {**config.raw, "balance": {"trusted_log_delivery": flag}}
        with pytest.raises(ConfigError):
            BalanceLogDelivery(store, dataclasses.replace(config, raw=raw))
    uids = dict(config.service_uids)
    del uids[Role.BALANCE]
    with pytest.raises(ConfigError):
        BalanceLogDelivery(store, with_delivery(dataclasses.replace(config, service_uids=uids)))


def test_production_delivery_refuses_shared_or_unavailable_identity(config):
    uids = distinct_uids()
    prod = with_delivery(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    assert check_delivery_config(prod, process_uid=uids[Role.BALANCE]) == uids[Role.BALANCE]

    with pytest.raises(ConfigError):  # not running as the Balance user
        check_delivery_config(prod, process_uid=uids[Role.AUTH])
    for other in (Role.LOG, Role.DASH, Role.AUTH, Role.TELEMETRY):
        shared = dict(uids)
        shared[Role.BALANCE] = uids[other]
        cfg = dataclasses.replace(prod, service_uids=shared)
        with pytest.raises(ConfigError):
            check_delivery_config(cfg, process_uid=shared[Role.BALANCE])


@pytest.mark.parametrize("other", [Role.LOG, Role.DASH, Role.AUTH, Role.TELEMETRY, Role.CAP])
def test_production_log_refuses_a_balance_uid_shared_with_any_role(config, other):
    uids = distinct_uids()
    uids[Role.BALANCE] = uids[other]
    with pytest.raises(ConfigError) as excinfo:
        LogService(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    assert "balance" in str(excinfo.value)
    assert not config.paths.ledger_db.exists()


def test_production_log_starts_without_a_balance_role(config):
    uids = distinct_uids()
    del uids[Role.BALANCE]
    log = LogService(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    log.db.close()


@pytest.fixture
def fake_users(monkeypatch):
    """Synthetic unix users; anything else does not exist."""
    users = {name: 30_000 + i for i, name in enumerate(sorted(
        list(config_module.DEFAULT_SERVICE_USERS.values()) + ["cp-balance"]
    ))}

    class Entry:
        def __init__(self, uid):
            self.pw_uid = uid

    def getpwnam(name):
        if name not in users:
            raise KeyError(name)
        return Entry(users[name])

    monkeypatch.setattr(config_module.pwd, "getpwnam", getpwnam)
    monkeypatch.delenv("CONTROL_PLANE_CONFIG", raising=False)
    monkeypatch.delenv("CONTROL_PLANE_MODE", raising=False)
    return users


def _write(tmp_path, config, **extra):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump({**config.raw, **extra}))
    return path


def test_existing_config_gains_no_balance_role(config, tmp_path, fake_users):
    loaded = load_config(_write(tmp_path, config, mode="production"))
    assert not loaded.has_role(Role.BALANCE)
    assert Role.BALANCE not in loaded.service_uids
    assert set(loaded.service_uids) == set(Role) - {Role.BALANCE}


def test_balance_role_only_when_named_explicitly(config, tmp_path, fake_users):
    loaded = load_config(_write(
        tmp_path, config, mode="production", service_users={"balance": "cp-balance"},
    ))
    assert loaded.uid(Role.BALANCE) == fake_users["cp-balance"]

    with pytest.raises(ConfigError):  # configured but the user does not exist
        load_config(_write(
            tmp_path, config, mode="production", service_users={"balance": "cp-nobody"},
        ))
    for empty in ("", None, "  ", 5):
        with pytest.raises(ConfigError):
            load_config(_write(
                tmp_path, config, mode="production", service_users={"balance": empty},
            ))


def test_development_mode_is_not_proof_of_isolation(config):
    """Every role is this uid: the Balance producer cannot be told apart, and
    the restriction to monetary types cannot apply. Documented, not hidden."""
    assert config.uid(Role.BALANCE) == os.getuid()
    log = LogService(config)
    try:
        assert not log._is_balance_producer(ctx(config, Role.BALANCE))
    finally:
        log.db.close()


# --------------------------------------------------------------------------
# Configuration alignment across Balance, the Trusted Log and Auth
# --------------------------------------------------------------------------

SHIPPED_CONFIG = (
    Path(__file__).resolve().parent.parent / "control-plane" / "policy" / "control_plane.yaml"
)


def test_shipped_config_leaves_balance_delivery_off():
    """Policy: delivery is opt-in. The shipped config names no Balance user
    and does not enable delivery."""
    raw = yaml.safe_load(SHIPPED_CONFIG.read_text()) or {}
    assert "balance" not in (raw.get("service_users") or {})
    assert not (raw.get("balance") or {}).get("trusted_log_delivery", False)


def test_default_tuning_matches_the_auth_relay(config, store):
    """Same keys and defaults as Auth; Auth's own relay is unchanged (no
    per-send timeout)."""
    auth = AuthService(config)
    try:
        delivery = BalanceLogDelivery(store, with_delivery(config))
        assert delivery.settings == TUNING_DEFAULTS
        for attr in ("batch_size", "poll_interval", "base_backoff", "max_backoff", "flush_timeout"):
            assert getattr(delivery.relay, attr) == getattr(auth.relay, attr), attr
        assert delivery.relay.send_timeout == 15.0
        assert auth.relay.send_timeout is None
        assert auth.relay.prepare is None
        assert delivery.relay.log_client.producer == "balance_service"
        assert auth.log.producer == "auth_service"
    finally:
        auth.store.db.close()


def test_valid_tuning_is_applied_exactly(config, store):
    tuning = {
        "outbox_batch_size": 7,
        "outbox_poll_seconds": 3,
        "outbox_retry_base_seconds": 0.5,
        "outbox_retry_max_seconds": 0.5,
        "outbox_flush_timeout_seconds": 4.25,
        "outbox_send_timeout_seconds": 9,
    }
    delivery = BalanceLogDelivery(store, with_delivery(config, **tuning))
    relay = delivery.relay
    assert (relay.batch_size, relay.poll_interval, relay.base_backoff, relay.max_backoff,
            relay.flush_timeout, relay.send_timeout) == (7, 3.0, 0.5, 0.5, 4.25, 9.0)
    assert all(type(v) is float for k, v in delivery.settings.items() if k != "outbox_batch_size")


BAD_SECONDS = [True, False, 0, 0.0, -1, float("nan"), float("inf"), "1", None, [], 86_401]


@pytest.mark.parametrize(
    "tuning",
    [
        *({"outbox_batch_size": v} for v in (True, 0, -1, 1.5, "50", None, 10_001)),
        *({key: v} for key in TUNING_DEFAULTS if key != "outbox_batch_size" for v in BAD_SECONDS),
        {"outbox_retry_base_seconds": 10, "outbox_retry_max_seconds": 5},
        {"outbox_batchsize": 5},
        {"outbox_send_timeout": 5},
    ],
    ids=repr,
)
def test_malformed_tuning_refuses_delivery(config, store, tuning):
    cfg = with_delivery(config, **tuning)
    with pytest.raises(ConfigError):
        delivery_settings(cfg)
    with pytest.raises(ConfigError):
        check_delivery_config(cfg)
    with pytest.raises(ConfigError):
        BalanceLogDelivery(store, cfg)
    # Refused before anything was sent or changed.
    assert store.db.execute("SELECT COUNT(*) FROM audit_outbox").fetchone()[0] == 0


def test_balance_tuning_does_not_touch_auth(config):
    """Strict Balance validation leaves Auth's parsing exactly as it was."""
    raw = {**config.raw, "balance": {"trusted_log_delivery": True, "outbox_batch_size": 0}}
    auth = AuthService(dataclasses.replace(config, raw=raw))
    try:
        assert auth.relay.batch_size == 50
    finally:
        auth.store.db.close()


@pytest.mark.parametrize("other", [r for r in Role if r is not Role.BALANCE])
def test_balance_and_log_agree_on_identity_separation(config, other):
    """In production the Balance process and the Trusted Log apply the same
    rule: the Balance uid belongs to no other role."""
    uids = distinct_uids()
    prod = with_delivery(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))

    assert check_delivery_config(prod, process_uid=uids[Role.BALANCE]) == uids[Role.BALANCE]
    log = LogService(prod)
    log.db.close()

    shared = dict(uids)
    shared[Role.BALANCE] = uids[other]
    bad = dataclasses.replace(prod, service_uids=shared)
    with pytest.raises(ConfigError):
        check_delivery_config(bad, process_uid=shared[Role.BALANCE])
    with pytest.raises(ConfigError):
        log_module.check_writer_uid_separation(bad)


def test_unconfigured_balance_identity_is_refused_by_both(config):
    uids = distinct_uids()
    del uids[Role.BALANCE]
    prod = with_delivery(dataclasses.replace(config, mode=Mode.PRODUCTION, service_uids=uids))
    with pytest.raises(ConfigError):
        check_delivery_config(prod, process_uid=29_000)
    log = LogService(prod)  # the log starts, with no Balance writer at all
    try:
        assert Role.BALANCE not in log_module._append_roles(prod)
    finally:
        log.db.close()


# --------------------------------------------------------------------------
# Confidentiality and identity separation (documented policy)
# --------------------------------------------------------------------------


def test_financial_readers_are_exactly_owner_and_operator(separated_config):
    assert log_module.FINANCIAL_READER_ROLES == (Role.DASH, Role.LOG)
    assert Role.BALANCE not in log_module.WRITER_ROLES
    log = LogService(separated_config)
    try:
        for role in Role:
            assert log._may_read_financial(ctx(separated_config, role)) is (
                role in (Role.DASH, Role.LOG)
            ), role
        policy = log.build_server().policy
        balance_uid = separated_config.uid(Role.BALANCE)
        assert policy.verb_uids["query"] == (
            separated_config.uids(*log_module.WRITER_ROLES) | {separated_config.uid(Role.LOG)}
        )
        for verb, allowed in policy.verb_uids.items():
            assert (balance_uid in allowed) is (verb == "append"), verb
    finally:
        log.db.close()


FORBIDDEN_STATUS_KEYS = {
    "payload", "actor", "amount", "initiator", "payer_account_id", "payee_account_id",
    "refs", "log_entry_hash",
}


def _all_keys(value):
    if isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from _all_keys(v)
    elif isinstance(value, list):
        for v in value:
            yield from _all_keys(v)


async def test_delivery_status_exposes_no_financial_content(separated):
    """status() reports counts and identifiers only, for delivered, rejected
    and pending rows alike."""
    log, store, delivery = separated
    store.define_asset(ADMIN, ASSET)
    store.open_account(ADMIN, "wallet-alice", asset_code=ASSET, owner_ref="agent-alice")
    store.open_account(ADMIN, "wallet-bob", asset_code=ASSET, owner_ref="agent-bob")
    store.issue(FUNDER, "fund-1", asset_code=ASSET, amount=987_654_321, to_account_id="wallet-alice",
                funding_ref="funding-1")
    store.transfer(ALICE, "pay-1", from_account_id="wallet-alice", to_account_id="wallet-bob",
                   amount=3, refs={"invoice": "ghp_" + "A" * 20})
    await delivery.deliver_pending()
    store.transfer(ALICE, "pay-2", from_account_id="wallet-alice", to_account_id="wallet-bob",
                   amount=123_123_123)
    delivery.relay.log_client = AlwaysFails(RpcError("unavailable", "synthetic"))
    end_backoff(store)
    assert (await delivery.deliver_pending())["failed"] == 1

    status = delivery.status()
    assert (status["pending"], status["delivered"], status["rejected"]) == (1, 4, 1)
    assert not FORBIDDEN_STATUS_KEYS & set(_all_keys(status))
    text = json.dumps(status)
    for secret in ("ghp_", "wallet-alice", "wallet-bob", "agent-alice", "synthetic-owner",
                   "987654321", "123123123", "inv"):
        assert secret not in text, secret
    assert status["rejected_events"][0]["last_error"] == REJECT_REDACTION
    assert status["oldest_pending"]["last_error"].startswith("unavailable")


async def test_event_ids_are_scoped_to_the_verified_producer(separated_config):
    """Identity separation: the same event id from Auth and from Balance are
    two independent records; neither producer can collide with or obtain the
    other's receipt, whatever label it sends."""
    log = LogService(separated_config)
    try:
        event_id = "evt_shared_" + "2" * 24
        auth = await log.append(ctx(separated_config, Role.AUTH), {
            "producer": "balance_service", "event_type": "account.created",
            "actor": "synthetic-owner", "payload": {"account_id": "acct-1"},
            "event_id": event_id, "occurred_at": VALID_TS, "event_version": 1,
        })
        balance = await log.append(
            ctx(separated_config, Role.BALANCE),
            monetary_args(producer="auth_service", event_id=event_id),
        )
        assert auth["duplicate"] is False and balance["duplicate"] is False
        assert auth["seq"] != balance["seq"]
        producers = [r[0] for r in log.db.execute(
            "SELECT producer FROM event_receipts WHERE event_id = ? ORDER BY seq", (event_id,)
        )]
        assert producers == ["auth", "balance"]
        assert (await log.verify(ctx(separated_config, Role.DASH), {"from_seq": 1}))["ok"] is True
    finally:
        log.db.close()


# --------------------------------------------------------------------------
# Review finding 1: the log itself requires the explicit opt-in
# (Balance role configured AND balance.trusted_log_delivery is exactly true)
# --------------------------------------------------------------------------

MISSING = object()


def with_balance_section(cfg, section=MISSING, **changes):
    """`cfg` with its `balance:` section replaced (MISSING removes it)."""
    raw = {k: v for k, v in cfg.raw.items() if k != "balance"}
    if section is not MISSING:
        raw["balance"] = section
    return dataclasses.replace(cfg, raw=raw, **changes)


def production(cfg, uids, *, delivery=MISSING):
    section = MISSING if delivery is MISSING else {"trusted_log_delivery": delivery}
    return with_balance_section(cfg, section, mode=Mode.PRODUCTION, service_uids=uids)


def ledger_rows(path) -> list[tuple]:
    conn = sqlite3.connect(str(path))
    try:
        return [tuple(r) for r in conn.execute("SELECT * FROM trusted_events ORDER BY seq")]
    finally:
        conn.close()


SECTIONS_THAT_DO_NOT_ENABLE = [
    pytest.param(MISSING, id="no-balance-section"),
    pytest.param({}, id="no-flag"),
    pytest.param({"trusted_log_delivery": False}, id="false"),
    pytest.param({"trusted_log_delivery": None}, id="null"),
    pytest.param({"trusted_log_delivery": "true"}, id="string-true"),
    pytest.param({"trusted_log_delivery": 1}, id="int-1"),
    pytest.param({"trusted_log_delivery": "yes"}, id="string-yes"),
    pytest.param({"trusted_log_delivery": [True]}, id="list"),
    pytest.param({"trusted_log_delivery": {"enabled": True}}, id="mapping"),
    pytest.param({"TRUSTED_LOG_DELIVERY": True}, id="wrong-case-key"),
    pytest.param(["trusted_log_delivery"], id="section-is-list"),
    pytest.param("trusted_log_delivery: true", id="section-is-string"),
    pytest.param(True, id="section-is-bool"),
]


@pytest.mark.parametrize("mode", [Mode.DEVELOPMENT, Mode.PRODUCTION])
@pytest.mark.parametrize("section", SECTIONS_THAT_DO_NOT_ENABLE)
async def test_log_refuses_financial_appends_unless_explicitly_enabled(
    config, store, section, mode,
):
    """Balance role configured, distinct uids, but the opt-in is missing,
    false or invalid: the log refuses every monetary append, from every uid
    (the Balance uid included), and keeps serving everyone else."""
    cfg = with_balance_section(config, section, mode=mode, service_uids=distinct_uids())
    assert cfg.has_role(Role.BALANCE)
    assert not balance_log_delivery_enabled(cfg)

    log = LogService(cfg)  # a bad Balance opt-in does not stop the log
    try:
        for role in Role:
            with pytest.raises(RpcError) as excinfo:
                await log.append(ctx(cfg, role), monetary_args())
            assert excinfo.value.code == "denied", role
        assert trusted_count(log) == 0
        assert not log_module.financial_appends_enabled(cfg)

        policy = log.build_server().policy
        assert not policy.allows("append", cfg.uid(Role.BALANCE))
        assert policy.verb_uids["append"] == cfg.uids(*log_module.WRITER_ROLES)

        await log.append(ctx(cfg, Role.AUTH), {"event_type": "account.created",
                                               "payload": {"account_id": "acct-1"}})
        await log.append(ctx(cfg, Role.CAP), {"event_type": "payment.executed", "payload": {}})
        assert trusted_count(log) == 2
    finally:
        log.db.close()

    # The delivery client refuses the same configuration.
    with pytest.raises(ConfigError):
        check_delivery_config(cfg, process_uid=cfg.uid(Role.BALANCE))
    with pytest.raises(ConfigError):
        BalanceLogDelivery(store, cfg, process_uid=cfg.uid(Role.BALANCE))


async def test_flag_without_a_balance_role_authorizes_nothing(config):
    uids = distinct_uids()
    del uids[Role.BALANCE]
    cfg = with_delivery(dataclasses.replace(config, service_uids=uids))
    assert not balance_log_delivery_enabled(cfg)
    log = LogService(cfg)
    try:
        for uid in (*uids.values(), 29_999):
            with pytest.raises(RpcError) as excinfo:
                await log.append(CallContext(uid=uid, gid=None, pid=None), monetary_args())
            assert excinfo.value.code == "denied"
        assert trusted_count(log) == 0
        assert log.build_server().policy.verb_uids["append"] == cfg.uids(*log_module.WRITER_ROLES)
    finally:
        log.db.close()


async def test_shared_development_uid_needs_the_opt_in_too(config):
    """Before the fix, the shared development uid matched the Balance uid and
    could write `balance.*` with no opt-in at all."""
    assert config.has_role(Role.BALANCE) and "balance" not in config.raw
    log = LogService(config)
    try:
        with pytest.raises(RpcError) as excinfo:
            await log.append(ctx(config, Role.BALANCE), monetary_args())
        assert excinfo.value.code == "denied"
        assert trusted_count(log) == 0
    finally:
        log.db.close()

    enabled = with_delivery(config)  # same ledger, opt-in set: now accepted
    log = LogService(enabled)
    try:
        assert (await log.append(ctx(enabled, Role.BALANCE), monetary_args()))["seq"] == 1
    finally:
        log.db.close()


async def test_log_enforces_its_own_opt_in_whatever_the_client_says(config, store):
    """Receiving boundary: the Balance side is enabled, the log's own config
    is not. Nothing is recorded; rows stay pending; the ledger is untouched."""
    sender = with_delivery(dataclasses.replace(config, service_uids=distinct_uids()))
    receiver = with_balance_section(sender, {"trusted_log_delivery": False})
    log = LogService(receiver)
    try:
        run_all_operations(store)
        before, content = ledger_snapshot(store), outbox_content(store)
        client = DirectLog(log, ctx(receiver, Role.BALANCE))
        delivery = BalanceLogDelivery(store, sender, log_client=client)

        assert await delivery.deliver_pending() == {"delivered": 0, "rejected": 0, "failed": 1}
        assert client.calls == 1
        rows = outbox_rows(store)
        assert all(r["status"] == "pending" and r["log_seq"] is None for r in rows)
        assert rows[0]["last_error"].startswith("denied")
        assert trusted_count(log) == 0
        assert ledger_snapshot(store) == before
        assert outbox_content(store) == content
        assert store.verify()["ok"] is True
    finally:
        log.db.close()


async def test_delivery_client_rechecks_the_opt_in_before_every_pass(config, store):
    cfg = with_delivery(dataclasses.replace(config, service_uids=distinct_uids()))
    run_all_operations(store)
    client = AlwaysFails(RpcError("unavailable", "synthetic"))
    delivery = BalanceLogDelivery(store, cfg, log_client=client)
    before = outbox_rows(store)

    for value in (False, "true", 1, None, MISSING):
        if value is MISSING:
            del cfg.raw["balance"]["trusted_log_delivery"]
        else:
            cfg.raw["balance"]["trusted_log_delivery"] = value
        with pytest.raises(ConfigError):
            await delivery.deliver_pending()
        with pytest.raises(ConfigError):
            delivery.start()
        await delivery.flush()  # never raises; sends nothing

    assert client.calls == 0
    assert delivery._task is None
    assert outbox_rows(store) == before  # not even an attempt was recorded


# --------------------------------------------------------------------------
# Review finding 2: raw financial records only through an exclusive
# reader identity in production
# --------------------------------------------------------------------------


@pytest.mark.parametrize("delivery", [True, False, MISSING], ids=["on", "off", "absent"])
@pytest.mark.parametrize(
    "reader, other",
    [(Role.LOG, Role.TELEMETRY), (Role.LOG, Role.DELIVERY), (Role.DASH, Role.TELEMETRY)],
)
def test_production_log_refuses_a_shared_financial_reader(config, delivery, reader, other):
    """With a Balance role configured, delivery on or off, a financial
    reader's uid (the log operator included) must belong to no other role."""
    uids = distinct_uids()
    uids[other] = uids[reader]
    cfg = production(config, uids, delivery=delivery)

    with pytest.raises(ConfigError) as excinfo:
        log_module.check_financial_reader_separation(cfg)
    assert f"{reader.value}, {other.value}" in str(excinfo.value) or (
        f"{other.value}, {reader.value}" in str(excinfo.value)
    )
    with pytest.raises(ConfigError):
        LogService(cfg)
    assert not config.paths.ledger_db.exists()


def test_production_without_balance_or_financial_records_is_unchanged(config):
    """An existing configuration without Balance keeps starting as before,
    even with the log user shared with a non-writing role."""
    uids = distinct_uids()
    del uids[Role.BALANCE]
    uids[Role.TELEMETRY] = uids[Role.LOG]
    cfg = production(config, uids)
    log_module.check_financial_reader_separation(cfg)
    log = LogService(cfg)
    log.db.close()


async def test_existing_financial_records_keep_readers_exclusive_after_disabling(config):
    """Records written while delivery was on still require exclusive reader
    identities once delivery is off or the Balance user is removed."""
    uids = distinct_uids()
    enabled = production(config, uids, delivery=True)
    log = LogService(enabled)
    try:
        await log.append(ctx(enabled, Role.AUTH), {"event_type": "account.created",
                                                   "payload": {"account_id": "acct-1"}})
        await log.append(ctx(enabled, Role.BALANCE), monetary_args())
    finally:
        log.db.close()
    history = ledger_rows(config.paths.ledger_db)
    assert [r[3] for r in history] == ["account.created", "balance.issued"]

    shared = dict(uids)
    shared[Role.TELEMETRY] = uids[Role.LOG]
    for delivery in (False, MISSING):  # Balance user still configured
        with pytest.raises(ConfigError):
            LogService(production(config, shared, delivery=delivery))

    without_balance = dict(shared)
    del without_balance[Role.BALANCE]
    for delivery in (MISSING, False, True):  # Balance user removed
        with pytest.raises(ConfigError) as excinfo:
            LogService(production(config, without_balance, delivery=delivery))
        assert "log, telemetry" in str(excinfo.value)

    dash_shared = {**without_balance, Role.TELEMETRY: uids[Role.TELEMETRY],
                   Role.DELIVERY: uids[Role.DASH]}
    with pytest.raises(ConfigError):
        LogService(production(config, dash_shared))

    assert ledger_rows(config.paths.ledger_db) == history  # nothing rewritten

    # Exclusive identities: starts, keeps the records readable by the
    # owner only, and accepts no further monetary records.
    clean = dict(uids)
    del clean[Role.BALANCE]
    cfg = production(config, clean)
    log = LogService(cfg)
    try:
        dash = await log.query(ctx(cfg, Role.DASH), {"event_type_prefix": "balance."})
        assert [r["event_type"] for r in dash] == ["balance.issued"]
        for role in NON_FINANCIAL_READERS:
            rows = await log.query(ctx(cfg, role), {})
            assert [r["event_type"] for r in rows] == ["account.created"], role
        with pytest.raises(RpcError) as excinfo:
            await log.append(CallContext(uid=uids[Role.BALANCE], gid=None, pid=None),
                             monetary_args(event_id="evt_bal_" + "9" * 32))
        assert excinfo.value.code == "denied"
    finally:
        log.db.close()


async def test_production_query_refuses_financial_records_to_any_shared_uid(config):
    """Call-time check, independent of the startup check: even if a reader's
    uid became shared (startup check bypassed, configuration swapped), that
    uid gets query results with every `balance.*` event left out."""
    uids = distinct_uids()
    cfg = production(config, uids, delivery=True)
    log = LogService(cfg)
    try:
        await log.append(ctx(cfg, Role.AUTH), {"event_type": "account.created",
                                               "payload": {"account_id": "acct-1"}})
        await log.append(ctx(cfg, Role.BALANCE), monetary_args())

        for role in Role:
            rows = await log.query(ctx(cfg, role), {"limit": 1000})
            assert any(r["event_type"] == "balance.issued" for r in rows) is (
                role in (Role.DASH, Role.LOG)
            ), role

        for reader, other in ((Role.LOG, Role.TELEMETRY), (Role.LOG, Role.DASH),
                              (Role.DASH, Role.DELIVERY), (Role.DASH, Role.BALANCE)):
            shared = dict(uids)
            shared[other] = uids[reader]
            log.config = dataclasses.replace(cfg, service_uids=shared)
            caller = CallContext(uid=uids[reader], gid=None, pid=None)
            assert not log._may_read_financial(caller), (reader, other)
            for args in ({}, {"limit": 1000}, {"event_type": "balance.issued"},
                         {"event_type_prefix": "balance."}, {"actor": "synthetic-owner"}):
                rows = await log.query(caller, dict(args))
                assert not any(r["event_type"].startswith("balance.") for r in rows), args
            assert {r["event_type"] for r in await log.query(caller, {})} == {"account.created"}

        log.config = cfg
        assert not log._may_read_financial(CallContext(uid=29_999, gid=None, pid=None))
    finally:
        log.db.close()
