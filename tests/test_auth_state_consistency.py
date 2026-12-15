"""Authority state transitions and rate accounting under concurrent use.

Like test_auth_authority_inputs.py, each interleaving is forced: a wrapped
connection runs a one-shot callback, which commits from a *separate* SQLite
connection, just before a chosen statement. No sleeps, no timing. One
threaded test checks the rate cap's total under real contention; its
assertion does not depend on how the threads are scheduled.

Everything is synthetic: generated ids, a fictional resource, loopback IPs.
"""

from __future__ import annotations

import sqlite3
import threading
from datetime import datetime

import pytest

from common.dbutil import transaction, utc_now
from common.sockrpc import RpcError
from services.auth_service.store import (
    STATE_ACTIVE,
    STATE_FROZEN,
    STATE_THROTTLED,
    Limits,
    SystemFrozen,
)
from services.auth_service.service import build_http_app

from test_audit_outbox import http, owner_ctx
from test_auth_authority_inputs import (  # noqa: F401  (rpc, stack_config: fixtures)
    HookedConnection,
    RESOURCE_ID,
    authority,
    open_store,
    provision,
    rpc,
    run_hooked,
    seed,
    stack_config,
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


def stored_state(db: sqlite3.Connection) -> tuple[str, str]:
    row = db.execute("SELECT value, reason FROM system_state WHERE key='state'").fetchone()
    return row["value"], row["reason"]


def usage_rows(db: sqlite3.Connection, meter: str) -> int:
    return db.execute(
        "SELECT COUNT(*) FROM usage_events WHERE meter=?", (meter,)
    ).fetchone()[0]


async def run_hooked_async(store, prefix: str, callback, action):
    fired = []

    def wrapped():
        callback()
        fired.append(True)

    real = store.db
    store.db = HookedConnection(real, prefix, wrapped)
    try:
        return await action()
    finally:
        store.db = real
        assert fired, f"hook on {prefix!r} never ran"


# --------------------------------------------------------------------------
# Throttle expiry is a conditional transition
# --------------------------------------------------------------------------


def test_freeze_committed_during_throttle_expiry_is_not_overwritten(store, other):
    """Before the fix the expiry wrote ACTIVE unconditionally, so this exact
    interleaving lifted an owner freeze with no owner action."""
    store.throttle("synthetic", seconds=-1)  # already ran out

    result = run_hooked(
        store, "BEGIN IMMEDIATE",
        lambda: other.freeze("synthetic", actor="OWNER"),
        store.system_state,
    )

    assert result["state"] == STATE_FROZEN
    assert stored_state(store.db)[0] == STATE_FROZEN
    assert other.system_state()["state"] == STATE_FROZEN
    # Every authority check still sees the freeze.
    assert store.consume_rate(capability="fetch", meter="fetches")["reason"] == "frozen"
    assert store.reserve(capability="infer", amount_usd=0.0)["reason"] == "frozen"


def test_new_throttle_committed_during_expiry_is_kept(store, other):
    store.throttle("old", seconds=-1)
    renewed = {}

    result = run_hooked(
        store, "BEGIN IMMEDIATE",
        lambda: renewed.update(other.throttle("renewed")),
        store.system_state,
    )

    assert result == {"state": STATE_THROTTLED, "reason": "renewed", "until": renewed["until"]}
    assert stored_state(store.db) == (STATE_THROTTLED, "renewed")


def test_unfreeze_committed_during_expiry_is_not_rewritten(store, other):
    """The re-read finds ACTIVE and writes nothing: the owner's record of
    the transition stays as written."""
    store.throttle("old", seconds=-1)

    result = run_hooked(
        store, "BEGIN IMMEDIATE",
        lambda: other.unfreeze(actor="OWNER", reason="synthetic"),
        store.system_state,
    )

    assert result["state"] == STATE_ACTIVE
    assert result["reason"].startswith("unfrozen by OWNER")
    assert stored_state(store.db)[1].startswith("unfrozen by OWNER")


def test_serial_throttle_expiry_still_transitions(store):
    store.throttle("synthetic", seconds=-1)
    assert store.system_state() == {
        "state": STATE_ACTIVE, "reason": "throttle expired", "until": None,
    }
    assert stored_state(store.db) == (STATE_ACTIVE, "throttle expired")


def test_running_throttle_is_reported_without_a_write(store):
    store.throttle("synthetic", seconds=3600)
    before = store.db.total_changes
    assert store.system_state()["state"] == STATE_THROTTLED
    assert store.db.total_changes == before


def test_freeze_and_unfreeze_semantics_unchanged(store):
    store.throttle("minor", seconds=-1)
    store.freeze("serious", actor="OWNER")
    # A stale throttle deadline never ends a freeze...
    assert store.system_state()["state"] == STATE_FROZEN
    # ...a throttle cannot replace it...
    assert store.throttle("minor")["state"] == STATE_FROZEN
    assert store.system_state()["state"] == STATE_FROZEN
    # ...and only the owner verb ends it.
    store.unfreeze(actor="OWNER", reason="investigated")
    assert store.system_state()["state"] == STATE_ACTIVE


# --------------------------------------------------------------------------
# A throttle never shortens a running throttle
# --------------------------------------------------------------------------


def test_shorter_throttle_does_not_shorten_a_running_one(store):
    long = store.throttle("long", seconds=3600)
    short = store.throttle("short", seconds=60)
    assert short["until"] == long["until"]
    assert store.system_state()["until"] == long["until"]


def test_longer_throttle_extends_a_running_one(store):
    short = store.throttle("short", seconds=60)
    long = store.throttle("long", seconds=3600)
    assert long["until"] > short["until"]
    assert store.system_state()["until"] == long["until"]


def test_throttle_after_expiry_starts_afresh(store):
    store.throttle("old", seconds=-1)
    fresh = store.throttle("new", seconds=60)
    assert fresh["until"] > utc_now()
    assert store.system_state()["state"] == STATE_THROTTLED


def test_throttle_deadline_uses_the_compared_timestamp_format(store):
    until = store.throttle("synthetic", seconds=60)["until"]
    now = utc_now()
    assert len(until) == len(now)
    assert datetime.fromisoformat(until) > datetime.fromisoformat(now)


# --------------------------------------------------------------------------
# Rate consumption reads the state under the write lock
# --------------------------------------------------------------------------


def test_freeze_committed_just_before_rate_transaction_denies_it(store, other):
    """Before the fix the state was read before BEGIN IMMEDIATE, so this
    interleaving consumed a rate unit while frozen."""
    result = run_hooked(
        store, "BEGIN IMMEDIATE",
        lambda: other.freeze("synthetic", actor="OWNER"),
        lambda: store.consume_rate(capability="fetch", meter="fetches"),
    )
    assert result == {"allowed": False, "reason": "frozen", "meter": "fetches", "window": ""}
    assert usage_rows(store.db, "fetches") == 0


def test_freeze_cannot_commit_inside_the_rate_transaction(store, other):
    attempted = []

    def freeze_while_locked():
        other.db.execute("PRAGMA busy_timeout=0")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            other.freeze("synthetic", actor="OWNER")
        attempted.append(True)

    result = run_hooked(
        store, "INSERT INTO usage_events", freeze_while_locked,
        lambda: store.consume_rate(capability="fetch", meter="fetches"),
    )
    assert attempted and result["allowed"] is True

    other.db.execute("PRAGMA busy_timeout=30000")
    other.freeze("synthetic", actor="OWNER")
    assert store.consume_rate(capability="fetch", meter="fetches")["reason"] == "frozen"
    assert usage_rows(store.db, "fetches") == 1


def test_rate_check_and_insert_cannot_be_interleaved(store, other):
    """A second consumer cannot read the meter between the first one's
    check and its insert, so both cannot pass on the last unit."""
    for s in (store, other):
        s.limits["fetch"] = Limits(rates={"fetches": (("1h", 1.0),)})
    attempted = []

    def consume_while_locked():
        other.db.execute("PRAGMA busy_timeout=0")
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            other.consume_rate(capability="fetch", meter="fetches")
        attempted.append(True)

    result = run_hooked(
        store, "INSERT INTO usage_events", consume_while_locked,
        lambda: store.consume_rate(capability="fetch", meter="fetches"),
    )
    assert attempted and result["allowed"] is True

    other.db.execute("PRAGMA busy_timeout=30000")
    assert other.consume_rate(capability="fetch", meter="fetches")["reason"] == "rate_exceeded"
    assert usage_rows(store.db, "fetches") == 1


def test_concurrent_rate_consumers_never_exceed_the_cap(config):
    cap, workers, attempts = 10, 6, 4
    # Created (and the schema migrated) on this thread before any worker
    # starts; used only here, for the final total.
    checker = open_store(config)
    barrier = threading.Barrier(workers, timeout=60)
    allowed: list[bool] = []
    errors: list[BaseException] = []
    lock = threading.Lock()

    def worker():
        # SQLite connections are bound to the thread that created them, so
        # each consumer opens, uses and closes its own store on its thread:
        # one connection per concurrent consumer, as in separate processes.
        s = None
        try:
            s = open_store(config)
            s.limits["fetch"] = Limits(rates={"fetches": (("1h", float(cap)),)})
            barrier.wait()
            for _ in range(attempts):
                ok = s.consume_rate(capability="fetch", meter="fetches")["allowed"]
                with lock:
                    allowed.append(ok)
        except BaseException as exc:  # surfaced below
            barrier.abort()  # never leave the other workers waiting
            with lock:
                errors.append(exc)
        finally:
            if s is not None:
                s.db.close()

    threads = [threading.Thread(target=worker, daemon=True) for _ in range(workers)]
    try:
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=60)
        assert not any(t.is_alive() for t in threads), "worker did not finish"
        assert not errors, errors
        assert len(allowed) == workers * attempts
        assert sum(allowed) == cap
        total = checker.db.execute(
            "SELECT SUM(amount) FROM usage_events WHERE meter='fetches'"
        ).fetchone()[0]
        assert total == cap
    finally:
        checker.db.close()


def test_missing_state_row_fails_closed_for_rate(store):
    store.db.execute("DELETE FROM system_state WHERE key='state'")
    assert store.consume_rate(capability="fetch", meter="fetches")["reason"] == "frozen"
    assert usage_rows(store.db, "fetches") == 0


def test_throttled_state_still_does_not_deny_rate(store):
    """Unchanged: only a freeze denies consumption."""
    store.throttle("synthetic", seconds=3600)
    assert store.consume_rate(capability="fetch", meter="fetches")["allowed"] is True


# --------------------------------------------------------------------------
# Delegation and owner token issue re-check the freeze under the lock
# --------------------------------------------------------------------------


def test_freeze_committed_just_before_delegation_denies_it(store, other):
    ids = seed(store)
    before = authority(store.db)["grants"]

    with pytest.raises(SystemFrozen):
        run_hooked(
            store, "BEGIN IMMEDIATE",
            lambda: other.freeze("synthetic", actor="OWNER"),
            lambda: store.delegate_grant(
                actor_account_id=ids["account"], parent_grant_id=ids["grant_id"],
                recipient_account_id=ids["recipient"], max_spend_usd=1.0,
            ),
        )
    assert authority(store.db)["grants"] == before


def test_delegation_after_unfreeze_works_again(store):
    ids = seed(store)
    store.freeze("synthetic", actor="OWNER")
    with pytest.raises(SystemFrozen):
        store.delegate_grant(
            actor_account_id=ids["account"], parent_grant_id=ids["grant_id"],
            recipient_account_id=ids["recipient"],
        )
    store.unfreeze(actor="OWNER", reason="synthetic")
    child = store.delegate_grant(
        actor_account_id=ids["account"], parent_grant_id=ids["grant_id"],
        recipient_account_id=ids["recipient"], max_spend_usd=1.0,
    )
    assert child["parent_grant_id"] == ids["grant_id"]


def test_freeze_committed_just_before_token_issue_denies_it(store, other):
    """A freeze revokes only the tokens that exist when it commits. Before
    the fix a token inserted just after it survived the freeze."""
    ids = seed(store)
    count = store.db.execute("SELECT COUNT(*) FROM tokens").fetchone()[0]

    with pytest.raises(SystemFrozen):
        run_hooked(
            store, "BEGIN IMMEDIATE",
            lambda: other.freeze("synthetic", actor="OWNER"),
            lambda: store.issue_token(
                capability="infer", agent_id=ids["account"], bound_ip="127.0.0.1",
                account_id=ids["account"], execution_id=ids["execution"],
                deny_if_frozen=True,
            ),
        )
    assert store.db.execute("SELECT COUNT(*) FROM tokens").fetchone()[0] == count
    assert store.db.execute(
        "SELECT COUNT(*) FROM tokens WHERE revoked_at IS NULL"
    ).fetchone()[0] == 0


def test_store_issue_token_default_is_unchanged(store):
    """The check is opt-in at the store; the service opts in."""
    store.freeze("synthetic", actor="OWNER")
    issued = store.issue_token(capability="infer", agent_id="synthetic", bound_ip=None)
    assert issued["token_id"]


async def test_issue_token_rpc_freeze_race_is_refused(rpc, other):
    service, auth = rpc
    account = (await auth.call("create_account"))["account_id"]
    execution = (await auth.call(
        "create_execution", account_id=account, resource_id=RESOURCE_ID,
    ))["execution_id"]
    count = service.store.db.execute("SELECT COUNT(*) FROM tokens").fetchone()[0]

    with pytest.raises(RpcError) as excinfo:
        await run_hooked_async(
            service.store, "BEGIN IMMEDIATE",
            lambda: other.freeze("synthetic", actor="OWNER"),
            lambda: service.issue_token(owner_ctx(), {
                "capability": "infer", "account_id": account,
                "execution_id": execution, "bound_ip": "127.0.0.1",
            }),
        )
    assert excinfo.value.code == "frozen"
    assert service.store.db.execute("SELECT COUNT(*) FROM tokens").fetchone()[0] == count


async def test_http_delegation_freeze_race_returns_frozen(rpc, other):
    service, auth = rpc
    ids = await provision(auth)
    before = authority(service.store.db)["grants"]

    status, body = await run_hooked_async(
        service.store, "BEGIN IMMEDIATE",
        lambda: other.freeze("synthetic", actor="OWNER"),
        lambda: http(
            build_http_app(service), "POST", "/authority/delegate",
            headers={"authorization": f"Bearer {ids['cap_token']}"},
            body={"parent_grant_id": ids["grant_id"],
                  "recipient_account_id": ids["recipient"], "max_spend_usd": 1.0},
        ),
    )
    assert (status, body) == (423, {"error": "frozen"})
    assert authority(service.store.db)["grants"] == before
