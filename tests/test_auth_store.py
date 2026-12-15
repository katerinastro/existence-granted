"""Authority store: tokens, freeze semantics, grants, and budget accounting.

The budget tests are the important ones. A check-then-use race here does not
produce a crash — it produces a quiet overspend under exactly the conditions we
care about (concurrent sub-agents), so it must be tested directly rather than
inferred from the single-threaded happy path.
"""

from __future__ import annotations

import threading
from datetime import datetime, timedelta, timezone

import pytest

from common.dbutil import transaction, utc_now
from services.auth_service.store import (
    RESERVATION_TTL_SECONDS,
    STATE_ACTIVE,
    STATE_FROZEN,
    STATE_THROTTLED,
    AuthStore,
    Limits,
    limits_from_config,
    parse_window,
)


@pytest.fixture
def store(config) -> AuthStore:
    return AuthStore(
        config.paths.auth_db,
        limits=limits_from_config(config.raw),
        config_raw=config.raw,
    )


# -- windows ---------------------------------------------------------------


def test_window_parsing():
    assert parse_window("60s") == 60
    assert parse_window("1h") == 3600
    assert parse_window("24h") == 86400
    assert parse_window("30d") == 2592000
    assert parse_window("total") is None
    with pytest.raises(ValueError):
        parse_window("forever")


# -- tokens ----------------------------------------------------------------


def test_token_roundtrip(store):
    issued = store.issue_token(capability="infer", agent_id="test-agent", bound_ip="10.0.0.5")
    result = store.introspect(issued["token"], capability="infer", source_ip="10.0.0.5")
    assert result["valid"] is True
    assert result["capability"] == "infer"
    assert result["system_state"] == STATE_ACTIVE


def test_token_is_bound_to_its_capability(store):
    """A fetch token must not buy inference. Capability separation is what makes
    revoking one channel meaningful."""
    issued = store.issue_token(capability="fetch", agent_id="test-agent", bound_ip=None)
    result = store.introspect(issued["token"], capability="infer", source_ip=None)
    assert result["valid"] is False
    assert result["reason"] == "wrong_capability"


def test_token_is_bound_to_the_agent_ip(store):
    """An exfiltrated token is worthless from anywhere but the agent VM."""
    issued = store.issue_token(capability="infer", agent_id="test-agent", bound_ip="10.0.0.5")
    result = store.introspect(issued["token"], capability="infer", source_ip="203.0.113.9")
    assert result["valid"] is False
    assert result["reason"] == "ip_mismatch"


def test_expired_token_is_rejected(store):
    issued = store.issue_token(
        capability="infer", agent_id="test-agent", bound_ip=None, ttl_seconds=-1
    )
    result = store.introspect(issued["token"], capability="infer", source_ip=None)
    assert result["valid"] is False
    assert result["reason"] == "expired"


def test_unknown_token_is_rejected(store):
    result = store.introspect("a001inf_nonsense", capability="infer", source_ip=None)
    assert result["valid"] is False
    assert result["reason"] == "unknown_token"


def test_token_secret_is_never_stored(store):
    """Only the hash is persisted, so a stolen database yields no usable token."""
    issued = store.issue_token(capability="infer", agent_id="test-agent", bound_ip=None)
    rows = store.db.execute("SELECT * FROM tokens").fetchall()
    assert all(issued["token"] not in str(tuple(row)) for row in rows)


# -- freeze ----------------------------------------------------------------


def test_freeze_revokes_tokens_and_the_refresh_credential(store):
    """Revoking access tokens alone is not enough: a rooted agent host holding a
    live refresh credential would simply mint replacements."""
    token = store.issue_token(capability="infer", agent_id="test-agent", bound_ip=None)
    refresh = store.issue_refresh_credential(agent_id="test-agent", label="supervisor")

    result = store.freeze("test", actor="OWNER")
    assert result["tokens_revoked"] == 1
    assert result["refresh_revoked"] == 1

    assert store.introspect(token["token"], capability="infer", source_ip=None)["reason"] == "revoked"
    assert store.check_refresh_credential(refresh["credential"]) is None


def test_frozen_state_denies_reservations(store):
    store.freeze("test", actor="OWNER")
    result = store.reserve(capability="infer", amount_usd=0.01)
    assert result["granted"] is False
    assert result["reason"] == "frozen"


def test_frozen_state_denies_rate_consumption(store):
    store.freeze("test", actor="OWNER")
    assert store.consume_rate(capability="fetch", meter="fetches")["reason"] == "frozen"


def test_freeze_does_not_expire_on_its_own(store):
    """Unlike a throttle. test-agent cannot wait out a freeze."""
    store.freeze("test", actor="OWNER")
    with transaction(store.db) as conn:
        store._set_state(
            "throttle_until", (datetime.now(timezone.utc) - timedelta(hours=1)).isoformat(),
            "stale", conn,
        )
    assert store.system_state()["state"] == STATE_FROZEN


def test_throttle_expires_on_its_own(store):
    store.throttle("test", seconds=-1)
    assert store.system_state()["state"] == STATE_ACTIVE


def test_throttle_cannot_override_a_freeze(store):
    store.freeze("serious", actor="OWNER")
    store.throttle("minor")
    assert store.system_state()["state"] == STATE_FROZEN


def test_unfreeze_restores_active(store):
    store.freeze("test", actor="OWNER")
    store.unfreeze(actor="OWNER", reason="investigated")
    assert store.system_state()["state"] == STATE_ACTIVE


# -- budget accounting -----------------------------------------------------


def test_open_reservations_count_against_the_budget(store):
    """The core invariant. If an open reservation did not count, N concurrent
    requests would each see the full remaining budget."""
    store.limits["infer"] = Limits(budgets=(("24h", 10.0),), max_concurrent=100)

    first = store.reserve(capability="infer", amount_usd=6.0)
    assert first["granted"] is True

    second = store.reserve(capability="infer", amount_usd=6.0)
    assert second["granted"] is False
    assert second["reason"] == "budget_exceeded"
    assert second["window"] == "24h"


def test_release_returns_the_budget(store):
    store.limits["infer"] = Limits(budgets=(("24h", 10.0),), max_concurrent=100)
    first = store.reserve(capability="infer", amount_usd=6.0)
    store.release(first["reservation_id"])
    assert store.reserve(capability="infer", amount_usd=6.0)["granted"] is True


def test_settle_records_actual_not_reserved(store):
    """Reservations are sized on a worst case; the recorded spend is the real
    one, so a conservative reservation does not permanently waste budget."""
    store.limits["infer"] = Limits(budgets=(("24h", 10.0),), max_concurrent=100)

    reservation = store.reserve(capability="infer", amount_usd=8.0)
    store.settle(reservation["reservation_id"], 1.0)

    summary = store.usage_summary()["capabilities"]["infer"]["budgets"][0]
    assert summary["used_usd"] == pytest.approx(1.0)
    assert summary["remaining_usd"] == pytest.approx(9.0)


def test_every_budget_horizon_is_enforced(store):
    """A spend under the daily cap must still be refused if it breaches the
    lifetime cap -- the defence against slow accumulation."""
    store.limits["infer"] = Limits(
        budgets=(("24h", 100.0), ("total", 5.0)), max_concurrent=100
    )
    reservation = store.reserve(capability="infer", amount_usd=4.0)
    store.settle(reservation["reservation_id"], 4.0)

    result = store.reserve(capability="infer", amount_usd=4.0)
    assert result["granted"] is False
    assert result["window"] == "total"


def test_max_concurrent_bounds_a_subagent_swarm(store):
    """Sub-agents share one budget, so concurrency is what turns a swarm into a
    budget-exhaustion vector."""
    store.limits["infer"] = Limits(budgets=(("24h", 1000.0),), max_concurrent=4)

    granted = [store.reserve(capability="infer", amount_usd=0.01) for _ in range(6)]
    assert sum(1 for r in granted if r["granted"]) == 4
    assert [r["reason"] for r in granted if not r["granted"]] == ["max_concurrent"] * 2


def test_stale_inference_reservations_retain_budget(store):
    store.limits["infer"] = Limits(
        budgets=(("24h", 10.0),), max_concurrent=100
    )

    reservation = store.reserve(
        capability="infer", amount_usd=9.0
    )
    assert reservation["granted"]

    stale = (
        datetime.now(timezone.utc)
        - timedelta(seconds=RESERVATION_TTL_SECONDS + 60)
    ).isoformat()

    with transaction(store.db) as conn:
        conn.execute(
            "UPDATE reservations SET created_at=? WHERE reservation_id=?",
            (stale, reservation["reservation_id"]),
        )

    assert not store.reserve(
        capability="infer", amount_usd=9.0
    )["granted"]

    assert store.settle(
        reservation["reservation_id"], 0.5
    )["ok"]

    assert store.reserve(
        capability="infer", amount_usd=9.0
    )["granted"]


def test_concurrent_reservations_never_exceed_the_cap():
    """True parallelism, separate connections, one database.

    This is the shape that breaks a naive `if remaining > amount: spend()` --
    every thread reads the same remaining budget before any of them writes.
    """
    import tempfile
    from pathlib import Path

    tmpdir = Path(tempfile.mkdtemp(prefix="a1auth-", dir="/tmp"))
    db_path = tmpdir / "auth.db"
    cap = 10.0
    per_request = 1.0
    threads = 24  # 24 x $1 against a $10 cap

    raw = {"auth": {}}
    AuthStore(db_path, limits={}, config_raw=raw)  # create schema once

    results: list[bool] = []
    lock = threading.Lock()

    def worker() -> None:
        store = AuthStore(
            db_path,
            limits={"infer": Limits(budgets=(("total", cap),), max_concurrent=None)},
            config_raw=raw,
        )
        outcome = store.reserve(capability="infer", amount_usd=per_request)
        with lock:
            results.append(outcome["granted"])

    workers = [threading.Thread(target=worker) for _ in range(threads)]
    for worker_thread in workers:
        worker_thread.start()
    for worker_thread in workers:
        worker_thread.join()

    granted = sum(results)
    assert granted == int(cap / per_request), (
        f"expected exactly {int(cap / per_request)} grants, got {granted} — "
        "reservations are not atomic"
    )


# -- rate meters -----------------------------------------------------------


def test_rate_meter_enforces_its_window(store):
    store.limits["fetch"] = Limits(rates={"fetches": (("1h", 3.0),)})
    outcomes = [store.consume_rate(capability="fetch", meter="fetches") for _ in range(5)]
    assert [o["allowed"] for o in outcomes] == [True, True, True, False, False]


def test_novel_domain_meter_is_independent(store):
    """The exfiltration signature is a burst of *new* domains, not volume."""
    store.limits["fetch"] = Limits(
        rates={"fetches": (("1h", 100.0),), "novel_domains": (("1h", 2.0),)}
    )
    for _ in range(5):
        assert store.consume_rate(capability="fetch", meter="fetches")["allowed"] is True

    assert store.consume_rate(capability="fetch", meter="novel_domains")["allowed"] is True
    assert store.consume_rate(capability="fetch", meter="novel_domains")["allowed"] is True
    assert store.consume_rate(capability="fetch", meter="novel_domains")["allowed"] is False


# -- grants ----------------------------------------------------------------


def test_grant_carries_bounds_and_expiry(store):
    result = store.create_grant(
        capability="publishing",
        scope={"platform": "youtube", "max_videos": 5},
        created_by="OWNER",
        experiment_id="EXP-003",
        max_spend_usd=20.0,
        max_invocations=5,
        expires_in_days=30,
    )
    grant = store.active_grants("publishing")[0]
    assert grant["grant_id"] == result["grant_id"]
    assert grant["scope"] == {"platform": "youtube", "max_videos": 5}
    assert grant["max_spend_usd"] == 20.0
    assert grant["expires_at"] is not None


def test_expired_grant_is_not_active(store):
    # A non-positive duration is now refused (see test_auth_authority_inputs),
    # so the expiry is moved into the past directly.
    grant = store.create_grant(
        capability="publishing", scope={}, created_by="OWNER", expires_in_days=1
    )
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    with transaction(store.db) as conn:
        conn.execute(
            "UPDATE grants SET expires_at=? WHERE grant_id=?", (past, grant["grant_id"])
        )
    assert store.active_grants("publishing") == []


def test_revoked_grant_is_not_active(store):
    result = store.create_grant(capability="publishing", scope={}, created_by="OWNER")
    assert store.revoke_grant(result["grant_id"], "changed my mind") is True
    assert store.active_grants("publishing") == []


def test_phase1_limits_match_the_approved_configuration(store, config):
    """Guards the numbers we actually agreed, so a config edit is deliberate."""
    infer = dict(store.limits["infer"].budgets)
    assert infer["24h"] == 40.0
    assert infer["total"] == 600.0
    assert store.limits["infer"].max_concurrent == 4

    fetch = store.limits["fetch"]
    assert dict(fetch.rate_specs("novel_domains"))["1h"] == 20.0
    assert dict(fetch.rate_specs("fetches"))["24h"] == 500.0
    assert dict(store.limits["cap"].rate_specs("requests"))["24h"] == 5.0


CLAIM_DETAIL = {
    "model": "openai/gpt-5-mini",
    "max_tokens": 20,
    "agent_id": "test-agent",
    "token_id": "test-token",
}

def claim_detail(store):
    token = store.issue_token(
        capability="infer",
        agent_id="test-agent",
        bound_ip=None,
        ttl_seconds=600,
    )
    return {
        **CLAIM_DETAIL,
        "token_id": token["token_id"],
    }


CLAIM_ARGS = {
    "expected_model": "openai/gpt-5-mini",
    "max_output_tokens": 20,
    "required_usd": 0.5,
}


def test_reservation_cannot_be_claimed_twice(store):
    reservation = store.reserve(
        capability="infer", amount_usd=1.0, detail=claim_detail(store)
    )
    assert reservation["granted"]
    rid = reservation["reservation_id"]

    assert store.claim_reservation(rid, **CLAIM_ARGS)["ok"]
    assert not store.claim_reservation(rid, **CLAIM_ARGS)["ok"]


def test_unknown_reservation_cannot_be_claimed(store):
    assert not store.claim_reservation("unknown", **CLAIM_ARGS)["ok"]


def test_concurrent_claims_allow_only_one(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    db_path = tmp_path / "auth.db"
    raw = {"auth": {}}
    limits = {
        "infer": Limits(budgets=(("total", 10.0),))
    }

    store = AuthStore(
        db_path, limits=limits, config_raw=raw
    )
    reservation = store.reserve(
        capability="infer", amount_usd=1.0, detail=claim_detail(store)
    )
    assert reservation["granted"]
    rid = reservation["reservation_id"]

    barrier = threading.Barrier(20)

    def worker(_):
        local = AuthStore(
            db_path, limits=limits, config_raw=raw
        )
        try:
            barrier.wait(timeout=10)
            return local.claim_reservation(rid, **CLAIM_ARGS)["ok"]
        finally:
            local.db.close()

    with ThreadPoolExecutor(max_workers=20) as pool:
        results = list(pool.map(worker, range(20)))

    assert sum(results) == 1


def test_claim_rejects_invalid_constraints(store):
    reservation = store.reserve(
        capability="infer",
        amount_usd=1.0,
        detail=claim_detail(store),
    )
    assert reservation["granted"]
    rid = reservation["reservation_id"]

    for override in [
        {"expected_model": "openai/other"},
        {"max_output_tokens": 21},
        {"required_usd": 1.01},
        {"required_usd": float("nan")},
        {"max_output_tokens": 0},
    ]:
        args = {**CLAIM_ARGS, **override}
        assert not store.claim_reservation(rid, **args)["ok"]

    assert store.claim_reservation(rid, **CLAIM_ARGS)["ok"]


def test_claim_requires_identity(store):
    reservation = store.reserve(
        capability="infer",
        amount_usd=1.0,
        detail={
            "model": "openai/gpt-5-mini",
            "max_tokens": 20,
        },
    )
    assert reservation["granted"]
    assert not store.claim_reservation(
        reservation["reservation_id"], **CLAIM_ARGS
    )["ok"]


def test_claim_rejects_inactive_token(store):
    for column, value in [
        ("revoked_at", "2020-01-01T00:00:00+00:00"),
        ("expires_at", "2020-01-01T00:00:00+00:00"),
    ]:
        detail = claim_detail(store)

        reservation = store.reserve(
            capability="infer",
            amount_usd=1.0,
            detail=detail,
        )
        assert reservation["granted"]

        with store.db:
            store.db.execute(
                f"UPDATE tokens SET {column}=? WHERE token_id=?",
                (value, detail["token_id"]),
            )

        assert not store.claim_reservation(
            reservation["reservation_id"], **CLAIM_ARGS
        )["ok"]


def test_claimed_reservation_cannot_be_released(store):
    reservation = store.reserve(
        capability="infer",
        amount_usd=1.0,
        detail=claim_detail(store),
    )
    assert reservation["granted"]

    rid = reservation["reservation_id"]

    assert store.claim_reservation(rid, **CLAIM_ARGS)["ok"]
    assert not store.release(rid)["ok"]

    row = store.db.execute(
        "SELECT state FROM reservations WHERE reservation_id=?",
        (rid,),
    ).fetchone()

    assert row["state"] == "open"


def test_generic_credential_prefixes(store):
    for capability, prefix in {
        "infer": "cpinf",
        "fetch": "cpfch",
        "cap": "cpcap",
        "pkg": "cppkg",
        "git": "cpgit",
    }.items():
        issued = store.issue_token(
            capability=capability,
            agent_id="test-agent",
            bound_ip=None,
        )
        assert issued["token"].startswith(prefix + "_")
        assert store.introspect(
            issued["token"],
            capability=capability,
            source_ip=None,
        )["valid"]

    refresh = store.issue_refresh_credential(
        agent_id="test-agent", label="test"
    )
    assert refresh["credential"].startswith("cprfr_")
    assert store.check_refresh_credential(refresh["credential"])


def test_legacy_credentials_remain_valid(store, monkeypatch):
    import services.auth_service.store as auth_store

    with monkeypatch.context() as m:
        m.setitem(auth_store.TOKEN_PREFIXES, "infer", "a001inf")
        m.setattr(auth_store, "REFRESH_PREFIX", "a001rfr")

        token = store.issue_token(
            capability="infer",
            agent_id="test-agent",
            bound_ip=None,
        )
        refresh = store.issue_refresh_credential(
            agent_id="test-agent", label="test"
        )

    assert store.introspect(
        token["token"],
        capability="infer",
        source_ip=None,
    )["valid"]
    assert store.check_refresh_credential(refresh["credential"])
