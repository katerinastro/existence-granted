"""Issue 63: registration, recovery isolation and first-binding serialization."""
import sqlite3
from contextlib import contextmanager

import pytest

import test_gateway_inference as g
import test_offline_provider_recovery as r
from test_gateway_inference import world
from common.config import ConfigError
from services.gateway_service import inference


class Forward:
    def __init__(self, src, phase=None):
        self.bound_source = src
        self.reads = 0
        self.phase = phase

    def __getattr__(self, key):
        return getattr(self.bound_source, key)

    @property
    def binds_dispatch(self):
        self.reads += 1
        if self.phase == "changed":
            return lambda d: True
        if self.phase == "down" or self.reads % 2 == self.phase:
            raise sqlite3.OperationalError("temporary")
        return self.bound_source.binds_dispatch


def register(w, forward):
    return g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                            services={g.SVC: forward})


@pytest.mark.parametrize("phase", [0, 1, None])
async def test_restart(world, phase):
    w = world
    await g.infer(w, w.alice, "prior")
    ref = g.binding(w, w.alice, "prior")["dispatch_id"]
    await g._interrupt(w, w.alice, "pending", "held", w.gateway)
    forward = Forward(w.adapter, phase)
    for _ in range(10):
        meter = register(w, forward)
        await meter.reconcile(limit=1)
        assert (await meter.review_evidence(ref))["consistent"] == 1
    assert g.balance_row(w, w.alice, "pending")["state"] == "settled"
    assert len(w.provider.executions) == g.ops(w, "capture") == 2


@pytest.mark.parametrize("fault", ["down", "changed"])
async def test_registration_refuses_permanent_or_changed_hook(world, fault):
    forward = Forward(world.adapter, fault)
    with pytest.raises(ConfigError):
        register(world, forward)
    assert forward.reads == (g.BalanceMetered.IDENTITY_READS if fault == "down" else 1)
    assert not world.store.db.in_transaction
    assert not world.provider.executions


async def test_selection_budget_is_per_group():
    st, a, b = r.ledger(), r.service("a"), r.service("b")
    meter = r.register(st, a, b)
    probes = []
    for service in (a, b):
        for i in range(10):
            r.add(st, service.service_id, service.service_id + str(i), "dispatching")
        service.binds_dispatch = lambda d: probes.append(d["service_id"]) or False
    result = await meter.reconcile(limit=1)
    assert result["examined"] == 0
    assert probes.count("a") == probes.count("b") == 4


async def test_block_at_binding_boundary(world, monkeypatch):
    w = world
    await g.infer(w, w.alice, "prior")
    bind = w.adapter.bind

    def bind_after_block(**kwargs):
        with g.transaction(w.store.db) as conn:
            conn.execute("INSERT INTO metered_review_blocks VALUES (?, ?, ?, ?, ?)",
                         (w.alice.account_id, "prior", g.SVC, w.adapter.recovery_owner(), g.utc_now()))
        return bind(**kwargs)

    with monkeypatch.context() as mp:
        mp.setattr(w.adapter, "bind", bind_after_block)
        assert (await g.infer_error(w, w.alice, "new")).code == "service_unavailable"
    retry = await g.infer_error(w, w.alice, "new", prompt="changed retry")
    assert retry.code == "service_unavailable"
    assert w.adapter.binding(w.alice.account_id, "new") is None
    assert g.balance_row(w, w.alice, "new") is None
    assert len(w.provider.executions) == g.ops(w, "capture") == 1


async def test_balance_writer_excluded_through_gateway_commit(world, monkeypatch):
    w = world
    path = w.store.db.execute("PRAGMA database_list").fetchone()[2]
    assert path
    other = sqlite3.connect(path, timeout=0)
    original = inference.transaction
    seen = []

    @contextmanager
    def observe(db, **kwargs):
        with original(db, **kwargs) as conn:
            yield conn
            binding = db is w.adapter.db and not seen and w.adapter.binding(w.alice.account_id, "new")
            if binding:
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    other.execute("BEGIN IMMEDIATE")
        if binding:
            with pytest.raises(sqlite3.OperationalError, match="locked"):
                other.execute("BEGIN IMMEDIATE")
            seen.append(True)

    try:
        monkeypatch.setattr(inference, "transaction", observe)
        await g.infer(w, w.alice, "new")
        assert seen == [True]
        other.execute("BEGIN IMMEDIATE")
        other.rollback()
    finally:
        other.close()


@pytest.mark.parametrize("fault", [ConfigError, sqlite3.OperationalError, TypeError, ValueError])
async def test_hook_failure_isolated(world, tmp_path, monkeypatch, fault):
    w = world
    quote = await g.serve_service(w, g.OTHER_SVC, "other-quote", w.bob)
    other, _, gateway = g.open_gateway(w, tmp_path / "other.db", quote, g.make_provider())
    try:
        await g._interrupt(w, w.alice, "bad", "held", w.gateway)
        await g._interrupt(w, w.bob, "good", "held", gateway)
        meter = g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                                 services={g.SVC: Forward(w.adapter), g.OTHER_SVC: other})

        def fail(d):
            raise fault("temporary")

        with monkeypatch.context() as mp:
            mp.setattr(w.adapter, "binds_dispatch", fail)
            for _ in range(10):
                await meter.reconcile(limit=2)
            assert g.balance_row(w, w.bob, "good")["state"] == "settled"
            assert g.balance_row(w, w.alice, "bad")["state"] == "held"
            assert g.ops(w, "capture") == 1
        await meter.reconcile(limit=2)
        assert g.balance_row(w, w.alice, "bad")["state"] == "settled"
        assert g.ops(w, "capture") == 2
    finally:
        other.close()
