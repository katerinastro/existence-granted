"""Diagnostic tests of required behavior, independent of the five-fix patch."""
import dataclasses
import sqlite3
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock

import pytest

import test_gateway_inference as g
import test_gateway_openrouter as o
from test_gateway_openrouter import world
import test_offline_provider_recovery as r


def forward(w, a):
    proxy = NS(service_id=a.service_id, bound_source=a, recovery_owner=a.recovery_owner,
               dispatch=a.dispatch, status=a.status, binds_dispatch=a.binds_dispatch,
               executes_dispatch=a.executes_dispatch, balance_pin=a.balance_pin,
               admission_key=a.admission_key)
    return r.BalanceMetered(w.store, w.cfg, authority=w.balance_auth, services={o.SVC: proxy})


@pytest.mark.parametrize("reverse", [False, True])
async def test_forwarded_source_binding(world, reverse):
    w = world
    q = dataclasses.replace(o.QUOTE_A, quote_id="quote-alt")
    a = r.InferenceAdapter(w.gw_path, w.cfg, quote=q, provider=o.make_provider(w.transport),
                           authority=w.gateway_auth, trusted_sources=frozenset({o.SOURCE}))
    try:
        # Keep the first request waiting for telemetry throughout the experiment.
        w.provider.telemetry_sink = a.provider.telemetry_sink = None
        await g.infer(w, w.alice, "first", model=o.MODEL_A)
        await g._interrupt(w, w.alice, "second", "held", w.gateway, model=o.MODEL_A)
        assert g.balance_row(w, w.alice, "first")["state"] == "dispatching"
        good, other = forward(w, w.adapter), forward(w, a)
        for _ in range(12):
            for m in ((other, good) if reverse else (good, other)):
                await m.reconcile(limit=1)
        print("forwarded source", reverse, g.balance_row(w, w.alice, "second")["state"], len(w.transport.executions))
        assert len(w.transport.executions) == 2
    finally:
        a.close()


async def test_incomplete_provider(tmp_path):
    a = r.gateway(tmp_path/"gw", r.OpenRouterFixtureTransport({"m": ("1", "1")}))
    st, s = r.ledger(), r.service("healthy")
    m = r.register(st, a, s)
    r.add(st, "fixture", "pending", "dispatching")
    r.add(st, "healthy", "ok", "dispatching")
    a.provider = NS(provider_id="offline", idempotency_scope="one",
                    retrieve=AsyncMock(), retrieve_generation=AsyncMock(),
                    generation_of=a.generation_of, synthetic=False)
    seen = []
    async def drive(account, key, **kwargs):
        seen.append(key)
        st.db.execute("UPDATE metered_requests SET state='settled',auth_finalized=1 WHERE request_id=?", (key,))
        return m._row(account, key)
    m._drive = drive
    try:
        errors = []
        for _ in range(4):
            try:
                await m.reconcile(limit=1)
            except AttributeError as ex:
                errors.append(str(ex))
        print("incomplete provider", seen, errors)
        assert seen == ["ok"] and not errors
    finally:
        a.close()


@pytest.mark.parametrize("phase", [0, 1])
async def test_mixed_recovery_progress(world, monkeypatch, phase):
    w = world
    await g._interrupt(w, w.alice, "a", "reserving", w.gateway, model=o.MODEL_A)
    alice = w.alice
    foreign = await w.metered.metered_submit(g.ctx(w.cfg, g.Role.INFER), {
        "token": alice.metered_token, "source_ip": g.IP, "request_id": "unbound",
        "from_account_id": alice.wallet, "quote_id": o.QUOTE_A.quote_id,
        "request_ref": "irf_" + "f" * 32,
    })
    assert foreign["state"] == "reserving"
    real = w.adapter.binds_dispatch
    calls = []
    def alternating(d):
        calls.append(d["dispatch_id"])
        if len(calls) % 2 == phase:
            raise sqlite3.OperationalError("temporary")
        return real(d)
    monkeypatch.setattr(w.adapter, "binds_dispatch", alternating)
    for _ in range(12):
        await w.metered.reconcile(limit=1)
    print("mixed recovery", phase, len(calls), len(set(calls)), g.balance_row(w, alice, "a")["state"])
    assert g.balance_row(w, alice, "unbound")["hold_id"] is None
    assert g.balance_row(w, alice, "a")["state"] == "settled"


async def test_result_retained(tmp_path, monkeypatch):
    a = r.gateway(tmp_path/"g", r.OpenRouterFixtureTransport({"m": ("1","1")}))
    try:
        r.seed(a)
        def fail(*args):
            raise sqlite3.OperationalError("temporary write failure")
        with monkeypatch.context() as mp:
            mp.setattr(a, "_apply_response", fail)
            with pytest.raises(sqlite3.OperationalError, match="temporary write failure"):
                await a._send_once("key")
        assert (await a.provider.retrieve("key"))["state"] == "completed"
        assert a.evidence("key")[0]["role"] == "final"
        for _ in range(3):
            await a.recover("key")
        assert a._row("key")["state"] == "completed"
    finally:
        a.close()


async def test_fresh_store(world, tmp_path):
    path = tmp_path / "new.db"
    with pytest.raises(r.ConfigError, match="recorder"):
        r.InferenceAdapter(path, world.cfg, quote=o.QUOTE_A, catalog=(o.QUOTE_B,),
                           provider=world.provider, authority=world.gateway_auth,
                           trusted_sources=frozenset({o.SOURCE}))
    db = sqlite3.connect(path)
    try:
        if db.execute("SELECT 1 FROM sqlite_master WHERE name='inference_store_service'").fetchone():
            assert db.execute("SELECT service_id FROM inference_store_service").fetchall() == []
    finally:
        db.close()
