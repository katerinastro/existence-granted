"""Offline acceptance regressions for the retained paths."""
import dataclasses
import logging
import sqlite3
from unittest.mock import AsyncMock

import pytest

import test_balance_metered as b
from test_balance_metered import world as balance_world
import test_offline_openrouter_adapter as e
import test_offline_provider_recovery as r
import test_gateway_inference as g
import test_gateway_openrouter as o
from test_gateway_openrouter import world


@pytest.mark.parametrize("bad", ["total", "tools", "function_call", "error"])
async def test_malformed_usage(bad):
    p, sent = e.setup_provider()
    a = e.reply()
    if bad == "total":
        del a["usage"]["total_tokens"]
    if bad in ("tools", "function_call"):
        field = "tool_calls" if bad == "tools" else bad
        a["choices"][0]["message"][field] = [{"type": "function"}]
    if bad == "error":
        p._capture("k", "gen-a")
        data = dict(id="gen-a", model="m", tokens_prompt=1, tokens_completion=1,
                    total_cost="2", finish_reason="stop")
        p.transport.get_generation = AsyncMock(return_value=dict(data=data, error=dict(code=502)))
        assert (await p.retrieve_generation("k"))["state"] == "unknown"
    else:
        with pytest.raises(r.RpcError):
            p._accept_reply("k", "m", a)
    assert p.generation_of("k") == "gen-a"
    assert not sent and not p.pending_telemetry


@pytest.mark.parametrize("restart", [False, True])
@pytest.mark.parametrize("phase", [0, 1])
async def test_recovery_progress_across_source_reads(world, monkeypatch, restart, phase):
    w = world
    await g._interrupt(w, w.alice, "a", "reserving", w.gateway, model=o.MODEL_A)
    calls = []

    def read(d):
        calls.append(1)
        if len(calls) % 2 == phase:
            raise sqlite3.OperationalError("temporary")
        return real(d)

    if restart:
        # Keep a pending reservation across a real coordinator restart.
        w.balance_auth.faults["metered_reserve"] = ["down"]
        real = w.adapter.binds_dispatch
        monkeypatch.setattr(w.adapter, "binds_dispatch", read)
        await w.metered.reconcile(limit=1)
        o.restart(w)
    real = w.adapter.binds_dispatch
    monkeypatch.setattr(w.adapter, "binds_dispatch", read)
    for _ in range(12):
        assert (await w.metered.reconcile(limit=1))["examined"] <= 1
    assert len(calls) >= 2
    row = g.balance_row(w, w.alice, "a")
    assert (row["state"], row["charged_amount"], row["auth_finalized"]) == ("settled", o.COST_A, 1)
    assert len(w.transport.executions) == 1
    o.assert_ledger(w)


@pytest.mark.parametrize("missing", [True, False])
async def test_incomplete_provider_isolation(tmp_path, missing):
    a = r.gateway(tmp_path/"gw", r.OpenRouterFixtureTransport({"m": ("1", "1")}))
    st, s = r.ledger(), r.service("healthy")
    m = r.register(st, a, s)
    r.add(st, "fixture", "pending", "dispatching")
    r.add(st, "healthy", "ok", "dispatching")
    db = a.db
    if missing:
        del a.db
    else:
        a.db = object()
    seen = []

    async def drive(account, key, **kwargs):
        seen.append(key)
        st.db.execute("UPDATE metered_requests SET state='settled',auth_finalized=1 WHERE request_id=?", (key,))
        return m._row(account, key)

    m._drive = drive
    try:
        for _ in range(3):
            await m.reconcile(limit=1)
        assert seen == ["ok"]
        assert m._row("acct", "pending")["state"] == "dispatching"
    finally:
        a.db = db
        a.close()


@pytest.mark.parametrize("state,verb", [("reserving", "metered_reserve"), ("held", "metered_claim")])
async def test_after_await(world, monkeypatch, state, verb):
    w = world
    await g._interrupt(w, w.alice, "a", state, w.gateway, model=o.MODEL_A)
    original = w.balance_auth.metered_call
    hold = w.adapter.db

    async def interrupted(name, **kwargs):
        result = await original(name, **kwargs)
        if name == verb:
            w.adapter.db = None
        return result

    monkeypatch.setattr(w.balance_auth, "metered_call", interrupted)
    try:
        await w.metered.reconcile(limit=1)
        assert w.adapter.db is None
        assert g.balance_row(w, w.alice, "a")["state"] == state
        assert not w.transport.executions
    finally:
        w.adapter.db = hold
    monkeypatch.setattr(w.balance_auth, "metered_call", original)
    for _ in range(3):
        await w.metered.reconcile(limit=1)
    assert g.balance_row(w, w.alice, "a")["auth_finalized"] == 1
    assert len(w.transport.executions) == 1
    o.assert_ledger(w)


@pytest.mark.parametrize("field", ["reservation_id", "operation_id"])
@pytest.mark.parametrize("missing", [True, False])
async def test_ack(world, monkeypatch, field, missing):
    w = world
    original = w.balance_auth.metered_call

    async def bad(verb, **kwargs):
        if verb == "metered_settle":
            result = dict(outcome="settled", charged_amount=kwargs["charged_amount"],
                          operation_id=kwargs["operation_id"],
                          reservation_id=g.balance_row(w, w.alice, "a")["reservation_id"])
            if missing:
                del result[field]
            else:
                result[field] = "other"
            return result
        return await original(verb, **kwargs)

    monkeypatch.setattr(w.balance_auth, "metered_call", bad)
    await g.infer(w, w.alice, "a", model=o.MODEL_A)
    assert g.balance_row(w, w.alice, "a")["auth_finalized"] == 0
    assert g.auth_row(w, w.alice, "a")["state"] != "settled"
    monkeypatch.setattr(w.balance_auth, "metered_call", original)
    for _ in range(3):
        await w.metered.reconcile(limit=1)
    assert g.balance_row(w, w.alice, "a")["auth_finalized"] == 1
    assert g.auth_row(w, w.alice, "a")["state"] == "settled"
    assert len(w.transport.executions) == 1
    o.assert_ledger(w)


@pytest.mark.parametrize("reset", [True, False])
async def test_generation_restart(world, reset):
    w = world
    w.transport.faults["lookup"] = ["down"] * 20
    w.transport.faults["post"] = ["lost_after_id"]
    await g.infer(w, w.alice, "a", model=o.MODEL_A, max_out=1)
    assert g.balance_row(w, w.alice, "a")["state"] == "dispatching"
    old = w.transport.executions[0]
    assert not w.adapter.evidence(o.dispatch_of(w, w.alice, "a"))
    if reset:
        w.transport = o.OpenRouterFixtureTransport(o.PRICES)
    else:
        w.transport.faults["lookup"] = []
    o.restart(w)
    await g.infer(w, w.alice, "b", model=o.MODEL_A, max_out=4)
    assert old != w.transport.executions[-1]
    for _ in range(4):
        await w.metered.reconcile(limit=1)
    row = g.balance_row(w, w.alice, "a")
    if reset:
        assert row["state"] == "dispatching" and row["charged_amount"] is None
        assert row["hold_id"] and not row["auth_finalized"]
    else:
        assert row["charged_amount"] == 16 and row["auth_finalized"]
    assert g.balance_row(w, w.alice, "b")["charged_amount"] == o.COST_A
    o.assert_ledger(w)


async def test_shared_provider(world):
    w = world
    with pytest.raises(r.ConfigError, match="recorder"):
        r.InferenceAdapter(w.gw_path, w.cfg, quote=o.QUOTE_A, catalog=(o.QUOTE_B,),
                           provider=w.provider, authority=w.gateway_auth,
                           trusted_sources=frozenset({o.SOURCE}))
    await g.infer(w, w.alice, "req", model=o.MODEL_A)
    assert len(w.transport.executions) == 1
    assert w.adapter.generation_of(o.dispatch_of(w, w.alice, "req")) == w.transport.executions[0]
    o.assert_ledger(w)


async def test_duplicate(tmp_path):
    a = r.gateway(tmp_path/"g", r.OpenRouterFixtureTransport({"m": ("1", "1")}))
    r.seed(a)
    a.provider.telemetry_sink = lambda x: None
    await a._send_once("key")
    for _ in range(4):
        await a.recover("key")
    q = a.provider.pending_telemetry
    assert len(q) == 1
    changed = dict(q[0], cost=3)
    a.provider._emit(changed)
    assert len(q) == 2
    a.provider.telemetry_sink = a.ingest_usage
    await a.recover("key")
    assert list(q) == [changed]
    a.close()


def test_scale():
    with pytest.raises(ValueError, match="cost_scale"):
        r.OpenRouterModel("v1", "1e-640", "1e-640", 10**640)
    assert r.OpenRouterModel("v1", "1e-639", "1e-639", 10**639).input_rate == 1


def test_log(caplog):
    st, s = r.ledger(), r.service("svc")
    r.register(st, s)
    st.db.execute("INSERT INTO metered_requests(request_id,service_id,dispatch_id,state) "
                  "VALUES ('k','svc','k','dispatching')")
    st.db.execute("INSERT INTO metered_unattributed_dispatches VALUES ('svc')")
    caplog.set_level(logging.INFO)
    r.register(st, s)
    assert any(x.levelno == logging.CRITICAL and "owner decision" in x.message for x in caplog.records)


def test_replace(tmp_path):
    m = r.SyntheticMeteringService(tmp_path/"m", service_id="test", quotes={}, catalog={})
    m.db.execute("INSERT INTO dispatches VALUES('d','x','q','r','running',NULL,'t','t')")
    m.db.commit()
    m.report_usage("d", 1, "succeeded")
    before = m._answer(m._row("d"))
    for ref, rowid in [("d", 2), ("other", 1)]:
        with pytest.raises(sqlite3.IntegrityError):
            m.db.execute("INSERT OR REPLACE INTO dispatches(rowid,dispatch_id,dispatch_digest,"
                         "quote_id,request_ref,state,reason,created_at,updated_at) "
                         "VALUES(?,?,'x','q','r','running',NULL,'t','t')", (rowid, ref))
        m.db.rollback()
    m.close()
    m = r.SyntheticMeteringService(tmp_path/"m", service_id="test", quotes={}, catalog={})
    assert m._answer(m._row("d")) == before
    assert m.db.execute("SELECT count(*) FROM statements").fetchone()[0] == 1
    m.close()


@pytest.mark.parametrize("reverse", [True, False])
async def test_forwarded_source_binding_recovery(world, reverse):
    w = world
    q = dataclasses.replace(o.QUOTE_A, quote_id="quote-alt")
    a = r.InferenceAdapter(w.gw_path, w.cfg, quote=q, provider=o.make_provider(w.transport),
                           authority=w.gateway_auth, trusted_sources=frozenset({o.SOURCE}))
    m = r.BalanceMetered(w.store, w.cfg, authority=w.balance_auth, services={o.SVC: a})
    o.InferenceGateway(w.cfg, metered=m, adapter=a, authority=w.gateway_auth)
    try:
        assert a.recovery_scope() != w.adapter.recovery_scope()
        w.provider.telemetry_sink = lambda x: None
        a.provider.telemetry_sink = lambda x: None
        await g.infer(w, w.alice, "first", model=o.MODEL_A)
        await g._interrupt(w, w.alice, "second", "held", w.gateway, model=o.MODEL_A)
        assert g.balance_row(w, w.alice, "first")["state"] == "dispatching"
        for _ in range(12):
            for meter in ((m, w.metered) if reverse else (w.metered, m)):
                assert (await meter.reconcile(limit=1))["examined"] <= 1
        assert g.balance_row(w, w.alice, "second")["state"] == "dispatching"
        assert len(w.transport.executions) == 2
        w.provider.telemetry_sink = w.adapter.ingest_usage
        for _ in range(6):
            await w.metered.reconcile(limit=1)
        assert all(g.balance_row(w, w.alice, k)["auth_finalized"] for k in ("first", "second"))
        o.assert_ledger(w)
    finally:
        a.close()


@pytest.mark.parametrize("unknown", [False, True])
async def test_dispatcher_alert_on_upgrade(balance_world, caplog, unknown):
    w = balance_world
    w.service.faults["dispatch"] = ["down"]
    assert (await b.run(w, w.alice, "m-1"))["state"] == "dispatching"
    b.close_world(w)
    caplog.clear()
    b.forget_dispatchers(w, unidentified=((w.alice, "m-1"),) if unknown else ())
    assert any(x.levelno == logging.CRITICAL and "owner decision" in x.message for x in caplog.records)
    before = b.snapshot_balance(w.store)
    caplog.clear()
    assert (await w.metered.reconcile())["unresolved"] == 1
    assert any(x.levelno == logging.CRITICAL for x in caplog.records)
    assert b.snapshot_balance(w.store) == before


@pytest.mark.parametrize("field", ["operation_id", "reservation_id", "charged_amount"])
async def test_bad_void_ack(balance_world, field, monkeypatch):
    w = balance_world
    real = w.metered._ask

    async def wrong(verb, row, **kw):
        result = await real(verb, row, **kw)
        if verb == "metered_settle":
            return {**result, field: 1 if field == "charged_amount" else "other"}
        return result

    monkeypatch.setattr(w.metered, "_ask", wrong)
    view = await b.run(w, w.alice, "m-1", quote="quote-mismatch")
    assert view["charged_amount"] == 0 and view["void_operation_id"]
    assert not b.row_of(w, w.alice, "m-1")["auth_finalized"]
    monkeypatch.setattr(w.metered, "_ask", real)
    await w.metered.reconcile()
    assert b.row_of(w, w.alice, "m-1")["auth_finalized"]
    assert b.ops(w, "void") == 1 and b.ops(w, "capture") == 0
    b.assert_consistent(w)
