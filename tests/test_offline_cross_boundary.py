"""Cross-boundary offline cases for issue 63, independent of review automation."""
import sqlite3

import pytest

import test_gateway_inference as g
import test_gateway_openrouter as o
from test_gateway_openrouter import world
import test_offline_openrouter_adapter as e
import test_offline_provider_recovery as r
from test_gateway_inference import world as synthetic_world
from services.gateway_service.openrouter import to_subunits


@pytest.mark.parametrize("price", ["2_", "_2", "2__0", " 2", "٢", "2e0_"])
def test_price_syntax(price):
    assert to_subunits(price, 1) is None
    with pytest.raises(ValueError):
        r.OpenRouterModel("v", price, "1", 1)
    p, sent = e.setup_provider()
    assert p._statement("k", "g", "m", 1, 1, price, "stop") is None
    assert not sent


def test_invalid_text():
    p, sent = e.setup_provider()
    reply = e.reply()
    reply["choices"][0]["message"]["content"] = "\ud800"
    with pytest.raises(r.RpcError):
        p._accept_reply("k", "m", reply)
    assert not sent and not p.pending_telemetry and not p.cached_response("k", "gen-a")
    assert p.generation_of("k") == "gen-a"


class Forwarder:
    def __init__(self, src, phase=None):
        self.src, self.phase, self.count = src, phase, 0
        self.fault = None

    @property
    def bound_source(self):
        self.count += 1
        return None if self.count % 2 == self.phase else self.src

    @property
    def binds_dispatch(self):
        if self.fault == "bad-config":
            raise r.ConfigError("invalid binding")
        if self.fault == "missing":
            raise AttributeError("temporary")
        if self.fault == "hook":
            raise sqlite3.OperationalError("temporary")
        return self.src.binds_dispatch

    @property
    def service_id(self):
        if self.fault == "id":
            raise AttributeError("temporary")
        return self.src.service_id

    def recovery_owner(self):
        return self.src.recovery_owner()


@pytest.mark.parametrize("fault", ["hook", "id", "missing", "bad-config"])
async def test_incomplete_provider_accessors(fault):
    st = r.ledger()
    bad = Forwarder(r.service("bad"))
    m = r.register(st, bad, r.service("healthy"))
    r.add(st, "bad", "pending", "dispatching")
    r.add(st, "healthy", "ok", "dispatching")
    bad.fault = fault
    seen = []

    async def drive(account, key, **kwargs):
        seen.append(key)
        st.db.execute("UPDATE metered_requests SET state='settled',auth_finalized=1 WHERE request_id=?", (key,))
        return m._row(account, key)

    m._drive = drive
    for _ in range(4):
        await m.reconcile(limit=1)
    assert seen == ["ok"]
    if fault == "missing":
        row = st.db.execute("SELECT * FROM metered_requests WHERE request_id='pending'").fetchone()
        assert m._service(row) is None and not m._recoverable(row)


def test_recovery_opposite_startup_order():
    st = r.ledger()
    a, b = Forwarder(r.service("a"), 0), Forwarder(r.service("b"), 1)
    for _ in range(4):
        m = r.register(st, a, b)
        assert m._owner_of(a) == "a" and m._owner_of(b) == "b"


@pytest.mark.parametrize("phase", [0, 1])
async def test_recovery_inner_read(world, monkeypatch, phase):
    w = world

    async def lost(d):
        raise r.RpcError("unavailable", "lost before adapter")
    with monkeypatch.context() as mp:
        mp.setattr(w.adapter, "dispatch", lost)
        await g.infer(w, w.alice, "a", model=o.MODEL_A)
    key = o.dispatch_of(w, w.alice, "a")
    assert g.balance_row(w, w.alice, "a")["state"] == "dispatching"
    assert not w.adapter.db.execute("SELECT 1 FROM inference_dispatches").fetchone()
    o.restart(w)
    read = w.adapter._binds_in
    calls = []

    def intermittent(*args):
        calls.append(1)
        if len(calls) % 2 == phase:
            raise sqlite3.OperationalError("temporary")
        return read(*args)
    monkeypatch.setattr(w.adapter, "_binds_in", intermittent)
    for _ in range(6):
        await w.metered.reconcile(limit=1)
    row = g.balance_row(w, w.alice, "a")
    assert row["auth_finalized"] and row["charged_amount"] == 0
    assert (await w.metered.review_evidence(key))["consistent"] == 1
    assert calls and not w.transport.executions
    o.assert_ledger(w)


@pytest.mark.parametrize("failure", ["down", "lost"])
async def test_auth_receipt_replay(world, monkeypatch, failure):
    w = world
    w.balance_auth.faults["metered_settle"] = [failure]
    await g.infer(w, w.alice, "a", model=o.MODEL_A)
    row = g.balance_row(w, w.alice, "a")
    assert row["state"] == "settled" and not row["auth_finalized"]
    o.restart(w)
    with monkeypatch.context() as mp:
        mp.setattr(w.adapter, "binds_dispatch", lambda d: False)
        await w.metered.reconcile(limit=1)
        assert not g.balance_row(w, w.alice, "a")["auth_finalized"]
    for _ in range(3):
        await w.metered.reconcile(limit=1)
    assert g.ops(w, "capture") == 1
    after = g.balance_row(w, w.alice, "a")
    assert after["auth_finalized"] and after["capture_operation_id"] == row["capture_operation_id"]
    assert len(w.transport.executions) == 1
    o.assert_ledger(w)


async def test_gateway_negative_answer_cannot_void_confirmed_usage(world, monkeypatch):
    w = world
    dispatch = w.adapter.dispatch

    async def contradictory(request):
        reply = await dispatch(request)
        assert reply["outcome"] == "final"
        return {"dispatch_id": reply["dispatch_id"], "dispatch_digest": reply["dispatch_digest"],
                "outcome": "not_dispatched", "reason": "never_received"}

    with monkeypatch.context() as changes:
        changes.setattr(w.adapter, "dispatch", contradictory)
        await g.infer(w, w.alice, "a", model=o.MODEL_A)
    row = g.balance_row(w, w.alice, "a")
    assert row["state"] == "dispatching"
    assert g.ops(w, "void", "capture") == 0
    assert len(w.transport.executions) == 1
    await w.metered.reconcile()
    assert g.balance_row(w, w.alice, "a")["settlement_basis"] == "usage_evidence"
    assert g.ops(w, "capture") == 1 and g.ops(w, "void") == 0
    assert len(w.transport.executions) == 1
    o.assert_ledger(w)


@pytest.mark.parametrize("match", [True, False])
@pytest.mark.parametrize("order", ["no-result", "response-first", "id-first", "upgrade"])
async def test_late_generation(world, match, order):
    w = world
    w.provider.telemetry_sink = None
    w.transport.faults["lookup"] = ["down"] * 20
    # Recreate an old settlement before its generation ID becomes available.
    w.transport.faults["post"] = ["lost_before_id"]
    await g.infer(w, w.alice, "a", model=o.MODEL_A)
    key = o.dispatch_of(w, w.alice, "a")
    [generation] = w.transport.executions
    assert w.adapter.generation_of(key) is None
    data = w.transport._generations[generation]
    original = w.provider._statement(key, generation, data["model"], data["tokens_prompt"],
                                     data["tokens_completion"], data["total_cost"],
                                     data["finish_reason"])
    first = original if match else dict(original, statement_ref="gen-other")
    assert w.adapter.ingest_usage(first)["role"] == "final"
    await w.metered.reconcile(limit=1)
    row = g.balance_row(w, w.alice, "a")
    assert row["state"] == "settled"
    response = dict(key=key, outcome="succeeded", output="ok", finish_reason="stop",
                    provider=w.provider.provider_id, model=o.MODEL_A)
    if order == "upgrade":
        w.adapter.db.execute("DROP TRIGGER inference_unpin_generation")
    if order == "response-first":
        w.adapter._apply_response(key, response)
        assert w.adapter._row(key)["state"] == "completed"
        assert w.adapter._outstanding_scope_in(w.adapter.db) is not None
    assert w.adapter.record_generation(key, generation)
    if order == "id-first":
        w.adapter._apply_response(key, response)
        assert w.adapter._row(key)["state"] == "completed"
    if order == "upgrade":
        o.restart(w)
    assert w.adapter.record_generation(key, generation)
    if match:
        assert w.adapter._outstanding_scope_in(w.adapter.db) is None
    else:
        assert w.adapter._outstanding_scope_in(w.adapter.db) is not None
        assert w.adapter._statements(key) is None
        ids = set()
        for rec in (original, dict(original, seq=2)):
            ids.add(w.adapter.ingest_usage(rec)["statement_id"])
            for _ in range(2):
                assert (await w.metered.review_evidence(key))["flagged"] == 1
            rows = w.store.db.execute("SELECT statement_id FROM metered_incidents WHERE statement_id IS NOT NULL").fetchall()
            assert sorted(x[0] for x in rows) == sorted(ids)
        assert w.adapter._statements(key) is None
    assert len(w.transport.executions) == 1
    assert g.balance_row(w, w.alice, "a")["capture_operation_id"] == row["capture_operation_id"]
    o.assert_ledger(w)


@pytest.mark.parametrize("bad_first", [False, True])
async def test_forwarded_lost_scope(synthetic_world, bad_first):
    w = synthetic_world
    other, bad, _ = g.open_gateway(w, w.gw_path, g.QUOTE, g.make_provider())
    try:
        w.provider.telemetry = ["delayed"]
        assert (await g.infer(w, w.alice, "waiting"))["charge"]["state"] == "dispatching"
        await g._interrupt(w, w.alice, "ready", "held", w.gateway)
        assert w.adapter._outstanding_scope_in(w.adapter.db) is None
        other.provider.idempotency_scope = ""
        for _ in range(6):
            for m in ((bad, w.metered) if bad_first else (w.metered, bad)):
                assert (await m.reconcile(limit=1))["examined"] <= 1
        assert g.balance_row(w, w.alice, "ready")["state"] == "settled"
        assert g.balance_row(w, w.alice, "waiting")["state"] == "dispatching"
        assert len(w.provider.executions) == 2 and not other.provider.executions
    finally:
        other.close()


async def test_invalid_reply_recovery(world, monkeypatch):
    w = world
    post = w.transport.post_chat_completion

    async def invalid(*args, **kwargs):
        reply = await post(*args, **kwargs)
        reply["choices"][0]["message"]["content"] = "\ud800"
        return reply

    w.transport.faults["lookup"] = ["down"] * 20
    with monkeypatch.context() as mp:
        mp.setattr(w.transport, "post_chat_completion", invalid)
        first = await g.infer(w, w.alice, "bad", model=o.MODEL_A)
    assert first["result"] is None and first["charge"]["state"] == "dispatching"
    key = o.dispatch_of(w, w.alice, "bad")
    assert not w.adapter.evidence(key) and not g.ops(w, "capture")
    w.transport.faults["lookup"] = []
    o.restart(w)
    for _ in range(3):
        await w.gateway.reconcile(limit=1)
    assert g.balance_row(w, w.alice, "bad")["charged_amount"] == o.COST_A
    assert len(w.transport.executions) == g.ops(w, "capture") == 1
    o.assert_ledger(w)
