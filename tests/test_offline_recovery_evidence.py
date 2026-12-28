"""Cross-boundary offline cases for issue 63, independent of review automation."""
import sqlite3

import pytest

import test_gateway_inference as g
import test_gateway_openrouter as o
from test_gateway_openrouter import world
from test_gateway_inference import world as synthetic_world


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
        w.adapter.db.execute("DROP TRIGGER IF EXISTS notify_generation_conflict")
    if order == "response-first":
        w.adapter._apply_response(key, response)
        assert w.adapter._row(key)["state"] == "completed"
    assert w.adapter.record_generation(key, generation)
    if order == "id-first":
        w.adapter._apply_response(key, response)
    if order == "upgrade":
        o.restart(w)
    notices = w.adapter.evidence_notices()
    audit = await w.metered.review_evidence(key)
    assert audit["flagged"] == int(not match)
    assert [n[1] for n in notices] == ([] if match else [key])
    assert w.adapter.record_generation(key, generation)
    assert w.adapter.evidence_notices() == notices
    assert g.ops(w, "capture") == 1


async def test_transport_refused_before_handoff(world, monkeypatch):
    w = world
    with monkeypatch.context() as mp:
        mp.setattr(w.transport, "offline_fixture", False)
        await g.infer(w, w.alice, "a", model=o.MODEL_A)
    assert not w.adapter.db.execute("SELECT 1 FROM inference_sends").fetchone()
    o.restart(w)
    for _ in range(12):
        await w.gateway.reconcile()
        await w.metered.reconcile(limit=1)
    assert not w.transport.executions
    assert g.ops(w, "capture") == 0
    assert g.ops(w, "hold") == g.ops(w, "void") == 1
    assert w.adapter._outstanding_scope_in(w.adapter.db) is None
    assert g.balance_row(w, w.alice, "a")["auth_finalized"]


@pytest.mark.parametrize("bad_first", [False, True])
async def test_forwarded_lost_identity(synthetic_world, bad_first):
    w = synthetic_world
    other, bad, _ = g.open_gateway(w, w.gw_path, g.QUOTE, g.make_provider())
    try:
        w.provider.telemetry = ["delayed"]
        assert (await g.infer(w, w.alice, "waiting"))["charge"]["state"] == "dispatching"
        await g._interrupt(w, w.alice, "ready", "held", w.gateway)
        assert w.adapter._outstanding_scope_in(w.adapter.db) is None
        del other.store_id
        for _ in range(40):
            for m in ((bad, w.metered) if bad_first else (w.metered, bad)):
                assert (await m.reconcile(limit=1))["examined"] <= 1

        assert g.balance_row(w, w.alice, "ready")["state"] == "settled"
        assert g.balance_row(w, w.alice, "waiting")["state"] == "dispatching"
        assert len(w.provider.executions) == 2 and not other.provider.executions
    finally:
        other.close()


@pytest.mark.parametrize("phase", [0, 1, "always", "changed"])
async def test_forwarded_dispatch_access(synthetic_world, phase):
    w = synthetic_world

    class Forward:
        bound_source = w.adapter
        count = 0
        active = False

        def __getattr__(self, name):
            return getattr(self.bound_source, name)

        @property
        def binds_dispatch(self):
            if self.active:
                self.count += 1
                if phase == "changed":
                    return lambda d: True
                if phase == "always" or self.count % 2 == phase:
                    raise sqlite3.OperationalError("temporary")
            return self.bound_source.binds_dispatch

    forward = Forward()
    meter = g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                             services={g.SVC: forward})
    await g.infer(w, w.alice, "a")
    key = g.binding(w, w.alice, "a")["dispatch_id"]
    await g._interrupt(w, w.alice, "ready", "held", w.gateway)
    forward.active = True
    for _ in range(20):
        await meter.reconcile(limit=1)
    state = g.balance_row(w, w.alice, "ready")["state"]
    audits = [await meter.review_evidence(key) for _ in range(3)]
    assert forward.count > 0
    if phase in ("always", "changed"):
        assert state == "held" and len(w.provider.executions) == 1
        assert all(a["blocked"] or a["unavailable"] for a in audits)
    else:
        assert state == "settled"
        assert all(a["consistent"] == 1 for a in audits)
    forward.active = False
    await meter.reconcile(limit=1)
    assert g.balance_row(w, w.alice, "ready")["state"] == "settled"
    assert (await meter.review_evidence(key))["consistent"] == 1
    assert len(w.provider.executions) == g.ops(w, "capture") == 2
