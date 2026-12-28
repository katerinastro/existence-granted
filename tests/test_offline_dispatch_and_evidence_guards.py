"""Offline regression cases for dispatch, evidence and settlement safeguards."""
import pytest

import test_offline_openrouter_adapter as e
import test_offline_provider_recovery as r
import test_gateway_inference as g
import test_gateway_openrouter as o
from test_gateway_openrouter import world


async def test_unattached_replacement_never_sent(world):
    w = world
    replacement = o.make_provider(w.transport)
    replacement.telemetry_sink = w.adapter.ingest_usage
    w.adapter.provider = replacement
    w.transport.faults["post"] = ["lost_after_id"]
    await g.infer(w, w.alice, "a", model=o.MODEL_A)
    assert w.transport.executions == []
    assert not w.adapter.db.execute("SELECT 1 FROM inference_sends").fetchone()
    assert g.balance_row(w, w.alice, "a")["charged_amount"] == 0
    o.assert_ledger(w)


async def test_other_generation_cannot_settle(world):
    w = world
    w.provider.telemetry_sink = None
    w.transport.faults["lookup"] = ["down"] * 20
    await g.infer(w, w.alice, "a", model=o.MODEL_A)
    key = o.dispatch_of(w, w.alice, "a")
    [original] = w.provider.pending_telemetry
    assert w.adapter.generation_of(key) == original["statement_ref"]
    bad = dict(original, statement_ref="gen-wrong")
    assert w.adapter.ingest_usage(bad)["role"] == "conflicting"
    assert w.adapter.ingest_usage(bad)["status"] == "duplicate"
    await w.metered.reconcile(limit=1)
    row = g.balance_row(w, w.alice, "a")
    assert row["hold_id"] and row["charged_amount"] is None and not row["auth_finalized"]
    assert w.adapter.ingest_usage(original)["role"] == "final"
    for _ in range(3):
        await w.metered.reconcile(limit=1)
    assert g.balance_row(w, w.alice, "a")["charged_amount"] == o.COST_A
    assert len(w.adapter.evidence(key)) == 2 and len(w.transport.executions) == 1
    assert [n[1] for n in w.adapter.evidence_notices()] == [key]
    o.assert_ledger(w)


async def test_audit_preserves_legacy_mismatched_queue(world):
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
    w.provider.pending_telemetry.append(original)
    assert w.adapter.ingest_usage(dict(original, statement_ref="gen-wrong"))["role"] == "final"
    await w.metered.reconcile(limit=1)
    assert g.balance_row(w, w.alice, "a")["state"] == "settled"
    assert w.adapter.record_generation(key, generation)
    w.transport.faults["lookup"] = []
    w.provider.telemetry_sink = w.adapter.ingest_usage
    before = w.adapter.evidence(key)
    for _ in range(2):
        result = await w.metered.review_evidence(key)
        assert list(w.provider.pending_telemetry) == [original]
        assert w.adapter._statements(key) is None
        assert w.adapter.evidence(key) == before
        assert result["flagged"] == 1 and not result["consistent"]
    assert w.provider.emit_pending() == 1
    assert (await w.metered.review_evidence(key))["flagged"] == 1
    assert len(w.transport.executions) == 1
    o.assert_ledger(w)


@pytest.mark.parametrize("fault", ["absent", "one", "boolean", "content", "string"])
def test_invalid_choice_no_statement(fault):
    p, sent = e.setup_provider()
    reply = e.reply()
    c = reply["choices"][0]
    c["index"] = 0
    if fault == "absent":
        del c["index"]
    elif fault == "content":
        c["finish_reason"] = "error"
        del c["message"]["content"]
    else:
        c["index"] = {"one": 1, "boolean": False, "string": "0"}[fault]
    with pytest.raises(r.RpcError):
        p._accept_reply("k", "m", reply)
    assert not sent and not p.pending_telemetry


@pytest.mark.parametrize("outcome", ["claimed", "settled", "denied", "cancelled"])
async def test_missing_id_cannot_advance_or_release(world, monkeypatch, outcome):
    w = world
    await g._interrupt(w, w.alice, "a", "held", w.gateway, model=o.MODEL_A)
    row = g.balance_row(w, w.alice, "a")
    assert row["reservation_id"] and row["hold_id"]
    async def bare(*args, **kwargs):
        return {"outcome": outcome}

    with monkeypatch.context() as mp:
        mp.setattr(w.balance_auth, "metered_call", bare)
        for verb in ("metered_cancel", "metered_claim"):
            assert await w.metered._ask(verb, row) is None
        await w.metered.reconcile(limit=1)
        assert g.balance_row(w, w.alice, "a")["state"] == "held"
        assert not w.transport.executions
    await w.metered.reconcile(limit=1)
    assert g.balance_row(w, w.alice, "a")["auth_finalized"]
    assert len(w.transport.executions) == 1
    o.assert_ledger(w)
