"""Never capture disputed overrun evidence on recovery."""
import pytest

import test_gateway_inference as g
import test_gateway_openrouter as o
import test_balance_metered as m
from test_gateway_openrouter import world


async def test_disputed_metered_evidence_remains_unsettled(world):
    await _recover(world, False)


async def test_control_confirmed_generation(world):
    await _recover(world, True)


@pytest.mark.parametrize("match", [False, True], ids=["disputed", "confirmed"])
async def test_overrun_recovery_after_restart_uses_only_local_evidence(world, match):
    await _recover(world, match, restart=True)


async def _recover(world, match, *, restart=False):
    w = world
    w.provider.telemetry_sink = None
    w.transport.faults["lookup"] = ["down"] * 20
    w.transport.faults["post"] = ["lost_before_id"]
    await g.infer(w, w.alice, "a", model=o.MODEL_A)
    key = o.dispatch_of(w, w.alice, "a")
    [generation] = w.transport.executions
    assert w.adapter.generation_of(key) is None
    data = w.transport._generations[generation]
    usage = w.provider._statement(key, generation, data["model"], data["tokens_prompt"],
                                  100, "0.000709", data["finish_reason"])
    first = usage if match else dict(usage, statement_ref="gen-other")
    assert w.adapter.ingest_usage(first)["role"] == "final"
    restore = m.fail_captures(w, "database_abort")
    try:
        await w.metered.reconcile(limit=1)
    finally:
        restore()
    [inc] = o.list_incidents(w.store, o.CORRECTOR)
    assert inc["kind"] == "overrun" and inc["charged_amount"] is None
    assert m.ops(w, "capture") == 0
    held = g.bal(w, "wallet-a")
    assert held[1] == o.QUOTE_A.max_cost
    before = dict(g.balance_row(w, w.alice, "a"))
    assert before["state"] == "dispatching"
    assert w.adapter.record_generation(key, generation)
    if not match:
        assert w.adapter._statements(key) is None
    if restart:
        o.restart(w)

        async def unexpected_status(*args, **kwargs):
            pytest.fail("overrun recovery called Gateway status")

        w.adapter.status = unexpected_status
    for _ in range(3):
        await w.metered.reconcile(limit=1)
    row = g.balance_row(w, w.alice, "a")
    [after] = o.list_incidents(w.store, o.CORRECTOR)
    assert after["incident_id"] == inc["incident_id"]
    assert len(w.transport.executions) == 1
    if match:
        assert row["state"] == "settled" and row["charged_amount"] == o.QUOTE_A.max_cost
        assert m.ops(w, "capture") == 1
    else:
        assert m.ops(w, "capture") == 0, "EG_FINDING_d57859074995c73d89b2d585268d2b9c16c7f34689ee925df03986167d9c4a6c"
        assert row["state"] == "dispatching" and row["charged_amount"] == before["charged_amount"]
        assert g.bal(w, "wallet-a") == held
        assert after["charged_amount"] is None and after["charge_operation_id"] is None
    o.assert_ledger(w)


@pytest.mark.parametrize("cost", ["0", "0.000037"], ids=["void", "capture"])
async def test_late_generation_dispute_prevents_ordinary_settlement(world, monkeypatch, cost):
    w = world
    key, generation, usage = await _pending_usage(w, cost=cost, completion=4)
    assert w.adapter.ingest_usage(dict(usage, statement_ref="gen-other"))["role"] == "final"
    before = g.bal(w, "wallet-a")
    settle = w.metered._commit_settlement
    other = o.InferenceAdapter(
        w.gw_path, w.cfg, quote=o.QUOTE_A, catalog=(o.QUOTE_B,), provider=o.make_provider(w.transport),
        authority=w.gateway_auth, trusted_sources=frozenset({o.SOURCE}),
    )
    try:
        def record_before_settlement(row, ref, final):
            assert ref == key and other.record_generation(ref, generation)
            return settle(row, ref, final)

        monkeypatch.setattr(w.metered, "_commit_settlement", record_before_settlement)
        await w.metered.reconcile(limit=1)
    finally:
        other.close()
    assert g.balance_row(w, w.alice, "a")["state"] == "dispatching"
    assert g.bal(w, "wallet-a") == before
    assert m.ops(w, "capture", "void") == 0
    o.assert_ledger(w)


async def test_overrun_recovery_records_intervening_amendment_once(world, monkeypatch):
    w = world
    key, generation, usage = await _pending_usage(w, cost="0.000709", completion=100)
    assert w.adapter.ingest_usage(usage)["role"] == "final"
    restore = m.fail_captures(w, "store_refusal")
    try:
        await w.metered.reconcile(limit=1)
    finally:
        restore()
    [inc] = o.list_incidents(w.store, o.CORRECTOR)
    assert inc["kind"] == "overrun" and inc["charged_amount"] is None
    assert w.adapter.record_generation(key, generation)
    late = w.adapter.ingest_usage(dict(usage, seq=2, statement_ref="late-amendment"))
    assert late["role"] == "additional"
    o.restart(w)

    async def unexpected_status(*args, **kwargs):
        pytest.fail("overrun recovery called Gateway status")

    monkeypatch.setattr(w.adapter, "status", unexpected_status)
    restore = m.fail_captures(w, "store_refusal")
    try:
        await w.metered.reconcile(limit=1)
    finally:
        restore()
    assert m.ops(w, "capture") == 0

    def amendment():
        [incident] = [r for r in o.list_incidents(w.store, o.CORRECTOR)
                      if r["kind"] == "additional_evidence"]
        assert incident["statement_id"] == late["statement_id"]
        event = m.outbox_event(w.store, m.opened_event_id(incident["incident_id"]))
        assert event["event_type"] == m.INCIDENT_OPENED
        return incident["incident_id"]

    recorded = amendment()
    for _ in range(3):
        await w.metered.reconcile(limit=1)
    assert amendment() == recorded
    assert m.ops(w, "capture") == 1
    assert g.balance_row(w, w.alice, "a")["state"] == "settled"
    o.assert_ledger(w)


async def _pending_usage(w, *, cost, completion):
    w.provider.telemetry_sink = None
    w.transport.faults["lookup"] = ["down"] * 20
    w.transport.faults["post"] = ["lost_before_id"]
    await g.infer(w, w.alice, "a", model=o.MODEL_A)
    key = o.dispatch_of(w, w.alice, "a")
    [generation] = w.transport.executions
    assert w.adapter.generation_of(key) is None
    data = w.transport._generations[generation]
    usage = w.provider._statement(key, generation, data["model"], 0 if cost == "0" else data["tokens_prompt"],
                                  0 if cost == "0" else completion, cost, data["finish_reason"])
    return key, generation, usage
