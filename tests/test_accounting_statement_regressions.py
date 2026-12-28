"""Offline-only regressions for durable observations around metered settlement."""
import asyncio
from contextlib import closing
import json
import sqlite3

import pytest

from common.metered_intent import evidence_digest
import test_balance_metered as b
from test_balance_metered import world as synthetic_world
import test_gateway_inference as g
from test_gateway_inference import world as gateway_world


REQUEST = "evidence-regression"


def _row(w):
    return w.metered._row(w.alice.account_id, REQUEST)


def _incidents(w):
    return b.list_incidents(w.store, b.CORRECTOR)


def _incident_ids(w):
    incidents = _incidents(w)
    for i in incidents:
        event = b.outbox_event(w.store, b.opened_event_id(i["incident_id"]))
        assert event is not None and event["event_type"] == b.INCIDENT_OPENED
    assert w.store.db.execute(
        "SELECT COUNT(*) FROM audit_outbox WHERE event_type = ?",
        (b.INCIDENT_OPENED,),
    ).fetchone()[0] == len(incidents)
    return {i["incident_id"] for i in incidents}


async def _pending(w, *, gateway):
    if gateway:
        w.provider.telemetry = ["delayed"]
        assert (await g.infer(w, w.alice, REQUEST))["charge"]["state"] == "dispatching"
        source = w.adapter
    else:
        w.service.faults["dispatch"] = ["telemetry_delayed"]
        assert (await b.run(w, w.alice, REQUEST))["state"] == "dispatching"
        source = w.service
    ref = _row(w)["dispatch_id"]
    assert source._answer(source._row(ref))["outcome"] == "running"
    assert b.ops(w, "capture", "void") == 0
    return source, ref


def _finish(w, source, ref, *, gateway):
    if gateway:
        assert w.provider.emit_pending() == 1
        expected = g.COST
    else:
        source.report_usage(ref, b.PARTIAL, "succeeded")
        expected = b.PARTIAL
    answer = source._answer(source._row(ref))
    assert answer["outcome"] == "final"
    assert answer["statements"][0]["actual_cost"] == expected
    return expected


def _settled(w, expected):
    row = _row(w)
    assert (row["state"], row["charged_amount"], row["auth_finalized"]) == (
        "settled", expected, 1)
    assert b.ops(w, "capture") == 1 and b.ops(w, "void") == 0
    return tuple(row)


def _statement(sid, cost, kind="amendment"):
    return dict(statement_id=sid, kind=kind, actual_cost=cost,
                action_outcome="succeeded")


async def _unconfirmed_batches(w, monkeypatch, *, gateway):
    source, ref = await _pending(w, gateway=gateway)
    running = source._answer(source._row(ref))
    final = _statement("fixture-unconfirmed-final", 1, "final")
    amendments = [_statement(f"fixture-amendment-{n:03}", n + 2)
                  for n in range(50)]
    changed = dict(amendments[0], actual_cost=99)
    batches = [
        dict(running, outcome="final", statements=[final, *amendments]),
        dict(running, outcome="final", statements=[final, changed, *amendments[1:]]),
    ]
    assert len(json.dumps(batches[0], separators=(",", ":"))) > 4096
    expected = {evidence_digest(ref, s): s for s in [*amendments, changed]}

    for reply in [batches[0], batches[0], batches[1], batches[1]]:
        async def status(_dispatch):
            return reply

        with monkeypatch.context() as m:
            m.setattr(source, "status", status)
            await w.metered._drive(w.alice.account_id, REQUEST, recovery=True)
        assert _row(w)["state"] == "dispatching"
        assert b.ops(w, "capture", "void") == 0

    incidents = _incidents(w)
    assert len(incidents) == 1 + len(expected)
    assert {i["kind"] for i in incidents} == {"conflicting_evidence"}
    assert [json.loads(i["detail"]) for i in incidents if i["evidence_digest"] is None] == [
        {"unverified_final": final}]
    assert {i["evidence_digest"]: json.loads(i["detail"]) for i in incidents
            if i["evidence_digest"] is not None} == expected
    assert not b.gate_open(w.store, source.service_id)
    before = _incident_ids(w)

    cost = _finish(w, source, ref, gateway=gateway)
    await w.metered.reconcile(limit=1)
    receipt = _settled(w, cost)

    for reply in [*batches, *batches]:
        async def status(_dispatch):
            return reply

        with monkeypatch.context() as m:
            m.setattr(source, "status", status)
            assert (await w.metered.review_evidence(ref))["flagged"] == 1
        assert _incident_ids(w) == before
        assert tuple(_row(w)) == receipt
    if gateway:
        assert w.provider.executions == [ref]
        g.assert_consistent(w)
    else:
        assert w.service.work_runs == [ref]
        b.assert_consistent(w)


async def test_synthetic_retains_distinct_unconfirmed_statements(synthetic_world, monkeypatch):
    await _unconfirmed_batches(synthetic_world, monkeypatch, gateway=False)


async def test_gateway_retains_distinct_unconfirmed_statements(gateway_world, monkeypatch):
    await _unconfirmed_batches(gateway_world, monkeypatch, gateway=True)


async def test_unconfirmed_final_can_later_be_a_verified_overrun(synthetic_world, monkeypatch):
    w = synthetic_world
    source, ref = await _pending(w, gateway=False)
    running = source._answer(source._row(ref))
    final = _statement("use_" + "a" * 32, b.OVER, "final")
    late = _statement("fixture-unconfirmed-amendment", b.OVER + 1)

    async def status(_dispatch):
        return dict(running, outcome="final", statements=[final, late])

    with monkeypatch.context() as m:
        m.setattr(source, "status", status)
        await w.metered._drive(w.alice.account_id, REQUEST, recovery=True)
    assert _row(w)["state"] == "dispatching"
    assert b.ops(w, "capture", "void") == 0
    before = _incident_ids(w)
    assert len(before) == 2

    # Only the fixture's real completion can turn this final into verified
    # overrun evidence. Keep its earlier unverified observation separate.
    with monkeypatch.context() as m:
        import services.synthetic_service.metering as synthetic_metering
        m.setattr(synthetic_metering.secrets, "token_hex", lambda n: "a" * (2 * n))
        assert source.report_usage(ref, b.OVER, "succeeded") == final["statement_id"]

    for _ in range(3):
        await w.metered.reconcile(limit=1)
    receipt = _settled(w, b.MAX)
    overrun, = [i for i in _incidents(w) if i["kind"] == "overrun"]
    assert overrun["evidence_digest"] == evidence_digest(ref, final)
    assert (overrun["charged_amount"], overrun["unfunded_amount"]) == (
        b.MAX, b.OVER - b.MAX)
    assert _incident_ids(w) == before | {overrun["incident_id"]}
    assert tuple(_row(w)) == receipt
    assert w.service.work_runs == [ref]
    b.assert_consistent(w)


async def _concurrent_reply(w, monkeypatch, *, gateway, refusal):
    source, ref = await _pending(w, gateway=gateway)
    cost = _finish(w, source, ref, gateway=gateway)
    stale = _row(w)
    real_status = source.status
    reached, release = asyncio.Event(), asyncio.Event()
    raced = None

    async def delayed_status(d):
        nonlocal raced
        answer = await real_status(d)
        if raced is None:
            assert answer["outcome"] == "final"
            raced = (b._not_dispatched("service_gated")(answer) if refusal else
                     b._first_statement(actual_cost=cost + 1)(answer))
            reached.set()
            await release.wait()
            return raced
        return answer

    services = {source.service_id: source}
    if not gateway:
        services[b.OTHER_SVC] = w.other_service
    authority = w.balance_auth if gateway else w.authority
    with closing(b.BalanceStore(w.db_path)) as store:
        second = b.BalanceMetered(store, w.cfg, authority=authority, services=services)
        with monkeypatch.context() as m:
            m.setattr(source, "status", delayed_status)
            first = asyncio.create_task(w.metered._drive(
                w.alice.account_id, REQUEST, recovery=True))
            try:
                await asyncio.wait_for(reached.wait(), timeout=5)
                await second._drive(w.alice.account_id, REQUEST, recovery=True)
                receipt = _settled(w, cost)
                assert _incidents(w) == []
            finally:
                release.set()
                await first

    assert tuple(_row(w)) == receipt
    incident, = _incidents(w)
    assert incident["kind"] == "conflicting_evidence"
    before = _incident_ids(w)

    # Repeated observation from the same correlated in-flight response
    # cannot create another incident or change the receipt.
    assert w.metered._apply(stale, raced, ref, raced["dispatch_digest"])
    assert _incident_ids(w) == before
    assert tuple(_row(w)) == receipt
    assert b.ops(w, "capture") == 1
    assert not b.gate_open(w.store, source.service_id)
    if gateway:
        assert w.provider.executions == [ref]
        g.assert_consistent(w)
    else:
        assert w.service.work_runs == [ref]
        b.assert_consistent(w)


@pytest.mark.parametrize("refusal", [False, True])
async def test_synthetic_concurrent_settlement_retains_reply(synthetic_world, monkeypatch, refusal):
    await _concurrent_reply(synthetic_world, monkeypatch, gateway=False, refusal=refusal)


@pytest.mark.parametrize("refusal", [False, True])
async def test_gateway_concurrent_settlement_retains_reply(gateway_world, monkeypatch, refusal):
    await _concurrent_reply(gateway_world, monkeypatch, gateway=True, refusal=refusal)


async def _capture_failure(w, monkeypatch, *, gateway):
    source, ref = await _pending(w, gateway=gateway)
    cost = _finish(w, source, ref, gateway=gateway)
    if gateway:
        later = w.provider.usage_record(ref, input_tokens=3, output_tokens=6,
                                        outcome="succeeded", seq=2)
        assert source.ingest_usage(later)["status"] == "accepted"
    else:
        source.amend_usage(ref, b.PARTIAL + 1, "succeeded")
    final, late = source._answer(source._row(ref))["statements"]
    assert late["kind"] == "amendment"
    real_status = source.status
    assert not _incidents(w)

    async def final_only(d):
        answer = await real_status(d)
        assert answer["statements"][0] == final
        return dict(answer, statements=[final])

    def fail_capture(*args, **kwargs):
        raise sqlite3.OperationalError("isolated fixture capture failure")

    with monkeypatch.context() as m:
        m.setattr(source, "status", final_only)
        m.setattr(w.store, "_capture_plan", fail_capture)
        await w.metered.reconcile(limit=1)

    assert _row(w)["state"] == "dispatching"
    assert _row(w)["charged_amount"] is None
    assert b.ops(w, "capture", "void") == 0
    assert not b.gate_open(w.store, source.service_id)
    incident, = _incidents(w)
    assert incident["kind"] == "additional_evidence"
    assert incident["evidence_digest"] == evidence_digest(ref, late)
    assert json.loads(incident["detail"]) == late
    before = _incident_ids(w)

    # The observed statement, gate and audit event survive a real store
    # restart, then ordinary recovery charges only the verified final.
    if gateway:
        g.restart(w)
    else:
        b.close_world(w)
        b.open_world(w)
    assert _incident_ids(w) == before
    assert not b.gate_open(w.store, source.service_id)
    for _ in range(3):
        await w.metered.reconcile(limit=1)
    receipt = _settled(w, cost)
    assert _incident_ids(w) == before
    assert (await w.metered.review_evidence(ref))["flagged"] == 1
    assert _incident_ids(w) == before
    assert tuple(_row(w)) == receipt
    if gateway:
        assert w.provider.executions == [ref]
        g.assert_consistent(w)
    else:
        b.assert_consistent(w)


async def test_synthetic_operational_capture_failure_retains_amendment(synthetic_world, monkeypatch):
    await _capture_failure(synthetic_world, monkeypatch, gateway=False)


async def test_gateway_operational_capture_failure_retains_amendment(gateway_world, monkeypatch):
    await _capture_failure(gateway_world, monkeypatch, gateway=True)
