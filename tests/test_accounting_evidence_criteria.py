import json

import pytest

from common.metered_intent import answer_digest

from test_balance_metered import (
    CORRECTOR, INCIDENT_OPENED, SVC, gate_open, MAX, OTHER_SVC, OVER, auth_row, close_world, fail_captures,
    list_incidents, metered_grant, open_world, opened_event_id, ops, outbox_event, row_of, run, world,
    PARTIAL, TamperingService, _first_statement, use_services,
)


@pytest.mark.parametrize("reported_cost", [PARTIAL + 1, OVER])
async def test_synthetic_unconfirmed_final_never_binds_settlement(world, reported_cost):
    service = TamperingService(world.service)
    use_services(world, service)
    wrong = _first_statement(actual_cost=reported_cost)
    service.rewrites["dispatch"] = [wrong]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    service.rewrites["status"] = [wrong, wrong]
    for _ in range(2):
        await world.metered.reconcile(limit=1)
    [incident] = list_incidents(world.store, CORRECTOR)
    assert incident["kind"] == "conflicting_evidence"
    assert outbox_event(world.store, opened_event_id(incident["incident_id"]))["event_type"] == INCIDENT_OPENED
    assert not gate_open(world.store, SVC)
    assert ops(world, "capture", "void") == 0
    await world.metered.reconcile()
    row = row_of(world, world.alice, "m-1")
    assert (row["state"], row["charged_amount"], ops(world, "capture")) == ("settled", PARTIAL, 1)
    service.rewrites["status"] = [wrong]
    assert (await world.metered.review_evidence(row["dispatch_id"]))["flagged"] == 1
    assert [i["incident_id"] for i in list_incidents(world.store, CORRECTOR)] == [incident["incident_id"]]


async def test_synthetic_conflicting_final_reuses_an_existing_answer_incident(world):
    service = TamperingService(world.service)
    use_services(world, service)
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    row = row_of(world, world.alice, "m-1")
    answer = world.service._answer(world.service._row(row["dispatch_id"]))
    wrong = _first_statement(actual_cost=OVER)
    world.metered._flag(row, "conflicting_evidence", {"unverified_final": wrong(answer)["statements"][0]})
    [original] = list_incidents(world.store, CORRECTOR)

    service.rewrites["status"] = [wrong]
    await world.metered.reconcile(limit=1)
    assert ops(world, "capture") == 0
    await world.metered.reconcile(limit=1)
    service.rewrites["status"] = [wrong]
    assert (await world.metered.review_evidence(row["dispatch_id"]))["flagged"] == 1
    assert [i["incident_id"] for i in list_incidents(world.store, CORRECTOR)] == [original["incident_id"]]
    assert ops(world, "capture") == 1


async def test_synthetic_malformed_answer_keeps_identity_across_settlement_and_audit(world):
    service = TamperingService(world.service)
    use_services(world, service)
    first, second = (_first_statement(actual_cost=cost) for cost in (-1, -2))
    service.rewrites["dispatch"] = [first]
    assert (await run(world, world.alice, "m-1"))["state"] == "dispatching"
    [before] = list_incidents(world.store, CORRECTOR)
    assert before["kind"] == "ambiguous_evidence"
    assert ops(world, "capture") == 0
    await world.metered.reconcile(limit=1)
    row = row_of(world, world.alice, "m-1")
    assert (row["state"], row["charged_amount"], row["auth_finalized"]) == ("settled", PARTIAL, 1)
    ref = row["dispatch_id"]
    answer = world.service._answer(world.service._row(ref))
    service.rewrites["status"] = [first, second, first, second]
    for _ in range(4):
        assert (await world.metered.review_evidence(ref))["flagged"] == 1

    incidents = list_incidents(world.store, CORRECTOR)
    assert len(incidents) == 2
    assert {i["evidence_ref"] for i in incidents} == {answer_digest(first(answer)), answer_digest(second(answer))}
    assert {json.loads(i["detail"])["statements"][0]["actual_cost"] for i in incidents} == {-1, -2}
    assert before["incident_id"] in {i["incident_id"] for i in incidents}
    for incident in incidents:
        assert outbox_event(world.store, opened_event_id(incident["incident_id"]))["event_type"] == INCIDENT_OPENED
    assert tuple(row_of(world, world.alice, "m-1")) == tuple(row)
    assert ops(world, "capture") == 1


async def test_synthetic_named_audit_finds_amendments_omitted_from_status(world):
    await run(world, world.alice, "m-1")
    row = row_of(world, world.alice, "m-1")
    ref = row["dispatch_id"]
    late = world.service.amend_usage(ref, PARTIAL + 1, "succeeded")
    notices = world.service.evidence_notices()
    service = TamperingService(world.service)
    use_services(world, service)
    service.rewrites["status"] = [lambda a: dict(a, statements=a["statements"][:1])] * 2
    for _ in range(2):
        assert (await world.metered.review_evidence(ref))["flagged"] == 1
    assert [(i["kind"], i["statement_id"]) for i in list_incidents(world.store, CORRECTOR)] == [
        ("additional_evidence", late)]
    assert world.service.evidence_notices() == notices
    assert row_of(world, world.alice, "m-1")["charged_amount"] == PARTIAL and ops(world, "capture") == 1


async def test_presettlement_synthetic_amendment_has_incident_and_event(world, monkeypatch):
    restore = fail_captures(world, "store_refusal")
    try:
        assert (await run(world, world.alice, "m-1", ref="q-over"))["state"] == "dispatching"
    finally:
        restore()
    row = row_of(world, world.alice, "m-1")
    assert ops(world, "capture") == 0
    late = world.service.amend_usage(row["dispatch_id"], OVER + 1, "succeeded")
    close_world(world)
    open_world(world)

    async def unreachable(*args, **kwargs):
        raise AssertionError("settlement recovery called status")

    def amendment():
        saved = [i for i in list_incidents(world.store, CORRECTOR) if i["statement_id"] == late]
        assert len(saved) == 1
        event = outbox_event(world.store, opened_event_id(saved[0]["incident_id"]))
        assert event["event_type"] == INCIDENT_OPENED
        return saved[0]["incident_id"]

    monkeypatch.setattr(world.service, "status", unreachable)
    restore = fail_captures(world, "store_refusal")
    try:
        await world.metered.reconcile(limit=1)
    finally:
        restore()
    assert ops(world, "capture") == 0
    saved_id = amendment()

    for _ in range(4):
        await world.metered.reconcile(limit=1)
    row = row_of(world, world.alice, "m-1")
    assert (row["state"], row["charged_amount"], ops(world, "capture")) == ("settled", MAX, 1)
    assert amendment() == saved_id


async def test_synthetic_stalled_service_does_not_block_healthy_service_after_restart(world):
    await metered_grant(world, world.alice, service=OTHER_SVC)
    world.service.faults["dispatch"] = ["lost"]
    assert (await run(world, world.alice, "waiting"))["state"] == "dispatching"
    world.authority.faults["metered_claim"] = ["lost"]
    assert (await run(world, world.alice, "ready", quote="quote-other"))["state"] == "held"

    close_world(world)
    open_world(world)
    world.service.faults["status"] = ["down"] * 8
    for _ in range(6):
        assert (await world.metered.reconcile(limit=1))["examined"] <= 1

    assert row_of(world, world.alice, "waiting")["state"] == "dispatching"
    charged = row_of(world, world.alice, "ready")
    assert (charged["state"], charged["charged_amount"], charged["auth_finalized"]) == ("settled", 5, 1)
    assert auth_row(world, world.alice, "ready")["state"] == "settled"
    assert ops(world, "capture") == 1
