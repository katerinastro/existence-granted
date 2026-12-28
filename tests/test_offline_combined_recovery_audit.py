"""Combined recovery and named audit regressions."""

import json
import sqlite3

import pytest

from common.metered_intent import answer_digest

import test_gateway_inference as g
from test_balance_metered import INCIDENT_OPENED, opened_event_id, outbox_event
from test_gateway_balance_recovery import _notices, _queue_amendment, world


class IntermittentForwarder:
    def __init__(self, source, phase):
        self.source = source
        self.id_reads = phase
        self.binding_reads = 1 - phase
        self.id_failures = self.binding_failures = 0
        self.operation_reads = None
        self.operation_failures = 0
        self.delegate_through_binding = False

    @property
    def service_id(self):
        if self.delegate_through_binding:
            source = self.bound_source
            if source is None:
                self.id_failures += 1
                raise AttributeError("delegated service id has no readable source")
            return source.service_id
        self.id_reads += 1
        if self.id_reads % 2:
            self.id_failures += 1
            raise AttributeError("delegated service id temporarily unreadable")
        return self.source.service_id

    @property
    def bound_source(self):
        self.binding_reads += 1
        if self.binding_reads % 2:
            self.binding_failures += 1
            return None
        return self.source

    def __getattr__(self, name):
        if name == "service_id":
            raise AttributeError(name)
        if self.operation_reads is not None and name in self.operation_reads:
            self.operation_reads[name] += 1
            if self.operation_reads[name] % 2:
                self.operation_failures += 1
                raise g.ConfigError(f"delegated {name} temporarily unreadable")
        source = self.bound_source if self.delegate_through_binding else self.source
        if source is None:
            self.operation_failures += 1
            raise AttributeError(name)
        return getattr(source, name)


@pytest.mark.parametrize("phase", [0, 1])
@pytest.mark.parametrize("nested_read_fault", [False, True, "delegated-binding"])
async def test_forwarded_recovery_and_named_audit_across_restarts(
        world, tmp_path, monkeypatch, phase, nested_read_fault):
    w = world
    assert (await g.infer(w, w.alice, "audited"))["charge"]["state"] == "settled"
    await g._interrupt(w, w.alice, "forwarded", "held", w.gateway)
    async def lost_before_adapter(dispatch):
        raise g.RpcError("unavailable", "dispatch never reached its adapter")

    with monkeypatch.context() as mp:
        mp.setattr(w.adapter, "dispatch", lost_before_adapter)
        assert (await g.infer(w, w.alice, "never-received"))["charge"]["state"] == "dispatching"
    negative = g.binding(w, w.alice, "never-received")["dispatch_id"]
    assert w.adapter._row(negative) is None
    quote = await g.serve_service(w, g.OTHER_SVC, "healthy-quote", w.alice)
    provider = g.make_provider()
    healthy, _, gateway = g.open_gateway(w, tmp_path / "healthy.db", quote, provider)
    try:
        await g._interrupt(w, w.alice, "healthy", "held", gateway)
        forwarded = IntermittentForwarder(w.adapter, phase)
        if nested_read_fault == "delegated-binding":
            forwarded.delegate_through_binding = True
        elif nested_read_fault:
            forwarded.operation_reads = {name: phase for name in ("dispatch", "status")}
        audited = _queue_amendment(w, "audited")
        notices = _notices(w.adapter)
        read_attempts = phase
        read_failures = 0
        identity_attempts = phase
        identity_failures = 0
        read_binding = w.adapter._binds_in
        local_identity = g.BalanceMetered._local_identity

        def intermittent_read(conn, request_ref, dispatch_ref):
            nonlocal read_attempts, read_failures
            read_attempts += 1
            if read_attempts % 2:
                read_failures += 1
                raise sqlite3.OperationalError("temporarily unreadable Gateway binding row")
            return read_binding(conn, request_ref, dispatch_ref)

        if nested_read_fault:
            monkeypatch.setattr(w.adapter, "_binds_in", intermittent_read)

            def intermittent_identity(source):
                nonlocal identity_attempts, identity_failures
                if source is w.adapter:
                    identity_attempts += 1
                    if identity_attempts % 2:
                        identity_failures += 1
                        return None
                return local_identity(source)

            monkeypatch.setattr(g.BalanceMetered, "_local_identity", staticmethod(intermittent_identity))
        errors = []
        for _ in range(12):
            store = g.BalanceStore(w.db_path)
            try:
                meter = g.BalanceMetered(store, w.cfg, authority=w.balance_auth,
                                         services={g.SVC: forwarded, g.OTHER_SVC: healthy})
                assert (await meter.reconcile(limit=1))["examined"] <= 1
                await meter.review_evidence(audited)
            except (AttributeError, g.ConfigError) as exc:
                errors.append(str(exc))
            finally:
                store.close()

        assert forwarded.id_failures and forwarded.binding_failures
        if nested_read_fault:
            assert read_failures > 1
            assert identity_failures > 1
            assert forwarded.operation_failures > 1
        state = {rid: g.balance_row(w, w.alice, rid)["state"]
                 for rid in ("forwarded", "healthy")}
        incidents = [(r["request_id"], r["kind"]) for r in g.list_incidents(w.store, g.CORRECTOR)]
        assert _notices(w.adapter) == notices
        assert state == {"forwarded": "settled", "healthy": "settled"} and incidents == [
            ("audited", "additional_evidence")
        ], (state, incidents, errors)
        assert not errors
        assert len(w.provider.executions) == 2 and len(provider.executions) == 1
        assert g.ops(w, "capture") == 3
        assert g.ops(w, "void") == 1
        refused = g.balance_row(w, w.alice, "never-received")
        assert (refused["state"], refused["settlement_basis"], refused["charged_amount"]) == (
            "settled", "not_dispatched", 0
        )
        assert w.adapter._row(negative)["reason"] == "never_received"
        g.assert_consistent(w, {g.OTHER_SVC: healthy.db})
    finally:
        healthy.close()


async def test_gateway_named_audit_finds_amendments_omitted_from_status(world, monkeypatch):
    w = world
    assert (await g.infer(w, w.alice, "audited"))["charge"]["state"] == "settled"
    ref = g.binding(w, w.alice, "audited")["dispatch_id"]
    stale = w.adapter._answer(w.adapter._row(ref))
    assert len(stale["statements"]) == 1
    assert _queue_amendment(w, "audited") == ref
    notices = _notices(w.adapter)
    forwarded = IntermittentForwarder(w.adapter, 0)
    meter = g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth, services={g.SVC: forwarded})

    async def stale_status(dispatch):
        assert dispatch["dispatch_id"] == ref
        return stale

    monkeypatch.setattr(forwarded, "status", stale_status)
    for _ in range(2):
        assert (await meter.review_evidence(ref))["flagged"] == 1
    assert [(r["request_id"], r["kind"]) for r in g.list_incidents(w.store, g.CORRECTOR)] == [
        ("audited", "additional_evidence")]
    assert _notices(w.adapter) == notices
    assert g.ops(w, "capture") == 1


@pytest.mark.parametrize("reported_cost", [g.COST + 1, g.MAX + 1])
async def test_gateway_unconfirmed_final_never_binds_settlement(world, monkeypatch, reported_cost):
    w = world
    original = w.adapter.dispatch

    def change_cost(answer):
        assert answer["outcome"] == "final"
        return dict(answer, statements=[dict(answer["statements"][0], actual_cost=reported_cost)])

    async def wrong_final(dispatch):
        return change_cost(await original(dispatch))

    with monkeypatch.context() as changes:
        changes.setattr(w.adapter, "dispatch", wrong_final)
        assert (await g.infer(w, w.alice, "wrong-final"))["charge"]["state"] == "dispatching"
    status = w.adapter.status

    async def wrong_status(dispatch):
        return change_cost(await status(dispatch))

    with monkeypatch.context() as changes:
        changes.setattr(w.adapter, "status", wrong_status)
        for _ in range(2):
            await w.metered.reconcile(limit=1)
    [incident] = g.list_incidents(w.store, g.CORRECTOR)
    assert incident["kind"] == "conflicting_evidence"
    assert outbox_event(w.store, opened_event_id(incident["incident_id"]))["event_type"] == INCIDENT_OPENED
    assert not g.gate_open(w.store, g.SVC)
    assert g.ops(w, "capture", "void") == 0
    await w.metered.reconcile()
    row = g.balance_row(w, w.alice, "wrong-final")
    assert (row["state"], row["charged_amount"], g.ops(w, "capture")) == ("settled", g.COST, 1)
    assert len(w.provider.executions) == 1
    monkeypatch.setattr(w.adapter, "status", wrong_status)
    assert (await w.metered.review_evidence(row["dispatch_id"]))["flagged"] == 1
    assert [i["incident_id"] for i in g.list_incidents(w.store, g.CORRECTOR)] == [incident["incident_id"]]


async def test_gateway_malformed_answer_keeps_identity_across_settlement_and_audit(world, monkeypatch):
    w = world
    original = w.adapter.dispatch
    malformed = []

    def change_cost(answer, cost):
        first, *rest = answer["statements"]
        return dict(answer, statements=[dict(first, actual_cost=cost), *rest])

    async def wrong_final(dispatch):
        malformed.append(change_cost(await original(dispatch), -1))
        return malformed[0]

    with monkeypatch.context() as changes:
        changes.setattr(w.adapter, "dispatch", wrong_final)
        assert (await g.infer(w, w.alice, "malformed"))["charge"]["state"] == "dispatching"
    [before] = g.list_incidents(w.store, g.CORRECTOR)
    assert before["kind"] == "ambiguous_evidence"
    assert g.ops(w, "capture") == 0
    await w.metered.reconcile(limit=1)
    row = g.balance_row(w, w.alice, "malformed")
    assert (row["state"], row["charged_amount"], row["auth_finalized"]) == ("settled", g.COST, 1)
    ref = row["dispatch_id"]
    malformed.append(change_cost(malformed[0], -2))
    assert _queue_amendment(w, "malformed") == ref
    notices = _notices(w.adapter)
    answers = iter(malformed * 2)

    async def malformed_status(dispatch):
        return next(answers)

    monkeypatch.setattr(w.adapter, "status", malformed_status)
    for _ in range(4):
        assert (await w.metered.review_evidence(ref))["flagged"] == 1
    incidents = g.list_incidents(w.store, g.CORRECTOR)
    ambiguous = [i for i in incidents if i["kind"] == "ambiguous_evidence"]
    assert len(ambiguous) == 2
    assert {i["evidence_ref"] for i in ambiguous} == {answer_digest(a) for a in malformed}
    assert {json.loads(i["detail"])["statements"][0]["actual_cost"] for i in ambiguous} == {-1, -2}
    assert before["incident_id"] in {i["incident_id"] for i in ambiguous}
    assert [i["kind"] for i in incidents if i not in ambiguous] == ["additional_evidence"]
    for incident in incidents:
        assert outbox_event(w.store, opened_event_id(incident["incident_id"]))["event_type"] == INCIDENT_OPENED
    assert _notices(w.adapter) == notices
    assert tuple(g.balance_row(w, w.alice, "malformed")) == tuple(row)
    assert g.ops(w, "capture") == 1


@pytest.mark.parametrize("fault", ["status", "dispatch", "executes_dispatch"])
@pytest.mark.parametrize("error", [OSError, g.ConfigError])
async def test_gateway_drive_failure_does_not_hide_healthy_work(
        world, tmp_path, monkeypatch, fault, error):
    w = world
    if fault == "status":
        w.provider.telemetry = ["delayed"]
        assert (await g.infer(w, w.alice, "affected"))["charge"]["state"] == "dispatching"
    else:
        await g._interrupt(w, w.alice, "affected", "held", w.gateway)
    quote = await g.serve_service(w, g.OTHER_SVC, "healthy-quote", w.alice)
    provider = g.make_provider()
    healthy, _, gateway = g.open_gateway(w, tmp_path / "healthy.db", quote, provider)
    try:
        await g._interrupt(w, w.alice, "healthy", "held", gateway)
        forwarded = IntermittentForwarder(w.adapter, 0)
        meter = g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                                 services={g.SVC: forwarded, g.OTHER_SVC: healthy})
        failures = []

        async def unavailable(dispatch):
            failures.append(dispatch["dispatch_id"])
            raise error("Gateway unavailable during the drive")

        if fault == "executes_dispatch":
            def execution_unavailable(dispatch):
                failures.append(dispatch["dispatch_id"])
                raise error("Gateway execution binding unavailable during the drive")

            monkeypatch.setattr(w.adapter, fault, execution_unavailable)
        else:
            monkeypatch.setattr(w.adapter, fault, unavailable)
        if fault == "dispatch":
            monkeypatch.setattr(w.adapter, "status", unavailable)
        for _ in range(6):
            assert (await meter.reconcile(limit=1))["examined"] <= 1

        assert failures
        pending_state = "held" if fault == "executes_dispatch" else "dispatching"
        assert g.balance_row(w, w.alice, "affected")["state"] == pending_state
        assert g.balance_row(w, w.alice, "healthy")["state"] == "settled"
        assert g.ops(w, "capture") == 1
        assert len(provider.executions) == 1
        g.assert_consistent(w, {g.OTHER_SVC: healthy.db})
    finally:
        healthy.close()


async def test_named_audit_reports_unavailable_forwarded_telemetry(world, tmp_path, monkeypatch):
    w = world
    assert (await g.infer(w, w.alice, "audited"))["charge"]["state"] == "settled"
    dispatch = _queue_amendment(w, "audited")
    quote = await g.serve_service(w, g.OTHER_SVC, "healthy-quote", w.alice)
    provider = g.make_provider()
    healthy, _, gateway = g.open_gateway(w, tmp_path / "healthy.db", quote, provider)
    try:
        assert (await g.infer(w, w.alice, "healthy", gateway=gateway))["charge"]["state"] == "settled"
        healthy_ref = healthy.binding(w.alice.account_id, "healthy")["dispatch_id"]
        late = provider.usage_record(healthy_ref, input_tokens=3, output_tokens=6,
                                     outcome="succeeded", seq=2)
        assert healthy.ingest_usage(late)["role"] == "additional"
        notices = _notices(w.adapter), _notices(healthy)
        forwarded = IntermittentForwarder(w.adapter, 0)
        meter = g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                                 services={g.SVC: forwarded, g.OTHER_SVC: healthy})
        calls = []

        async def unavailable(d):
            calls.append(d["dispatch_id"])
            raise AttributeError("forwarded status temporarily unavailable")

        monkeypatch.setattr(forwarded, "status", unavailable)
        assert (await meter.review_evidence(dispatch))["unavailable"] == 1
        assert calls == [dispatch]
        assert (await meter.review_evidence(healthy_ref))["flagged"] == 1
        assert [(r["request_id"], r["kind"]) for r in g.list_incidents(w.store, g.CORRECTOR)] == [
            ("healthy", "additional_evidence")
        ]
        assert (_notices(w.adapter), _notices(healthy)) == notices
        assert g.ops(w, "capture") == 2
        g.assert_consistent(w, {g.OTHER_SVC: healthy.db})
    finally:
        healthy.close()


def test_definitively_different_service_id_is_not_retried(world):
    w = world

    class WrongId(IntermittentForwarder):
        @property
        def service_id(self):
            self.id_reads += 1
            return g.OTHER_SVC if self.id_reads == 1 else self.source.service_id

    bad = WrongId(w.adapter, 0)
    with pytest.raises(g.ConfigError, match="misregistered"):
        g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth, services={g.SVC: bad})
    assert bad.id_reads == 1


@pytest.mark.parametrize("bad_first", [False, True])
@pytest.mark.parametrize("restart_between_passes", [False, True])
@pytest.mark.parametrize("fault", ["execution-refusal", "binding-unreadable"])
async def test_same_scope_peer_cannot_advance_past_work_it_cannot_execute(
        world, monkeypatch, bad_first, restart_between_passes, fault):
    w = world
    peer, bad, _ = g.open_gateway(w, w.gw_path, w.quote, g.make_provider())
    try:
        w.provider.telemetry = ["delayed"]
        assert (await g.infer(w, w.alice, "waiting"))["charge"]["state"] == "dispatching"
        await g._interrupt(w, w.alice, "ready", "held", w.gateway)
        ref = g.binding(w, w.alice, "ready")["dispatch_id"]
        # A third pending item lets the impaired peer exhaust its turn on
        # later work after silently skipping the recoverable middle record.
        w.provider.telemetry = ["delayed"]
        assert (await g.infer(w, w.alice, "later"))["charge"]["state"] == "dispatching"
        hook_name = "binds_dispatch" if fault == "binding-unreadable" else "executes_dispatch"
        check = getattr(peer, hook_name)
        assert bad._queue(peer) == w.metered._queue(w.adapter)
        failures = []

        def cannot_execute(dispatch):
            if dispatch["dispatch_id"] == ref:
                failures.append(ref)
                if fault == "binding-unreadable":
                    raise sqlite3.OperationalError("pending request binding unreadable on this peer")
                return False
            return check(dispatch)

        monkeypatch.setattr(peer, hook_name, cannot_execute)
        order = (bad, w.metered) if bad_first else (w.metered, bad)
        for _ in range(6):
            for meter in order:
                if restart_between_passes:
                    meter = g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                                             services=meter.services)
                assert (await meter.reconcile(limit=1))["examined"] <= 1

        assert g.balance_row(w, w.alice, "ready")["state"] == "settled", failures
        assert g.balance_row(w, w.alice, "waiting")["state"] == "dispatching"
        assert g.balance_row(w, w.alice, "later")["state"] == "dispatching"
        assert w.provider.executions.count(ref) + peer.provider.executions.count(ref) == 1
        g.assert_consistent(w)
    finally:
        peer.close()
