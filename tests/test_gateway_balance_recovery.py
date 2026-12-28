"""Cross-service regression tests for recovery, binding and restart.

Issue 63 retired automatic background review of settled evidence (its
single designated reader, queue ownership and wakeups). The tests that only
covered that machinery (reader-lock exclusivity, competing-reader queue
order, wakeup, single-reader turns) are gone with it. The mixed protections
they carried are kept below: a settled amendment is recorded exactly once
by the operator-directed named audit (`review_evidence`), an unreadable
source is refused visibly with nothing recorded or charged, one unreadable
record never hides another, restarts are safe, and the durable notices stay
visible as diagnostics, consumed by nothing.
"""

import asyncio
import sqlite3
import pytest

from test_gateway_inference import (
    CORRECTOR, COST, IP, OTHER_SVC, QUOTE, SVC, InferenceGateway, Role,
    _interrupt, _reservation_interrupted, assert_consistent, balance_row,
    binding, ctx, gate_open, infer, infer_error, list_incidents, make_provider,
    open_gateway, ops, serve_service, transaction, utc_now, world,
)


def _notices(adapter):
    return list(map(tuple, adapter.db.execute(
        "SELECT ticket, dispatch_id, statement_id FROM evidence_pending ORDER BY ticket")))


def _queue_amendment(w, rid):
    ref = binding(w, w.alice, rid)["dispatch_id"]
    late = w.provider.usage_record(ref, input_tokens=3, output_tokens=6, outcome="succeeded", seq=2)
    assert w.adapter.ingest_usage(late)["role"] == "additional"
    return ref


async def test_an_unreadable_second_gateway_cannot_record_or_consume_an_amendment(
        world, monkeypatch):
    """A second Gateway adapter opened on the same store whose binding reads
    fail audits nothing: it is refused visibly as unavailable, with the
    notice and the ledger untouched. The healthy coordinator records the
    amendment once; no audit, by either, consumes the notice."""
    w = world
    for rid in ("a", "b"):
        assert (await infer(w, w.alice, rid))["charge"]["charged_amount"] == COST
    ref = _queue_amendment(w, "a")
    reader, offline, _ = open_gateway(w, w.gw_path, w.quote)

    def unavailable(dispatch):
        raise sqlite3.OperationalError("reader offline")

    try:
        monkeypatch.setattr(reader, "binds_dispatch", unavailable)
        before = _notices(w.adapter)
        assert [n[1] for n in before] == [ref]
        assert (await offline.review_evidence(ref))["unavailable"] == 1
        assert _notices(w.adapter) == before
        assert list_incidents(w.store, CORRECTOR, state=None) == []
        assert (await w.metered.review_evidence(ref))["flagged"] == 1
        assert (await offline.review_evidence(ref))["unavailable"] == 1
        assert (await w.metered.review_evidence(ref))["flagged"] == 1     # no second incident
        assert _notices(w.adapter) == before                              # consumed by nothing
        assert not gate_open(w.store, SVC)
        [incident] = list_incidents(w.store, CORRECTOR, state=None)
        assert (incident["kind"], incident["request_id"]) == ("additional_evidence", "a")
        assert ops(w, "capture") == len(w.provider.executions) == 2
        assert_consistent(w)
    finally:
        reader.close()


async def test_alternating_recovery_resumes_unbound_cancellation(world):
    w = world
    await w.metered.metered_submit(ctx(w.cfg, Role.INFER), dict(
        token=w.alice.metered_token, source_ip=IP, request_id="cancel-me",
        from_account_id=w.alice.wallet, quote_id=QUOTE.quote_id, request_ref="irf_" + "f" * 32))
    payer = await w.metered.verify(w.alice.metered_token, IP)
    w.balance_auth.faults["metered_cancel"] = ["down"]
    assert (await w.metered.cancel(payer, "cancel-me"))["state"] == "cancelling"
    w.provider.telemetry = ["delayed", "delayed"]
    for rid in ("a", "b"):
        assert (await infer(w, w.alice, rid))["charge"]["state"] == "dispatching"
    w.balance_auth.calls.clear()
    for _ in range(3):
        await w.gateway.reconcile(limit=1)
        await w.metered.reconcile(limit=1)
    assert balance_row(w, w.alice, "cancel-me")["state"] == "cancelled"
    assert w.balance_auth.calls.count("metered_cancel") == 1
    assert len(w.provider.executions) == 2 and ops(w, "capture") == 0


async def test_history_block_precedes_gateway_binding(world):
    w = world
    assert (await infer(w, w.alice, "prior"))["charge"]["charged_amount"] == COST
    # Another writer records a conflict after this Gateway started.
    with transaction(w.store.db) as conn:
        conn.execute("INSERT INTO metered_review_blocks VALUES (?, ?, ?, ?, ?)",
                     (w.alice.account_id, "prior", SVC, w.adapter.recovery_owner(), utc_now()))
    for prompt in ("first version", "changed retry"):
        assert (await infer_error(w, w.alice, "new", prompt=prompt)).code == "service_unavailable"
        assert w.adapter.binding(w.alice.account_id, "new") is None
        assert balance_row(w, w.alice, "new") is None
    assert len(w.provider.executions) == ops(w, "capture") == 1


async def test_gateway_restart_probes_only_its_own_unsent_terms(world, tmp_path):
    w = world
    quote = await serve_service(w, OTHER_SVC, "other-quote", w.bob)
    other, _, gateway = open_gateway(w, tmp_path / "other.db", quote, make_provider())
    try:
        for i in range(12):
            await _interrupt(w, w.bob, f"foreign-{i}", "reserving", gateway)
            await _reservation_interrupted(w, w.alice, f"ours-{i}")
        sql, reads = [], []
        w.store.db.set_trace_callback(sql.append)
        w.adapter.db.set_trace_callback(reads.append)
        try:
            InferenceGateway(w.cfg, metered=w.metered, adapter=w.adapter, authority=w.gateway_auth)
        finally:
            w.store.db.set_trace_callback(None)
            w.adapter.db.set_trace_callback(None)
        probes = [q for q in sql if "FROM metered_requests" in q]
        assert 1 <= len(probes) <= 2
        for query in probes:
            plan = " ".join(r[3] for r in w.store.db.execute("EXPLAIN QUERY PLAN " + query))
            assert "SEARCH" in plan and "ix_metered_unsent_terms" in plan
            assert "TEMP B-TREE" not in plan and "LIMIT 1" in query
        assert sum("FROM inference_requests WHERE request_ref =" in q for q in reads) <= 2
    finally:
        other.close()


@pytest.mark.parametrize("outage", ["first", "alternating", "first-two", "combined", "named"])
async def test_named_audits_restart_with_unreadable_services(world, tmp_path, monkeypatch, outage):
    """Restart Balance before every cycle of named audits (one named record
    per call) while some services stay unreadable, their failures kept
    active throughout. Each readable amendment is recorded exactly once;
    an unreadable one is refused visibly as unavailable, with nothing
    recorded or charged. A healthy second adapter of the same store is a
    verifiable source. No notice is ever consumed."""
    from contextlib import ExitStack
    from types import SimpleNamespace
    from test_balance_metered import _ReviewReads, snapshot_balance
    from test_gateway_inference import BalanceMetered, BalanceStore, THIRD_SVC

    w = world
    services = {SVC: w.adapter}
    providers = {SVC: w.provider}
    calls = []

    def offline(dispatch):
        calls.append(dispatch["service_id"])
        raise sqlite3.OperationalError("unreadable store")

    with ExitStack() as stack:
        assert (await infer(w, w.alice, SVC))["charge"]["charged_amount"] == COST
        for sid in ([OTHER_SVC, THIRD_SVC] if outage in ("first-two", "combined", "named") else [OTHER_SVC]):
            quote = await serve_service(w, sid, "quote-" + sid, w.alice)
            providers[sid] = make_provider()
            adapter, _, gateway = open_gateway(w, tmp_path / (sid + ".db"), quote, providers[sid])
            stack.callback(adapter.close)
            services[sid] = adapter
            assert (await infer(w, w.alice, sid, gateway=gateway))["charge"]["charged_amount"] == COST

        target = OTHER_SVC
        if outage == "first-two":
            target = THIRD_SVC
        dispatches = {}
        for sid in services:
            ref = services[sid].binding(w.alice.account_id, sid)["dispatch_id"]
            dispatches[sid] = ref
            late = providers[sid].usage_record(ref, input_tokens=3, output_tokens=6,
                                                outcome="succeeded", seq=2)
            assert services[sid].ingest_usage(late)["role"] == "additional"

        def notices():
            return {sid: _notices(service) for sid, service in services.items()}

        queued = notices()
        assert all(len(n) == 1 for n in queued.values())
        healthy, _, _ = open_gateway(w, w.gw_path, w.quote)
        stack.callback(healthy.close)
        monkeypatch.setattr(w.adapter, "binds_dispatch", offline)
        if outage == "first-two":
            monkeypatch.setattr(services[OTHER_SVC], "binds_dispatch", offline)
        if outage in ("combined", "named"):
            bind = services[OTHER_SVC].binds_dispatch

            def intermittent(dispatch):
                return offline(dispatch) if i % 2 else bind(dispatch)

            monkeypatch.setattr(services[OTHER_SVC], "binds_dispatch", intermittent)
        before = snapshot_balance(w.store)
        if outage == "named":
            # A is down, B comes back after restart, C also has a notice.
            # Auditing B by name never touches A and never consumes a notice.
            dispatch = dispatches[OTHER_SVC]
            for i in (1, 2):
                with ExitStack() as cycle:
                    store = BalanceStore(w.db_path)
                    cycle.callback(store.close)
                    meter = BalanceMetered(store, w.cfg, services=services, authority=w.balance_auth)
                    calls.clear()
                    result = await meter.review_evidence(dispatch)
                    assert SVC not in calls
                    if i == 1:
                        assert result["unavailable"] == 1
                        assert snapshot_balance(w.store) == before
                    else:
                        assert result["flagged"] == 1
                        assert not gate_open(store, OTHER_SVC)
                    assert notices() == queued
            assert [r["request_id"] for r in list_incidents(w.store, CORRECTOR, state=None)] == [OTHER_SVC]
            # Audit every amended dispatch by name, across restarts. One
            # incident and audit entry per dispatch, never a second.
            monkeypatch.undo()
            for _ in range(2):
                meter = BalanceMetered(w.store, w.cfg, services=services, authority=w.balance_auth)
                for ref in dispatches.values():
                    assert (await meter.review_evidence(ref))["flagged"] == 1
            assert notices() == queued
            after = snapshot_balance(w.store)
            for table in before:
                if table in ("audit_outbox", "metered_incidents"):
                    assert after[table][:-3] == before[table]
                else:
                    assert after[table] == before[table]
            return
        expected = {"first": {OTHER_SVC}, "alternating": {SVC, OTHER_SVC},
                    "first-two": {THIRD_SVC}, "combined": {OTHER_SVC, THIRD_SVC}}[outage]
        flagged = set()
        for i in range(6):
            with ExitStack() as cycle:
                store = BalanceStore(w.db_path)
                cycle.callback(store.close)
                active = dict(services)
                if outage == "alternating" and i % 2:
                    active[SVC] = healthy        # a verifiable adapter of the same store
                meter = BalanceMetered(store, w.cfg, services=active, authority=w.balance_auth)
                for sid, ref in dispatches.items():
                    reads = _ReviewReads(SimpleNamespace(store=store, metered=meter))
                    calls.clear()
                    result = await reads.review(ref)
                    assert result["blocked"] == result["consistent"] == 0, (sid, result)
                    assert len(calls) <= 2
                    if result["flagged"]:
                        flagged.add(sid)
                    else:
                        assert result["unavailable"] == 1, (sid, result)
                if outage == "combined" and i == 0:
                    assert not gate_open(store, target)
                assert notices() == queued
        assert flagged == expected
        assert not gate_open(w.store, target)
        incidents = list_incidents(w.store, CORRECTOR, state=None)
        assert len(incidents) == len(expected)
        assert {(r["kind"], r["request_id"]) for r in incidents} == {
            ("additional_evidence", sid) for sid in expected}
        after = snapshot_balance(w.store)
        for table in before:
            if table in ("audit_outbox", "metered_incidents"):
                assert after[table][:-len(expected)] == before[table]
            else:
                assert after[table] == before[table]
        assert sum(len(p.executions) for p in providers.values()) == len(services)
        monkeypatch.undo()
        for _ in range(2):
            meter = BalanceMetered(w.store, w.cfg, services=services, authority=w.balance_auth)
            for ref in dispatches.values():
                assert (await meter.review_evidence(ref))["flagged"] == 1
        assert notices() == queued
        assert len(list_incidents(w.store, CORRECTOR, state=None)) == len(services)


async def test_gateway_amendments_stay_visible_while_recovery_never_reviews_them(
        world, monkeypatch):
    """With automatic review retired, a Gateway amendment wakes nothing:
    the running recovery task only reconciles pending work, records no
    incident and consumes no notice. The amendments stay durable and
    visible until a named audit records each once."""
    w = world
    refs = []
    for rid in ("a", "b"):
        await infer(w, w.alice, rid)
    w.metered.RECOVERY_INTERVAL = 0.01
    passes = []
    reconcile = w.metered.reconcile

    async def observe(*, limit):
        result = await reconcile(limit=limit)
        passes.append(result)
        return result

    monkeypatch.setattr(w.metered, "reconcile", observe)
    w.metered.start_recovery()
    try:
        refs = [_queue_amendment(w, rid) for rid in ("a", "b")]
        await asyncio.wait_for(_passes(passes, 5), 3)
        assert list_incidents(w.store, CORRECTOR, state=None) == []
        assert [n[1] for n in _notices(w.adapter)] == refs
    finally:
        await w.metered.stop_recovery()
    assert all(p["examined"] == 0 for p in passes), passes
    for ref in refs:
        assert (await w.metered.review_evidence(ref))["flagged"] == 1
    assert len(list_incidents(w.store, CORRECTOR, state=None)) == 2
    assert [n[1] for n in _notices(w.adapter)] == refs
    assert ops(w, "capture") == len(w.provider.executions) == 2
    assert_consistent(w)


async def _passes(passes, n):
    while len(passes) < n:
        await asyncio.sleep(0.005)


async def test_an_unavailable_binding_does_not_hide_another_amendment(world, monkeypatch):
    w = world
    for rid in ("a", "b"):
        await infer(w, w.alice, rid)
    first, second = (_queue_amendment(w, rid) for rid in ("a", "b"))
    real = w.adapter.binds_dispatch

    def selective(dispatch):
        if dispatch["dispatch_id"] == first:
            raise sqlite3.OperationalError("offline")
        return real(dispatch)

    monkeypatch.setattr(w.adapter, "binds_dispatch", selective)
    queued = _notices(w.adapter)
    assert (await w.metered.review_evidence(first))["unavailable"] == 1
    assert (await w.metered.review_evidence(second))["flagged"] == 1
    [incident] = list_incidents(w.store, CORRECTOR, state=None)
    assert incident["request_id"] == "b"
    assert (await w.metered.review_evidence(first))["unavailable"] == 1   # still refused
    monkeypatch.undo()
    assert (await w.metered.review_evidence(first))["flagged"] == 1
    assert _notices(w.adapter) == queued
    assert len(list_incidents(w.store, CORRECTOR, state=None)) == 2
    assert ops(w, "capture") == 2


async def test_unreadable_audits_never_reorder_or_drop_notices_amid_arrivals(world, monkeypatch):
    """Continuous arrivals, a second Gateway whose reads fail and restarts:
    the unreadable audits record nothing and leave every notice in place;
    each verifiable audit records its amendment once."""
    from test_gateway_inference import restart

    w = world
    names = "abcdefghi"
    for rid in names:
        await infer(w, w.alice, rid)
    refs = {rid: _queue_amendment(w, rid) for rid in names[:3]}

    def offline(dispatch):
        raise sqlite3.OperationalError("reader offline")

    for i, rid in enumerate(names[3:]):
        reader, meter, _ = open_gateway(w, w.gw_path, w.quote)
        try:
            monkeypatch.setattr(reader, "binds_dispatch", offline)
            before = _notices(w.adapter)
            for ref in refs.values():
                assert (await meter.review_evidence(ref))["unavailable"] == 1
            assert _notices(w.adapter) == before
        finally:
            reader.close()
        restart(w)
        assert (await w.metered.review_evidence(refs[names[i]]))["flagged"] == 1
        incidents = list_incidents(w.store, CORRECTOR, state=None)
        assert sorted(r["request_id"] for r in incidents) == list(names[:i + 1])
        refs[rid] = _queue_amendment(w, rid)
    for rid in names[len(names) - 3:]:
        assert (await w.metered.review_evidence(refs[rid]))["flagged"] == 1
    assert [n[1] for n in _notices(w.adapter)] == [refs[rid] for rid in names]
    assert len(list_incidents(w.store, CORRECTOR, state=None)) == len(names)
    assert ops(w, "capture") == len(w.provider.executions) == len(names)
    assert_consistent(w)


async def test_unreadable_records_do_not_hide_a_readable_one_across_restarts(world, monkeypatch):
    from test_gateway_inference import restart

    w = world
    names = "abcdefghijk"
    for rid in names:
        await infer(w, w.alice, rid)
    refs = {rid: _queue_amendment(w, rid) for rid in names[:5]}
    wanted = refs["c"]
    for rid in names[5:]:
        restart(w)
        original = w.adapter.binds_dispatch

        def partial(d):
            if d["dispatch_id"] != wanted:
                raise sqlite3.OperationalError("binding unavailable")
            return original(d)

        monkeypatch.setattr(w.adapter, "binds_dispatch", partial)
        for name, ref in refs.items():
            result = await w.metered.review_evidence(ref)
            assert result["flagged" if ref == wanted else "unavailable"] == 1, (name, result)
        refs[rid] = _queue_amendment(w, rid)
    assert [r["request_id"] for r in list_incidents(w.store, CORRECTOR, state=None)] == ["c"]
    restart(w)
    for ref in refs.values():
        assert (await w.metered.review_evidence(ref))["flagged"] == 1
    assert len(_notices(w.adapter)) == len(names)
    assert len(list_incidents(w.store, CORRECTOR, state=None)) == len(names)
    assert ops(w, "capture") == len(w.provider.executions) == len(names)
    assert_consistent(w)


async def test_a_named_audit_probes_only_its_record_and_consumes_nothing(world, monkeypatch):
    w = world
    for rid in "abcdefgh":
        await infer(w, w.alice, rid)
    refs = [_queue_amendment(w, rid) for rid in "abcdefgh"]
    queued = _notices(w.adapter)
    calls = []

    def offline(dispatch):
        calls.append(dispatch["dispatch_id"])
        raise sqlite3.OperationalError("reader offline")

    monkeypatch.setattr(w.adapter, "binds_dispatch", offline)
    for i in range(10):
        calls.clear()
        ref = refs[i % len(refs)]
        assert (await w.metered.review_evidence(ref))["unavailable"] == 1
        assert calls and set(calls) == {ref}
    assert not list_incidents(w.store, CORRECTOR, state=None)
    assert _notices(w.adapter) == queued
    assert ops(w, "capture") == len(w.provider.executions) == len(refs)


async def test_a_second_gateway_serves_work_and_its_amendment_is_audited_once(world):
    """Normal work through a second Gateway of the same store is not blocked
    by the first. Its amendment stays visible until audited by name, and is
    recorded once, also after the first adapter closes and on restart."""
    from test_gateway_inference import restart

    w = world
    reader, meter, gateway = open_gateway(w, w.gw_path, w.quote)
    try:
        assert (await infer(w, w.alice, "handoff", gateway=gateway))["charge"]["charged_amount"] == COST
        ref = reader.binding(w.alice.account_id, "handoff")["dispatch_id"]
        late = w.provider.usage_record(ref, input_tokens=3, output_tokens=6,
                                      outcome="succeeded", seq=2)
        assert reader.ingest_usage(late)["role"] == "additional"
        queued = _notices(reader)
        assert [n[1] for n in queued] == [ref]
        w.adapter.close()
        assert (await meter.review_evidence(ref))["flagged"] == 1
        assert _notices(reader) == queued
        assert len(list_incidents(w.store, CORRECTOR, state=None)) == 1
    finally:
        reader.close()
    restart(w)
    assert (await w.metered.review_evidence(ref))["flagged"] == 1
    assert len(list_incidents(w.store, CORRECTOR, state=None)) == 1
    assert ops(w, "capture") == len(w.provider.executions) == 1
    assert_consistent(w)


@pytest.mark.parametrize("change", ["replaced", "unreadable", "absent", "rebound"])
async def test_gateway_identity_is_fixed_metadata_separate_from_availability(
        world, monkeypatch, caplog, change):
    """Issue 60, for the Gateway store. Its identity is the durable record
    it was created with: immutable there, and readable without I/O while the
    store is down. It is still checked at every use, so a changed,
    unreadable or absent identity of the actual store, or a replaced store
    connection, is refused, with nothing asked or charged. A failing former
    identity hook (`recovery_owner`) is no input of a protected use."""
    import logging
    from test_balance_metered import _corrupt_identity, _store_outage

    caplog.set_level(logging.WARNING)
    w = world
    assert (await infer(w, w.alice, "a"))["charge"]["charged_amount"] == COST
    dispatch = binding(w, w.alice, "a")["dispatch_id"]
    owner = w.adapter.recovery_owner()
    raw = sqlite3.connect(str(w.gw_path), timeout=5)
    try:
        assert raw.execute("SELECT store_id FROM inference_store_identity").fetchall() == [(owner,)]
        for statement in (
                "UPDATE inference_store_identity SET store_id = 'gws_other'",
                "DELETE FROM inference_store_identity",
                "INSERT OR REPLACE INTO inference_store_identity "
                "(singleton, store_id, created_at, balance_pin) VALUES (1, 'gws_other', 'now', 'x')"):
            with pytest.raises(sqlite3.DatabaseError):
                raw.execute(statement)
            raw.rollback()
        assert raw.execute("SELECT store_id FROM inference_store_identity").fetchall() == [(owner,)]
    finally:
        raw.close()
    with _store_outage(w.adapter.db):
        with pytest.raises(sqlite3.DatabaseError):
            w.adapter.db.execute("SELECT 1").fetchone()
        assert w.adapter.recovery_owner() == owner
        assert w.metered._registered(w.store.db, SVC) is w.adapter
    read = w.adapter.recovery_owner

    def unreadable():
        raise sqlite3.OperationalError("synthetic: former identity hook unreadable")

    monkeypatch.setattr(w.adapter, "recovery_owner", unreadable)
    assert w.metered._registered(w.store.db, SVC) is w.adapter      # hook not consulted
    undo = _corrupt_identity(w.adapter, change, w.adapter)
    try:
        assert w.metered._registered(w.store.db, SVC) is None
        caplog.clear()
        assert (await w.metered.review_evidence(dispatch))["blocked"] == 1
        assert f"evidence review of service {SVC} is blocked" in caplog.text
        assert list_incidents(w.store, CORRECTOR, state=None) == []
    finally:
        undo()
    monkeypatch.setattr(w.adapter, "recovery_owner", read)
    assert w.adapter.recovery_owner() == owner
    assert w.metered._registered(w.store.db, SVC) is w.adapter
    assert (await w.metered.review_evidence(dispatch))["consistent"] == 1
    assert ops(w, "capture") == len(w.provider.executions) == 1
    assert_consistent(w)
