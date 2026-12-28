"""Offline recovery, registration and settlement regressions."""
import asyncio
import json
import sqlite3
from types import SimpleNamespace as NS
from unittest.mock import AsyncMock
import pytest
from common.config import ConfigError, Role
from common.sockrpc import RpcError
from services.balance_service.metered import BalanceMetered
from services.balance_service.metered_schema import METERED_TURN_STATEMENTS
from services.gateway_service.inference import InferenceAdapter, InferenceQuote
from services.gateway_service.openrouter import OpenRouterCompatibleProvider, OpenRouterModel
from services.synthetic_service.openrouter_fixture import OpenRouterFixtureTransport
from services.synthetic_service.inference_provider import SyntheticInferenceProvider
from services.synthetic_service.metering import SyntheticMeteringService

PIN = "1" * 32 + ":1:1"


def config(prod=False):
    return NS(has_role=lambda role: True, section=lambda name: {"account_metered": True}, raw={"balance": {"account_metered": True},
                   "gateway": {"metered_inference": True, "balance_pin": PIN}},
              is_production=prod, uid=lambda role: 19001,
              roles_of_uid=lambda uid: [Role.BALANCE])


def gateway(path, transport, *, version="v1", scale=1, scope="one", models=("m",), suffix=""):
    quotes = [InferenceQuote(quote_id="quote-" + name + "-" + version + suffix, service_id="fixture",
                             provider_id="offline", model_id=name, max_input_tokens=5,
                             max_output_tokens=5, input_rate=scale, output_rate=scale,
                             price_version=version, asset_code="USD", max_cost=10 * scale,
                             beneficiary_account_id="vendor") for name in models]
    p = OpenRouterCompatibleProvider(provider_id="offline", telemetry_source="usage",
            idempotency_scope=scope, transport=transport,
            models={name: OpenRouterModel(version, "1", "1", scale) for name in models})
    adapter = InferenceAdapter(path, config(), quote=quotes[0], catalog=quotes[1:],
            provider=p, authority=NS(system_state=AsyncMock(return_value="ACTIVE")),
            trusted_sources=frozenset({"usage"}))
    p.telemetry_sink = adapter.ingest_usage
    return adapter


def seed(a, key="key", model="m"):
    req = dict(model=model, input="hello", max_output_tokens=1)
    a.db.execute("INSERT INTO inference_requests VALUES (?,?,?,?,?,?,?,?,?,?)",
                 ("account", key, "exec", "payer", a.offered[model].quote_id, "ref-"+key,
                  "digest", key, json.dumps(req), "t"))
    a.db.execute("INSERT INTO inference_dispatches VALUES (?,?,?,'accepted',NULL,'t','t')",
                 (key, "digest", "ref-"+key))
    a.db.commit()


@pytest.mark.parametrize("version,scale", [("v1",1), ("v2",1), ("v2",10)])
@pytest.mark.parametrize("lost", [True,False])
def test_recover_original_cost_and_scope(tmp_path, version, scale, lost):
    path = tmp_path / "gateway.db"
    transport = OpenRouterFixtureTransport({"m": ("1", "1")})
    first = gateway(path, transport)
    seed(first)
    if lost:
        transport.faults["post"] = ["lost_after_id"]
    else:
        first.provider.telemetry_sink = lambda r: None
    asyncio.run(first._send_once("key"))
    assert not first.evidence("key")
    assert first._row("key")["state"] == ("sending" if lost else "completed")
    first.close()
    with pytest.raises(ConfigError):
        gateway(path, transport, scope="other")
    second = gateway(path, transport, version=version, scale=scale)
    for _ in range(3):
        asyncio.run(second.recover("key"))
    rows = second.evidence("key")
    assert len(rows) == 1
    assert (rows[0]["actual_cost"], rows[0]["price_version"]) == (2,"v1")
    assert len(transport.executions) == 1
    assert second._row("key")["state"] == ("sending" if lost else "completed")
    second.close()
    last = gateway(path, transport, version=version, scale=scale, scope="other")
    assert last._outstanding_scope_in(last.db) is None
    assert len(last.evidence("key")) == 1
    last.close()


def test_unknown_send_stays_pinned(tmp_path):
    path = tmp_path / "g"
    t = OpenRouterFixtureTransport({"m": ("1","1")})
    t.faults["post"] = ["lost_before_id"]
    a = gateway(path,t)
    seed(a)
    asyncio.run(a._send_once("key"))
    with pytest.raises(sqlite3.IntegrityError):
        a.db.execute("DELETE FROM inference_scope_pins")
    a.close()
    with pytest.raises(ConfigError):
        gateway(path,t,scope="other")
    assert len(t.executions) == 1


@pytest.mark.parametrize("order", [("m","n"),("n","m")])
def test_catalog_restart(tmp_path, order):
    path = tmp_path / "g"
    t = OpenRouterFixtureTransport({m:("1","1") for m in order})
    a = gateway(path,t,models=order)
    for m in order:
        seed(a,m,m)
    a.close()
    with pytest.raises(ConfigError):
        gateway(path,t,models=("m",))
    a = gateway(path,t,models=order[::-1])
    assert [a._row(k)["state"] for k in order] == ["accepted", "accepted"]
    assert not t.executions
    a.close()


@pytest.mark.parametrize("status", ["accepted", "duplicate"])
@pytest.mark.parametrize("synthetic", [False, True])
def test_matching_ack_only(tmp_path,status,synthetic):
    a = gateway(tmp_path/"g",OpenRouterFixtureTransport({"m":("1","1")}))
    seed(a)
    a.provider.telemetry_sink = None
    asyncio.run(a._send_once("key"))
    p = a.provider
    if synthetic:
        p = SyntheticInferenceProvider(provider_id="offline", model_id="m", price_version="v1",
                                        input_rate=1, output_rate=1, telemetry_source="usage")
        p.pending_telemetry.append(a.provider.pending_telemetry[0])
    p.telemetry_sink = lambda _: dict(status=status, statement_id="other")
    assert p.emit_pending() == 0 and len(p.pending_telemetry) == 1
    if status == "duplicate":
        assert a.ingest_usage(p.pending_telemetry[0])["status"] == "accepted"
    p.telemetry_sink = a.ingest_usage
    assert p.emit_pending() == 1 and not p.pending_telemetry
    assert len(a.evidence("key")) == 1
    a.close()


def test_statement_replacement(tmp_path):
    def opened():
        return SyntheticMeteringService(tmp_path/"m",service_id="test",quotes={},catalog={})
    m = opened()
    m.db.execute("INSERT INTO dispatches VALUES('d','x','q','r','running',NULL,'t','t')")
    m.db.commit()
    final = m.report_usage("d",1,"succeeded")
    for identity,seq,rid in [(final,2,2),("new",1,2),("new",2,1)]:
        with pytest.raises(sqlite3.IntegrityError):
            m.db.execute("INSERT OR REPLACE INTO statements(rowid,statement_id,dispatch_id,seq,kind,"
                         "actual_cost,action_outcome,created_at) VALUES (?,?,'d',?,'amendment',2,'failed','t')",
                         (rid,identity,seq))
        m.db.rollback()
    amended = m.amend_usage("d",2,"succeeded")
    m.close()
    m = opened()
    assert [r[0] for r in m.db.execute("SELECT statement_id FROM statements ORDER BY seq")] == [final,amended]
    assert [n[2] for n in m.evidence_notices()] == [amended]
    m.close()


def ledger(pin=PIN):
    db = sqlite3.connect(":memory:", isolation_level=None)
    db.row_factory = sqlite3.Row
    db.executescript("""
    CREATE TABLE metered_requests(account_id TEXT DEFAULT 'acct', request_id TEXT, service_id TEXT,
       dispatch_id TEXT UNIQUE, state TEXT DEFAULT 'dispatching', auth_finalized INTEGER DEFAULT 0,
       quote_id TEXT DEFAULT 'q', request_ref TEXT DEFAULT 'req', asset_code TEXT DEFAULT 'USD',
       max_amount INTEGER DEFAULT 10, beneficiary_account_id TEXT DEFAULT 'vendor',
       dispatched_to TEXT, dispatcher_settled INTEGER DEFAULT 1, predispatch_settled INTEGER DEFAULT 0,
       charged_amount INTEGER DEFAULT 2, settlement_basis TEXT DEFAULT 'evidence',
       capture_operation_id TEXT DEFAULT 'capture', void_operation_id TEXT, updated_at TEXT,
       reservation_id TEXT DEFAULT 'reserve', admission_key TEXT DEFAULT '', PRIMARY KEY(account_id,request_id));
    CREATE TABLE metered_history_marks(service_id,mark);
    CREATE TABLE metered_unattributed_dispatches(service_id);
    CREATE TABLE metered_review_blocks(service_id,owner_id,account_id,request_id);
    CREATE INDEX blocks ON metered_review_blocks(service_id,owner_id);
    """)
    for sql in METERED_TURN_STATEMENTS:
        db.execute(sql)
    return NS(db=db, read_only=False, gateway_ledger_pin=lambda: pin)


def service(sid):
    return NS(service_id=sid, db=object(), store_id=sid, recovery_owner=lambda:sid,
              binds_dispatch=lambda d:True)


def register(store,*services,prod=False):
    return BalanceMetered(store,config(prod),services={s.service_id:s for s in services},
                          authority=object(),process_uid=19001)


def add(store, sid="svc", key="k", state="settled"):
    store.db.execute("INSERT INTO metered_requests(request_id,service_id,dispatch_id,state,dispatched_to)"
                     " VALUES(?,?,?,?,?)",(key,sid,key,state,sid))
    store.db.execute("INSERT INTO metered_dispatch_owners VALUES ('acct',?,?,?,'t')",(key,key,sid))


@pytest.mark.parametrize("how",["ok","wrong","missing","prod","prod-direct"])
def test_full_registration(tmp_path,how):
    a = gateway(tmp_path/"gw",OpenRouterFixtureTransport({"m":("1","1")}))
    store = ledger("2"*32+":1:1" if how=="wrong" else PIN)
    forward = NS(service_id=a.service_id, bound_source=a, recovery_owner=a.recovery_owner,
                 dispatch=a.dispatch,status=a.status,binds_dispatch=a.binds_dispatch,
                 executes_dispatch=a.executes_dispatch,balance_pin=a.balance_pin)
    if how != "missing":
        forward.admission_key = a.admission_key
    if how == "ok":
        m = register(store,forward)
        assert m._registered(store.db,"fixture") is forward
    else:
        with pytest.raises(ConfigError):
            register(store,a if how=="prod-direct" else forward,prod=how.startswith("prod"))
        assert not store.db.execute("SELECT * FROM metered_service_owners").fetchall()
    a.close()


@pytest.mark.parametrize("bad,different", [
    ("false", False), ("false", True), ("read", False), ("read", True), ("write", True)])
def test_review_rechecks_after_status(bad,different):
    s, st = service("svc"), ledger()
    m = register(st,s)
    add(st)
    m._bound_dispatch = lambda r: (dict(dispatch_id="k"),"digest")
    incidents = []
    m._answer_incident_in = lambda *a: incidents.append(a[2])
    s.broken = True
    async def status(d):
        assert not st.db.in_transaction
        await asyncio.sleep(0)
        def check(d):
            if not s.broken:
                return True
            if bad == "read":
                raise sqlite3.OperationalError()
            return bad == "write" and not st.db.in_transaction
        s.binds_dispatch = check
        return dict(dispatch_id="k",dispatch_digest="digest",outcome="running")
    s.status = status
    m._review_finding = lambda *a: ("conflicting_evidence" if different else None,None)
    assert asyncio.run(m.review_evidence("k"))["unavailable"] == 1
    assert not incidents
    s.broken = False
    assert asyncio.run(m.review_evidence("k"))["flagged" if different else "consistent"] == 1
    assert len(incidents) == int(different)
    assert m._row("acct","k")["charged_amount"] == 2


def test_recheck_settlement_after_auth():
    s, st = service("svc"), ledger()
    m = register(st,s)
    add(st)
    effects = set()
    async def settle(name,row,**kw):
        assert name == "metered_settle" and not st.db.in_transaction
        await asyncio.sleep(0)
        effects.add(kw["operation_id"])
        s.db = None
        return dict(outcome="settled",charged_amount=2,operation_id=kw["operation_id"],reservation_id="reserve")
    original = s.db
    m._ask = settle
    assert not asyncio.run(m._finalize(m._row("acct","k")))
    assert not m._row("acct","k")["auth_finalized"]
    s.db = original
    async def again(name,row,**kw):
        assert kw["operation_id"] in effects
        return dict(outcome="settled",charged_amount=2,operation_id=kw["operation_id"],reservation_id="reserve")
    m._ask = again
    assert asyncio.run(m._finalize(m._row("acct","k")))
    assert m._row("acct","k")["auth_finalized"] and effects == {"capture"}


def test_unsent_provenance():
    st = ledger()
    m = register(st,service("svc"))
    st.db.execute("INSERT INTO metered_requests(request_id,service_id,dispatch_id,state,"
                  "predispatch_settled,dispatcher_settled,charged_amount,settlement_basis,dispatched_to)"
                  " VALUES('k','svc','k','settled',1,0,0,'not_dispatched','other')")
    assert asyncio.run(m.review_evidence("k"))["blocked"] == 1
    st.db.execute("UPDATE metered_requests SET dispatched_to=NULL")
    with pytest.raises(RpcError) as err:
        asyncio.run(m.review_evidence("k"))
    assert err.value.code == "not_found"


@pytest.mark.parametrize("mode", ["first","second","always","mismatch"])
def test_poll_progress(mode):
    st, s = ledger(),service("svc")
    m = register(st,s)
    add(st,state="dispatching")
    m._pending_overrun_in = lambda *args: None
    m._bound_dispatch = lambda r: (dict(dispatch_id="k"),"digest")
    s.status = AsyncMock(return_value={})
    calls = []
    def bind(d):
        calls.append(d)
        if mode == "mismatch":
            return False
        if mode == "always" or len(calls)%2 == int(mode=="first"):
            raise sqlite3.OperationalError("temporary")
        return True
    s.binds_dispatch = bind
    def apply(*args):
        st.db.execute("UPDATE metered_requests SET state='settled',auth_finalized=1")
        return True
    m._apply = apply
    async def drive(a,k,**kwargs):
        await m._poll(m._row(a,k))
        return m._row(a,k)
    m._drive = drive
    for _ in range(4):
        asyncio.run(m.reconcile(limit=1))
    ok = mode in ("first","second")
    assert s.status.await_count == int(ok)
    assert m._row("acct","k")["state"] == ("settled" if ok else "dispatching")
    if mode == "mismatch":
        assert len(calls) == 4


def test_isolated_unavailable_gateway(tmp_path):
    a = gateway(tmp_path/"gw",OpenRouterFixtureTransport({"m":("1","1")}))
    st, s = ledger(),service("healthy")
    for i in range(2):
        m = register(st,a,s)
        if not i:
            add(st,"fixture","pending","dispatching")
        add(st,"healthy","ok"+str(i),"dispatching")
        db, a.db = a.db, None
        seen = []
        async def drive(account,key,**kwargs):
            seen.append(key)
            st.db.execute("UPDATE metered_requests SET state='settled',auth_finalized=1 WHERE request_id=?",(key,))
            return m._row(account,key)
        m._drive = drive
        for _ in range(3):
            asyncio.run(m.reconcile(limit=1))
        assert seen == ["ok"+str(i)]
        assert m._row("acct","pending")["state"] == "dispatching"
        a.db = db
    a.close()


@pytest.mark.parametrize("limit",[1,4])
def test_turn_bound(limit):
    st, a, b = ledger(), service("a"), service("b")
    m = register(st,a,b)
    probes = []
    for s in [a,b]:
        for i in range(24):
            add(st,s.service_id,s.service_id+str(i),"dispatching")
        s.binds_dispatch = lambda d: probes.append(d["service_id"]) or False
    for _ in range(2):
        probes.clear()
        assert asyncio.run(m.reconcile(limit=limit))["examined"] == 0
        assert all(0 < probes.count(k) <= 4*limit for k in ("a","b"))
    a.binds_dispatch = b.binds_dispatch = lambda d: True
    seen = []
    async def drive(account,key,**kwargs):
        seen.append(key[0])
        return m._row(account,key)
    m._drive = drive
    for _ in range(4):
        assert asyncio.run(m.reconcile(limit=limit))["examined"] <= limit
    assert set(seen) == {"a","b"}


def test_registration_work():
    st,s = ledger(),service("svc")
    register(st,s)
    sizes = []
    for n in (10,500):
        for i in range(n):
            for state in ("settled","dispatching"):
                add(st,"svc",f"{n}-{i}-{state}",state)
        st.db.execute("UPDATE metered_requests SET auth_finalized=1 WHERE state='settled'")
        steps = []
        st.db.set_progress_handler(lambda: steps.append(1) and 0,1)
        try:
            register(st,s)
        finally:
            st.db.set_progress_handler(None,0)
        sizes.append(len(steps))
    print("registration SQLite instructions",sizes)
    assert sizes[1]-sizes[0] < 490


@pytest.mark.parametrize("fault", ["legacy", "cost", "id", "live"])
def test_restart_refuses_unverified_terms(tmp_path, fault):
    path = tmp_path / "gateway.db"
    t = OpenRouterFixtureTransport({"m": ("1", "1")})
    t.faults["post"] = ["lost_after_id"]
    a = gateway(path, t)
    seed(a)
    if fault == "legacy":
        a.provider.send_scale = None
    asyncio.run(a._send_once("key"))
    a.close()
    r = gateway(path, t, version="v2", scale=10)
    if fault == "cost":
        t._generations[t.executions[0]]["total_cost"] = 3
    elif fault == "id":
        t._generations[t.executions[0]]["id"] = "other-generation"
    elif fault == "live":
        r.provider = NS(provider_id="offline", idempotency_scope="one",
                        retrieve=AsyncMock(), retrieve_generation=AsyncMock(),
                        generation_of=r.generation_of, synthetic=False)
    for _ in range(2):
        asyncio.run(r.recover("key"))
    if fault == "live":
        r.provider.retrieve.assert_not_called()
        r.provider.retrieve_generation.assert_not_called()
    assert not r.evidence("key")
    assert r._row("key")["state"] == "sending"
    assert r._outstanding_scope_in(r.db) is not None
    assert len(t.executions) == 1
    r.close()


@pytest.mark.parametrize("order", [("m", "n"), ("n", "m")])
def test_pending_catalog_cannot_be_bypassed_with_new_quote_id(tmp_path, order):
    from services.gateway_service.inference import InferenceGateway
    from services.balance_service.metered import MeteredServicePort
    from services.balance_service.metered_schema import UNSENT_SQL
    path = tmp_path / "gw"
    t = OpenRouterFixtureTransport({m: ("1", "1") for m in order})
    first = gateway(path, t, models=order)
    seed(first)
    digest = first.db.execute("SELECT catalog_digest FROM inference_quote_catalog "
                              "WHERE quote_id='quote-m-v1'").fetchone()[0]
    first.close()
    st = ledger()
    st.db.execute("CREATE INDEX ix_metered_unsent_terms ON metered_requests(service_id,admission_key) "
                  f"WHERE {UNSENT_SQL} AND admission_key <> ''")
    st.db.execute("INSERT INTO metered_requests(account_id,request_id,request_ref,dispatch_id,"
                  "service_id,state,quote_id,admission_key) VALUES "
                  "('account','key','ref-key','key','fixture','held','quote-m-v1',?)", (digest,))
    a = gateway(path, t, suffix="-other")
    port = MeteredServicePort(register(st, a), a)
    with pytest.raises(ConfigError, match="catalog"):
        InferenceGateway._check_pending(port, a, startup=True)
    assert not t.executions
    a.close()


@pytest.mark.parametrize("limit", [1, 4])
def test_empty_frozen_round_yields_before_new_work(limit):
    st, a, b = ledger(), service("a"), service("b")
    m = register(st, a, b)
    for key in ("b1", "b2", "a3", "a4"):
        add(st, key[0], key, "dispatching")
    st.db.execute("INSERT INTO metered_recovery_progress VALUES (?,1,1,2,'t')",
                  (m._queue(a, durable=True),))
    seen = []

    async def drive(account, key, **kwargs):
        seen.append(key[0])
        return m._row(account, key)

    m._drive = drive
    assert asyncio.run(m.reconcile(limit=limit))["examined"] <= limit
    assert seen[0] == "b"
    if limit == 1:
        assert asyncio.run(m.reconcile(limit=1))["examined"] <= 1
    assert "a" in seen
