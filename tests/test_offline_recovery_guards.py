"""Extra safeguards for the five remaining offline recovery cases."""
import sqlite3
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from services.gateway_service import inference
import test_offline_provider_recovery as r
import test_gateway_openrouter as o
from test_gateway_openrouter import world


async def test_transient_reads_share_scan_budget():
    store, service = r.ledger(), r.service("a")
    meter = r.register(store, service)
    for i in range(8):
        r.add(store, "a", str(i), "dispatching")
    probes = []
    def unavailable(d):
        probes.append(d["dispatch_id"])
        raise sqlite3.OperationalError("temporary")
    service.binds_dispatch = unavailable
    for _ in range(4):
        before = len(probes)
        assert (await meter.reconcile(limit=1))["examined"] == 0
        assert 0 < len(probes) - before <= 4
    assert len(set(probes)) == 8


async def test_incomplete_forwarded_gateway_isolated(tmp_path):
    a = r.gateway(tmp_path/"gw", r.OpenRouterFixtureTransport({"m": ("1", "1")}))
    proxy = SimpleNamespace(service_id=a.service_id, bound_source=a, recovery_owner=a.recovery_owner,
                            dispatch=a.dispatch, status=a.status, binds_dispatch=a.binds_dispatch,
                            executes_dispatch=a.executes_dispatch, balance_pin=a.balance_pin,
                            admission_key=a.admission_key)
    store, healthy = r.ledger(), r.service("healthy")
    meter = r.register(store, proxy, healthy)
    r.add(store, "fixture", "pending", "dispatching")
    r.add(store, "healthy", "ok", "dispatching")
    seen = []
    async def drive(account, key, **kwargs):
        seen.append(key)
        return meter._row(account, key)
    meter._drive = drive
    db = a.db
    try:
        del a.db
        await meter.reconcile(limit=1)
        assert seen == ["ok"]
        a.db = db
        a.provider = SimpleNamespace(synthetic=True, provider_id="offline")
        await meter.reconcile(limit=1)
        assert seen == ["ok", "ok"]
    finally:
        a.db = db
        a.close()


async def test_cached_text_bound_and_not_reexecuted(tmp_path, monkeypatch):
    t = r.OpenRouterFixtureTransport({"m": ("1","1")})
    a = r.gateway(tmp_path/"g", t)
    try:
        r.seed(a)
        with monkeypatch.context() as mp:
            mp.setattr(a, "_apply_response", lambda *args: None)
            await a._send_once("key")
        key = a.generation_of("key")
        assert a.provider.cached_response("key", "gen-other") is None
        text = a.provider.cached_response("key", key)["output"]
        assert text
        for _ in range(3):
            await a.recover("key")
        assert [x[0] for x in a.db.execute("SELECT output FROM inference_results")] == [text]
        assert t.executions == [key] and not t.lookups
        assert len(a.evidence("key")) == 1
    finally:
        a.close()


@pytest.mark.parametrize("shared", [True, False])
async def test_failed_setup_allows_corrected_initialization(world, tmp_path, monkeypatch, shared):
    path = tmp_path / "fresh.db"
    provider = o.make_provider(world.transport)
    def create(p):
        return r.InferenceAdapter(path, world.cfg, quote=o.QUOTE_A, catalog=(o.QUOTE_B,),
                                  provider=p, authority=world.gateway_auth,
                                  trusted_sources=frozenset({o.SOURCE}))
    if shared:
        with pytest.raises(r.ConfigError, match="recorder"):
            create(world.provider)
        assert world.provider._record == world.adapter.record_generation
    else:
        original = inference.transaction
        @contextmanager
        def fail(conn):
            with original(conn) as active:
                yield active
                raise sqlite3.OperationalError("commit interrupted")
        with monkeypatch.context() as mp:
            mp.setattr(inference, "transaction", fail)
            with pytest.raises(sqlite3.OperationalError, match="commit interrupted"):
                create(provider)
    adapter = create(provider)
    assert provider._record == adapter.record_generation
    adapter.close()
