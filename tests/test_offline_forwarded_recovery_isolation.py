"""Exercise the forwarded hooks together while another service recovers."""
import sqlite3

import pytest

import test_gateway_inference as g
from test_gateway_inference import world


@pytest.mark.parametrize("phase", [0, 1, "persistent"])
async def test_combined_forwarding_and_healthy_progress(world, phase, tmp_path):
    w = world
    quote = await g.serve_service(w, g.OTHER_SVC, "quote-other-svc", w.alice)
    provider = g.make_provider()
    other, _, gateway = g.open_gateway(w, tmp_path / "second.db", quote, provider)
    counts = dict.fromkeys(("admission_key", "binds_dispatch", "executes_dispatch"), 0)

    class Forward:
        bound_source = w.adapter
        active = False

        def __getattr__(self, name):
            if self.active and name in counts:
                counts[name] += 1
                if phase == "persistent" or counts[name] % 2 == phase:
                    raise sqlite3.OperationalError("temporary")
            return getattr(self.bound_source, name)

    try:
        forward = Forward()
        await g._interrupt(w, w.alice, "second", "held", gateway)
        meter = g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                                 services={g.SVC: forward, g.OTHER_SVC: other})
        first = g.InferenceGateway(w.cfg, metered=meter, adapter=forward,
                                   authority=w.gateway_auth)
        forward.active = phase != "persistent"
        await g._interrupt(w, w.alice, "first", "held", first)
        forward.active = True
        for _ in range(10):
            await meter.reconcile(limit=1)
        assert g.balance_row(w, w.alice, "second")["auth_finalized"]
        assert len(provider.executions) == 1
        if phase == "persistent":
            assert g.balance_row(w, w.alice, "first")["state"] == "held"
            assert not w.provider.executions
            forward.active = False
            await meter.reconcile()
        else:
            assert min(counts.values()) >= 2
        assert g.balance_row(w, w.alice, "first")["auth_finalized"]
        assert len(w.provider.executions) == 1
        assert g.ops(w, "capture") == 2
    finally:
        other.close()
