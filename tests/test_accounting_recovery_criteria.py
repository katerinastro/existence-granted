from contextlib import closing

import pytest

from test_gateway_inference import (
    world, QUOTE_2, _define_quote_2, open_gateway, make_provider,
    _unresolved_send, _interrupt, restart, balance_row, ops,
)


@pytest.mark.parametrize("restart_between_passes", [False, True])
async def test_delayed_evidence_for_earlier_request_makes_progress(world, restart_between_passes):
    _define_quote_2(world)
    other_provider = make_provider(model_id=QUOTE_2.model_id, price_version=QUOTE_2.price_version)
    second, _, gateway = open_gateway(world, world.gw_path, QUOTE_2, other_provider)
    try:
        key = await _unresolved_send(world, world.alice, "r-1")
        await _interrupt(world, world.bob, "r-2", "reserving", gateway, model=QUOTE_2.model_id)
    finally:
        second.close()
    foreign = tuple(balance_row(world, world.bob, "r-2"))
    restart(world)
    # Force the first scan to deal with the earlier request before usage arrives.
    # An unavailable retrieval leaves it pending for a later round.
    world.provider.faults["retrieve"] = ["down"] * 20
    first = await world.metered.reconcile(limit=1)
    assert first["examined"] == 1
    assert balance_row(world, world.alice, "r-1")["state"] == "dispatching"
    if restart_between_passes:
        restart(world)
    await world.metered.reconcile(limit=1)
    assert world.provider.emit_pending() == 1
    for _ in range(8):
        if restart_between_passes:
            restart(world)
        await world.metered.reconcile(limit=1)
    assert tuple(balance_row(world, world.bob, "r-2")) == foreign
    assert world.provider.executions == [key] and other_provider.executions == []
    assert balance_row(world, world.alice, "r-1")["state"] == "settled"
    assert ops(world, "capture") == 1


def _forward(source, initial_reads):
    class ForwardingGateway:
        requires_ledger_pin = True

        def __init__(self):
            self.reads = initial_reads
            self.unavailable_reads = 0

        @property
        def bound_source(self):
            self.reads += 1
            if self.reads % 2:
                self.unavailable_reads += 1
                return None
            return source

        def __getattr__(self, name):
            target = self.bound_source
            if target is None:
                raise AttributeError(name)
            return getattr(target, name)

    return ForwardingGateway()


@pytest.mark.parametrize("initial_reads", [0, 1])
async def test_equivalent_gateway_restart_preserves_progress_for_both_services(world, tmp_path, initial_reads):
    import test_gateway_inference as g

    quote = await g.serve_service(world, g.OTHER_SVC, "healthy-quote", world.alice)
    provider = g.make_provider()
    healthy, _, gateway = g.open_gateway(world, tmp_path / "healthy.db", quote, provider)
    try:
        await g._interrupt(world, world.alice, "forwarded", "held", world.gateway)
        await g._interrupt(world, world.alice, "healthy", "held", gateway)
        forwarded = _forward(world.adapter, initial_reads)
        errors = []
        for _ in range(12):
            with closing(g.BalanceStore(world.db_path)) as store:
                try:
                    meter = g.BalanceMetered(store, world.cfg, authority=world.balance_auth,
                                             services={g.SVC: forwarded, g.OTHER_SVC: healthy})
                except (AttributeError, g.ConfigError) as error:
                    errors.append(str(error))
                    continue
                await meter.reconcile(limit=1)

        assert forwarded.unavailable_reads
        states = {rid: balance_row(world, world.alice, rid)["state"]
                  for rid in ("forwarded", "healthy")}
        assert states == {"forwarded": "settled", "healthy": "settled"}, (states, errors)
        assert len(world.provider.executions) == len(provider.executions) == 1
        assert ops(world, "capture") == 2
    finally:
        healthy.close()
