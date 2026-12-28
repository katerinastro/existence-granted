"""Offline regression checks for settlement replies and recovery."""
import sqlite3

import pytest

import test_balance_metered as m
from test_balance_metered import world as synthetic
import test_balance_purchases as p
import test_balance_transfers as t
import test_gateway_inference as g
from test_balance_purchases import world as purchases
from test_balance_transfers import world as transfers
from test_gateway_inference import world


receipt_faults = pytest.mark.parametrize(
    "fault", ["missing-op", "wrong-op", "missing-id", "wrong-id", "list", "dict"]
)


@receipt_faults
async def test_transfer_ack(transfers, monkeypatch, fault):
    await check_receipt(transfers, monkeypatch, "transfer", fault)


@receipt_faults
@pytest.mark.parametrize("flow", ["purchase", "release"])
async def test_purchase_ack(purchases, monkeypatch, flow, fault):
    await check_receipt(purchases, monkeypatch, flow, fault)


@receipt_faults
async def test_metered_ack(world, monkeypatch, fault):
    await check_receipt(world, monkeypatch, "metered", fault)


async def check_receipt(w, monkeypatch, flow, fault):
    if flow == "transfer":
        api, method, verb = w.transfers, "transfer_call", "transfer_complete"
    elif flow == "metered":
        api, method, verb = w.metered, "metered_call", "metered_settle"
    else:
        api, method = w.purchases, "purchase_call"
        verb = "purchase_release" if flow == "release" else "purchase_complete"
    send = getattr(api.authority, method)
    calls = []

    async def damaged(action, **kw):
        answer = await send(action, **kw)
        if action != verb:
            return answer
        calls.append(kw["operation_id"])
        answer = dict(answer)
        if fault in ("list", "dict"):
            answer["outcome"] = [] if fault == "list" else {}
        else:
            field = "operation_id" if fault.endswith("-op") else "reservation_id"
            if fault.startswith("missing"):
                del answer[field]
            else:
                answer[field] = "other"
        return answer

    rid = "t-1" if flow == "transfer" else "p-1"
    with monkeypatch.context() as mp:
        mp.setattr(api.authority, method, damaged)
        if flow == "transfer":
            await t.submit(w, w.alice, rid, t.UNIT)
        elif flow == "metered":
            await g.infer(w, w.alice, rid)
        elif flow == "release":
            await p.buy(w, w.alice, rid, ref="q-empty")
        else:
            await p.buy(w, w.alice, rid)
        assert calls and not api._row(w.alice.account_id, rid)["auth_finalized"]
        assert (await api.reconcile())["unresolved"] >= 1
        assert len(calls) >= 2 and len(set(calls)) == 1
        assert not api._row(w.alice.account_id, rid)["auth_finalized"]
    ops = w.store.db.execute("SELECT COUNT(*) FROM operations").fetchone()[0]
    await api.reconcile()
    assert api._row(w.alice.account_id, rid)["auth_finalized"]
    assert w.store.db.execute("SELECT COUNT(*) FROM operations").fetchone()[0] == ops


@pytest.mark.parametrize("when", ["before", "during"])
@pytest.mark.parametrize("failure", ["false", "down"])
async def test_direct_finalize(world, monkeypatch, when, failure):
    w = world
    w.balance_auth.faults["metered_settle"] = ["down"]
    await g.infer(w, w.alice, "a")
    assert not g.balance_row(w, w.alice, "a")["auth_finalized"]
    calls = []
    send = w.balance_auth.metered_call

    def refuse(d):
        if failure == "down":
            raise sqlite3.OperationalError("temporary")
        return False

    with monkeypatch.context() as mp:
        async def change(verb, **kw):
            calls.append(verb)
            result = await send(verb, **kw)
            if when == "during":
                mp.setattr(w.adapter, "binds_dispatch", refuse)
            return result
        mp.setattr(w.balance_auth, "metered_call", change)
        if when == "before":
            mp.setattr(w.adapter, "binds_dispatch", refuse)
        row = await w.metered._drive(w.alice.account_id, "a")
        assert calls == ([] if when == "before" else ["metered_settle"])
        assert not row["auth_finalized"]
    assert (await w.metered._drive(w.alice.account_id, "a"))["auth_finalized"]
    assert g.ops(w, "capture") == len(w.provider.executions) == 1


@pytest.mark.parametrize("fault", ["temporary", "absent", "changed"])
async def test_execution_accessor(world, fault):
    w = world
    await g._interrupt(w, w.alice, "ready", "held", w.gateway)

    class Forward:
        bound_source = w.adapter
        count = 0
        active = False

        def __getattr__(self, key):
            return getattr(self.bound_source, key)

        @property
        def executes_dispatch(self):
            if self.active:
                self.count += 1
                if self.count % 2 == 0:
                    if fault == "temporary":
                        raise sqlite3.OperationalError("temporary")
                    if fault == "absent":
                        return None
                    return lambda d: True
            return self.bound_source.executes_dispatch

    f = Forward()
    m = g.BalanceMetered(w.store, w.cfg, authority=w.balance_auth, services={g.SVC: f})
    f.active = True
    if fault != "temporary":
        # No successful execution check may be inferred from a missing hook.
        original = w.adapter.executes_dispatch
        w.adapter.executes_dispatch = lambda d: False
    for _ in range(10):
        await m.reconcile(limit=1)
    assert f.count >= 2
    if fault != "temporary":
        assert g.balance_row(w, w.alice, "ready")["state"] == "held"
        assert not w.provider.executions
        w.adapter.executes_dispatch = original
        f.active = False
        await m.reconcile(limit=1)
    assert g.balance_row(w, w.alice, "ready")["auth_finalized"]
    assert len(w.provider.executions) == g.ops(w, "capture") == 1


async def test_optional_hook_unreadable_at_registration(synthetic):
    w = synthetic

    class Forward(m.GatedService):
        def binds_dispatch(self, dispatch):
            return True

        def __getattr__(self, name):
            if name == "executes_dispatch":
                raise sqlite3.OperationalError("temporary")
            raise AttributeError(name)

    with pytest.raises(m.ConfigError, match="cannot determine metering service capabilities"):
        m.BalanceMetered(w.store, w.cfg, authority=w.authority,
                         services={m.SVC: Forward(w.service)})


async def test_bad_reply_does_not_interrupt_other_work(world, monkeypatch):
    w = world
    w.balance_auth.faults["metered_settle"] = ["down", "down"]
    for rid in ("a", "b"):
        await g.infer(w, w.alice, rid)
        assert not g.balance_row(w, w.alice, rid)["auth_finalized"]
    send = w.balance_auth.metered_call
    affected = []

    async def damaged(verb, **kw):
        answer = await send(verb, **kw)
        if verb == "metered_settle":
            if not affected:
                affected.append(kw["operation_id"])
            if kw["operation_id"] == affected[0]:
                return dict(answer, outcome=[])
        return answer

    with monkeypatch.context() as mp:
        mp.setattr(w.balance_auth, "metered_call", damaged)
        await w.metered.reconcile(limit=10)
        assert affected
        assert sum(g.balance_row(w, w.alice, r)["auth_finalized"] for r in ("a", "b")) == 1
    await w.metered.reconcile()
    assert all(g.balance_row(w, w.alice, r)["auth_finalized"] for r in ("a", "b"))
    assert g.ops(w, "capture") == len(w.provider.executions) == 2
