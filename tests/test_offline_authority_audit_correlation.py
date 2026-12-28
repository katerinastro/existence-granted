"""Offline diagnostic invariants. No live clients."""
import pytest
import test_balance_transfers as t
import test_balance_purchases as p
import test_balance_metered as m
from test_balance_transfers import world as tr
from test_balance_purchases import world as pu
from test_balance_metered import world as me

matrix = pytest.mark.parametrize('step,fault',
    [(s,f) for s in ('reserve','claim','cancel') for f in ('missing','mapping','array','other','unavailable','unknown')])

@matrix
async def test_transfer(tr,monkeypatch,step,fault):
    await check(tr,t,'transfer',tr.transfers,monkeypatch,step,fault)

@matrix
async def test_purchase(pu,monkeypatch,step,fault):
    await check(pu,p,'purchase',pu.purchases,monkeypatch,step,fault)

@matrix
async def test_metered(me,monkeypatch,step,fault):
    await check(me,m,'metered',me.metered,monkeypatch,step,fault)

async def submit(w,mod,rid):
    if mod is t:
        return await t.submit(w,w.alice,rid,t.UNIT)
    return await (p.buy if mod is p else m.run)(w,w.alice,rid)

async def check(w,mod,flow,api,monkeypatch,step,fault):
    rid='case-1'
    def row():
        return api._row(w.alice.account_id,rid)
    method=flow+'_call'
    send=getattr(w.authority,method)
    hits=[]
    async def altered(verb,**kwargs):
        result=await send(verb,**kwargs)
        if verb!=flow+'_'+step:
            return result
        hits.append(verb)
        reply=dict(result)
        if fault=='missing':
            del reply['reservation_id']
        elif fault=='other':
            ident=reply['reservation_id']
            reply['reservation_id']=ident[:-1]+('a' if ident[-1]!='a' else 'b')
        elif fault=='unavailable':
            return None
        else:
            reply['outcome']={'mapping':{'bad':1},'array':[1],'unknown':'unknown'}[fault]
        return reply
    if step=='cancel':
        w.authority.faults[flow+'_claim']=['down']
        await submit(w,mod,rid)
        assert row()['state']=='held'
    with monkeypatch.context() as mp:
        mp.setattr(w.authority,method,altered)
        if step!='cancel':
            await submit(w,mod,rid)
        elif mod is t:
            await t.cancel(w,w.alice,rid)
        else:
            await mod.verb(w,flow+'_cancel',w.alice,rid)
        assert hits
        during=row()['state']
    for _ in range(3):
        await api.reconcile()
    print('OBS',flow,step,fault,during,row()['state'])
    assert row()['state'] in (('cancelled',) if step=='cancel' else ('settled','completed'))
    assert during=={'reserve':'reserving','claim':'held','cancel':'cancelling'}[step]
    if step!='cancel':
        assert row()['auth_finalized']
    assert w.store.verify()['ok']


async def test_old_response_transfer(tr,monkeypatch):
    await replay(tr,t,'transfer',tr.transfers,monkeypatch)

async def test_old_response_purchase(pu,monkeypatch):
    await replay(pu,p,'purchase',pu.purchases,monkeypatch)

async def test_old_response_metered(me,monkeypatch):
    await replay(me,m,'metered',me.metered,monkeypatch)

async def replay(w,mod,flow,api,monkeypatch):
    method=flow+'_call'
    send=getattr(w.authority,method)
    original=[]
    async def delayed(verb,**kwargs):
        result=await send(verb,**kwargs)
        if verb==flow+'_reserve':
            original.append(dict(result))
            return None if len(original)==1 else original[0]
        return result
    with monkeypatch.context() as mp:
        mp.setattr(w.authority,method,delayed)
        await submit(w,mod,'old')
        await submit(w,mod,'new')
    assert [r['outcome'] for r in original]==['reserved','reserved']
    assert original[0]['reservation_id']!=original[1]['reservation_id']
    for _ in range(10):
        await api.reconcile()
    for rid in ('old','new'):
        row=api._row(w.alice.account_id,rid)
        auth=mod.auth_row(w,w.alice,rid)
        h=w.store.db.execute('SELECT status FROM holds WHERE hold_id=?',(row['hold_id'],)).fetchone()
        print('REPLAY',flow,rid,row['state'],auth['state'],row['reservation_id']==auth['reservation_id'],h[0] if h else '-')
    assert all(api._row(w.alice.account_id,r)['auth_finalized'] for r in ('old','new'))

@pytest.mark.parametrize("reply",[b'wrong-flag',b'[]\n',b'null\n',b'{"ok":true,"result":[]}\n',b'{"ok":false,"error":"unavailable"}\n'])
async def test_outer_transfer(tr,monkeypatch,reply):
    await outer(tr,t,'transfer',tr.transfers,monkeypatch,reply)

@pytest.mark.parametrize("reply",[b'wrong-flag',b'[]\n',b'null\n',b'{"ok":true,"result":[]}\n',b'{"ok":false,"error":"unavailable"}\n'])
async def test_outer_purchase(pu,monkeypatch,reply):
    await outer(pu,p,'purchase',pu.purchases,monkeypatch,reply)

@pytest.mark.parametrize("reply",[b'wrong-flag',b'[]\n',b'null\n',b'{"ok":true,"result":[]}\n',b'{"ok":false,"error":"unavailable"}\n'])
async def test_outer_metered(me,monkeypatch,reply):
    await outer(me,m,'metered',me.metered,monkeypatch,reply)

async def outer(w,mod,flow,api,monkeypatch,reply):
    import asyncio
    from common.sockrpc import RpcClient
    from unittest.mock import AsyncMock,Mock
    w.authority.faults[flow+'_claim']=['down','down']
    for rid in ['case-a','case-b']:
        await submit(w,mod,rid)
        assert api._row(w.alice.account_id,rid)['state']=='held'
    method=flow+'_call'
    send=getattr(w.authority,method)
    bad=[]
    async def altered(verb,**kwargs):
        if verb==flow+'_claim':
            rid=kwargs['intent']['request_id']
            if not bad:
                bad.append(rid)
            if bad[0]==rid:
                if reply==b'wrong-flag':
                    import json
                    real=await send(verb,**kwargs)
                    reader.readline.return_value=json.dumps({'ok':'false','result':real}).encode()+b'\n'
                return await RpcClient('fake').call(verb,**kwargs)
        return await send(verb,**kwargs)
    reader=AsyncMock()
    reader.readline.return_value=reply
    writer=Mock()
    writer.drain=AsyncMock()
    writer.wait_closed=AsyncMock()
    with monkeypatch.context() as mp:
        mp.setattr(asyncio,'open_unix_connection',AsyncMock(return_value=(reader,writer)))
        mp.setattr(w.authority,method,altered)
        try:
            await api.reconcile(limit=10)
        finally:
            print("PAIR",flow,reply.decode().strip(),*(api._row(w.alice.account_id,r)['state'] for r in ['case-a','case-b']))
        assert bad
        assert sum(api._row(w.alice.account_id,r)['auth_finalized'] for r in ['case-a','case-b'])==1
    await api.reconcile(limit=10)
    assert all(api._row(w.alice.account_id,r)['auth_finalized'] for r in ['case-a','case-b'])
    assert w.store.verify()['ok']
