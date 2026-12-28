"""Offline adapter checks. No transport outside the test."""
import asyncio
from types import SimpleNamespace
import pytest
from common.sockrpc import RpcError
from services.gateway_service.openrouter import OpenRouterCompatibleProvider, OpenRouterModel

REQ = dict(model="m", input="hello", max_output_tokens=2)


def reply():
    return dict(id="gen-a", model="m", object="chat.completion",
                choices=[dict(index=0, finish_reason="stop", message=dict(role="assistant", content="ok"))],
                usage=dict(prompt_tokens=1, completion_tokens=1, total_tokens=2, cost="2"))


def setup_provider():
    transport = SimpleNamespace(offline_fixture=True)
    p = OpenRouterCompatibleProvider(provider_id="fx", models={"m": OpenRouterModel("v", "1", "1", 1)},
                                     telemetry_source="fx", idempotency_scope="offline", transport=transport)
    sent = []
    p.telemetry_sink = lambda record: sent.append(record) or {"status": "accepted"}
    return p, sent


@pytest.mark.parametrize("bad", ["count", "role", "content", "finish", "model", "total",
                                 "null_total", "usage", "tokens", "error_content"])
def test_bad_reply(bad):
    p, sent = setup_provider()
    r = reply()
    c = r["choices"][0]
    if bad == "count":
        r["choices"] *= 2
    elif bad == "role":
        c["message"]["role"] = "user"
    elif bad == "content":
        c["message"]["content"] = {}
    elif bad == "finish":
        c["finish_reason"] = "unsupported"
    elif bad == "model":
        r["model"] = "other"
    elif bad == "total":
        r["usage"]["total_tokens"] = 2.0
    elif bad == "null_total":
        r["usage"]["total_tokens"] = None
    elif bad == "usage":
        r["usage"] = []
    elif bad == "tokens":
        r["usage"]["prompt_tokens"] = True
    else:
        c.update(finish_reason="error", message=dict(role="assistant", content=[]))
    with pytest.raises(RpcError):
        p._accept_reply("k", "m", r)
    assert not sent and not p.pending_telemetry and p.generation_of("k") == "gen-a"


def test_verified_failure():
    p, sent = setup_provider()
    r = reply()
    r["choices"][0].update(finish_reason="error", message=dict(role="assistant", content=None))
    r["usage"].update(completion_tokens=0, total_tokens=1, cost="1")
    assert p._accept_reply("k", "m", r)["outcome"] == "failed"
    assert [(s["outcome"], s["cost"]) for s in sent] == [("failed", 1)]


@pytest.mark.parametrize("restart", [True, False])
def test_first_id_wins(restart):
    p, sent = setup_provider()
    saved = {}
    def attach(provider):
        provider.attach_generation_record(lambda k, g: saved.setdefault(k, g) == g, saved.get)
    attach(p)
    calls = []
    async def post(body, on_generation):
        calls.append(body)
        on_generation("gen-a")
        on_generation("gen-a")
        return dict(reply(), id="gen-b")
    p.transport.post_chat_completion = post
    with pytest.raises(RpcError):
        asyncio.run(p.complete("k", REQ))
    assert not sent and saved == {"k": "gen-a"}
    with pytest.raises(RpcError):
        asyncio.run(p.complete("k", REQ))
    assert len(calls) == 1
    if restart:
        p, sent = setup_provider()
        attach(p)
    with pytest.raises(RpcError):
        p._accept_reply("k", "m", dict(reply(), id="gen-b"))
    assert p.generation_of("k") == "gen-a" and not sent


def test_recorder_refusal():
    p, sent = setup_provider()
    p.attach_generation_record(lambda k, g: False, lambda k: None)
    with pytest.raises(RpcError):
        p._accept_reply("k", "m", reply())
    assert p.generation_of("k") is None and not sent


@pytest.mark.parametrize("bad", [[], {}, None, "foreign", "badfinish"])
def test_malformed_lookup(bad):
    p, sent = setup_provider()
    data = dict(model="m", tokens_prompt=1, tokens_completion=1, total_cost="2", finish_reason="stop")
    malformed = dict(data, model=bad)
    if bad is None:
        del malformed["model"]
    if bad == "badfinish":
        malformed = dict(data, finish_reason="invalid")
    answers = [malformed, data, data]
    async def lookup(gid):
        return {"data": dict(answers.pop(0), id=gid)}
    p.transport.get_generation = lookup
    p._capture("k", "gen-a")
    p._capture("other", "gen-b")
    assert asyncio.run(p.retrieve("k"))["state"] == "unknown"
    assert not sent
    for key in ("other", "k"):
        assert asyncio.run(p.retrieve(key))["state"] == "usage_only"
    assert [s["statement_ref"] for s in sent] == ["gen-b", "gen-a"]


@pytest.mark.parametrize("lookup", [True, False])
def test_replaced_transport(lookup):
    p, sent = setup_provider()
    calls = []
    async def spy(*args, **kwargs):
        calls.append(args)
        return reply()
    p.transport = SimpleNamespace(get_generation=spy, post_chat_completion=spy)
    p._capture("k", "gen-a")
    with pytest.raises(RpcError):
        asyncio.run(p.retrieve("k") if lookup else p.complete("new", REQ))
    assert not calls and not sent


@pytest.mark.parametrize("mode", ["ok", "error", "inexact_cost", "lost_after_id"])
def test_offline_fixture_end_to_end_provider(mode):
    from services.synthetic_service.openrouter_fixture import OpenRouterFixtureTransport
    transport = OpenRouterFixtureTransport({"m": ("1", "1")})
    p, sent = setup_provider()
    p.transport = transport
    if mode == "error":
        transport.finish = ["error"]
    else:
        transport.faults["post"] = [mode]
    if mode == "lost_after_id":
        with pytest.raises(RpcError):
            asyncio.run(p.complete("k", REQ))
        assert not sent
        assert asyncio.run(p.retrieve("k"))["state"] == "usage_only"
    else:
        result = asyncio.run(p.complete("k", REQ))
        assert result["outcome"] == ("failed" if mode == "error" else "succeeded")
    assert len(transport.executions) == 1
    assert [s["cost"] for s in sent] == ([] if mode == "inexact_cost" else
                                        [1] if mode == "error" else [3])
