"""Universal Gateway: the OpenRouter-compatible integration (offline fixtures).

Exercises the actual integration (services/gateway_service/openrouter.py)
behind the EXISTING InferenceGateway, InferenceAdapter, InferenceQuote,
Balance metered settlement and recovery, and Auth: the OpenRouter chat
completions request and response shape, two approved models (slash
qualified) through one gateway and one integration, one account switching
model per invocation, concurrent requests keeping their own immutable
quotes, exact fixture cost conversion, generation-id capture and recovery
without resending, and unknown results that keep the hold.

Everything is offline and synthetic: an in-memory fixture transport,
invented model ids, prices, ids and funds. No network, key or paid call.
"""

from __future__ import annotations

import asyncio
import dataclasses
import math
from decimal import Decimal
from types import SimpleNamespace

import pytest

from common.config import BALANCE_METERED_CAPABILITY, ConfigError, Role
from common.sockrpc import RpcError
from services.auth_service.service import AuthService
from services.balance_service.metered import BalanceMetered, define_quote, list_incidents
from services.balance_service.store import BalanceStore
from services.gateway_service.inference import (
    InferenceAdapter,
    InferenceGateway,
    InferenceQuote,
    catalog_digest,
    normalize_request,
)
from services.gateway_service.openrouter import (
    OpenRouterCompatibleProvider,
    OpenRouterModel,
    chat_request,
    to_subunits,
)
from services.synthetic_service.openrouter_fixture import OpenRouterFixtureTransport
from test_gateway_inference import (
    ADMIN,
    ASSET,
    CORRECTOR,
    FUNDER,
    ORIGIN,
    PROMPT,
    DirectAuth,
    auth_row,
    bal,
    balance_row,
    binding,
    ctx,
    enabled,
    infer,
    infer_error,
    new_payer,
    ops,
    read_args,
    recorded,
)

SVC = "openrouter-fixture"
PROVIDER = "openrouter-fixture"
SOURCE = "openrouter-fixture-usage"
SCOPE = "openrouter-fixture-generations"
PRICE = "fixture-price-v1"
SCALE = 10**6                                     # subunits per fixture credit
MODEL_A = "fixture-vendor/text-small"
MODEL_B = "fixture-lab/text-large"
PRICES = {MODEL_A: ("0.000003", "0.000007"), MODEL_B: ("0.000005", "0.000011")}
REVENUE = "openrouter-revenue"

QUOTE_A = InferenceQuote(
    quote_id="quote-or-small-1", service_id=SVC, provider_id=PROVIDER, model_id=MODEL_A,
    max_input_tokens=64, max_output_tokens=16, price_version=PRICE,
    input_rate=3, output_rate=7, asset_code=ASSET, max_cost=400,        # >= 304
    beneficiary_account_id=REVENUE,
)
QUOTE_B = InferenceQuote(
    quote_id="quote-or-large-1", service_id=SVC, provider_id=PROVIDER, model_id=MODEL_B,
    max_input_tokens=64, max_output_tokens=32, price_version=PRICE,
    input_rate=5, output_rate=11, asset_code=ASSET, max_cost=700,       # >= 672
    beneficiary_account_id=REVENUE,
)
# PROMPT has 3 tokens; the fixture completes 4 tokens (capped by max_tokens).
COST_A = 3 * 3 + 4 * 7            # 37 subunits = 0.000037 credits
COST_B = 3 * 5 + 4 * 11           # 59 subunits = 0.000059 credits


def make_provider(transport, **overrides) -> OpenRouterCompatibleProvider:
    models = {m: OpenRouterModel(price_version=PRICE, prompt=p, completion=c, cost_scale=SCALE)
              for m, (p, c) in PRICES.items()}
    values = dict(provider_id=PROVIDER, models=models, telemetry_source=SOURCE,
                  idempotency_scope=SCOPE, transport=transport)
    values.update(overrides)
    return OpenRouterCompatibleProvider(**values)


def open_world(w) -> None:
    w.store = BalanceStore(w.db_path)
    w.balance_auth = DirectAuth(w.auth, ctx(w.cfg, Role.BALANCE))
    w.gateway_auth = DirectAuth(w.auth, ctx(w.cfg, Role.INFER))
    w.adapter = InferenceAdapter(
        w.gw_path, w.cfg, quote=QUOTE_A, catalog=(QUOTE_B,), provider=w.provider,
        authority=w.gateway_auth, trusted_sources=frozenset({SOURCE}))
    w.provider.telemetry_sink = w.adapter.ingest_usage
    w.metered = BalanceMetered(w.store, w.cfg, authority=w.balance_auth,
                               services={SVC: w.adapter})
    w.gateway = InferenceGateway(w.cfg, metered=w.metered, adapter=w.adapter,
                                 authority=w.gateway_auth)


def restart(w) -> None:
    """Our processes restart, including the in-process integration (its
    memory is lost; its configured scope is stable). The fixture endpoint
    does not restart."""
    w.store.close()
    w.adapter.close()
    w.auth.store.db.close()
    w.auth = AuthService(w.cfg)
    w.provider = make_provider(w.transport)
    open_world(w)


@pytest.fixture
async def world(config, tmp_path):
    ledger = BalanceStore(tmp_path / "balance" / "balance.db")
    try:
        cfg = enabled(config, balance_pin=ledger.provision_gateway_ledger(ADMIN))
    finally:
        ledger.close()
    transport = OpenRouterFixtureTransport(PRICES)
    w = SimpleNamespace(
        cfg=cfg, auth=AuthService(cfg), db_path=tmp_path / "balance" / "balance.db",
        gw_path=tmp_path / "gateway" / "inference.db", transport=transport,
        provider=make_provider(transport),
    )
    w.alice = await new_payer(w, "wallet-a")
    w.bob = await new_payer(w, "wallet-b")
    open_world(w)
    store = w.store
    store.define_asset(ADMIN, ASSET)
    for who in (w.alice, w.bob):
        store.open_account(ADMIN, who.wallet, asset_code=ASSET, owner_ref=who.account_id)
    store.open_account(ADMIN, REVENUE, asset_code=ASSET, owner_ref=SVC, kind="system")
    for q in (QUOTE_A, QUOTE_B):
        define_quote(store, ADMIN, q.quote_id, service_id=SVC, asset_code=ASSET,
                     max_cost=q.max_cost, beneficiary_account_id=REVENUE)
    store.issue(FUNDER, "fund-a", asset_code=ASSET, amount=10_000, to_account_id="wallet-a",
                funding_ref="funding-a")
    store.issue(FUNDER, "fund-b", asset_code=ASSET, amount=1_000, to_account_id="wallet-b",
                funding_ref="funding-b")
    w.supply = 11_000
    for who in (w.alice, w.bob):
        await w.auth.create_grant(ctx(w.cfg, Role.DASH), {
            "capability": BALANCE_METERED_CAPABILITY, "account_id": who.account_id,
            "asset_code": ASSET, "service_id": SVC,
        })
    yield w
    w.store.close()
    w.adapter.close()
    w.auth.store.db.close()


def assert_ledger(w) -> None:
    for check in (w.store.verify(), w.metered.verify_metered()):
        assert check["ok"], check["problems"]
    total = sum(r["posted"] for r in w.store.db.execute(
        "SELECT b.posted FROM balances b JOIN accounts a USING (account_id) "
        "WHERE a.kind IN ('agent', 'system')"))
    assert total == w.supply
    # Nothing was ever handed to the transport twice.
    keys = [r["key"] for r in w.provider.received]
    assert len(keys) == len(set(keys))
    assert len(w.transport.executions) == len(set(w.transport.executions))


def dispatch_of(w, who, request_id) -> str:
    return binding(w, who, request_id)["dispatch_id"]


# --------------------------------------------------------------------------
# Exact conversion and setup refusals
# --------------------------------------------------------------------------


def test_fixture_costs_convert_exactly_or_not_at_all():
    assert to_subunits(3.7e-05, SCALE) == 37                 # a JSON number
    assert to_subunits("0.000037", SCALE) == 37              # a decimal string
    assert to_subunits(Decimal("0.000059"), SCALE) == 59
    assert to_subunits(0, SCALE) == 0 and to_subunits(2, SCALE) == 2 * SCALE
    assert to_subunits(float(Decimal("0.000672")), SCALE) == 672
    # Never rounded: not an exact number of subunits, negative or not a number.
    for bad in (3.71e-05, "0.0000371", 0.1 + 0.2, -0.000001, True, None, "x",
                math.nan, math.inf, [1]):
        scale = 10 if bad == 0.1 + 0.2 else SCALE
        assert to_subunits(bad, scale) is None, bad
    model = OpenRouterModel(price_version=PRICE, prompt="0.000003", completion="0.000007",
                            cost_scale=SCALE)
    assert (model.input_rate, model.output_rate) == (3, 7)
    for prompt in ("0.0000031", 0.000003, "-0.000003", "free"):
        with pytest.raises(ValueError):
            OpenRouterModel(price_version=PRICE, prompt=prompt, completion="0.000007",
                            cost_scale=SCALE)


def test_slash_qualified_models_are_valid_ids_and_others_are_not():
    for model in (MODEL_A, MODEL_B, "plain-model-1"):
        assert normalize_request({"model": model, "input": "a b",
                                  "max_output_tokens": 1})["model"] == model
    for model in ("Vendor/Model", "a//b", "/a", "a/", "a/b/c", "a b", "../x", "a/.."):
        with pytest.raises(ValueError):
            normalize_request({"model": model, "input": "a b", "max_output_tokens": 1})
        with pytest.raises(ValueError):
            dataclasses.replace(QUOTE_A, model_id=model)


def test_only_an_offline_fixture_transport_is_accepted():
    class Live:
        async def post_chat_completion(self, body, *, on_generation):   # pragma: no cover
            raise AssertionError("never called")
    for transport in (Live(), object(), SimpleNamespace(offline_fixture="yes")):
        with pytest.raises(ValueError, match="offline fixture"):
            make_provider(transport)
    with pytest.raises(ValueError):
        make_provider(OpenRouterFixtureTransport(PRICES), idempotency_scope="bad scope")


def test_the_adapter_connects_only_an_integration_executing_every_approved_quote(
        config, tmp_path):
    cfg = enabled(config)
    transport = OpenRouterFixtureTransport(PRICES)

    def adapter(provider, *, quote=QUOTE_A, catalog=(QUOTE_B,), name="a.db"):
        return InferenceAdapter(tmp_path / name, cfg, quote=quote, catalog=catalog,
                                provider=provider, authority=None,
                                trusted_sources=frozenset({SOURCE}))

    only_a = make_provider(transport, models={MODEL_A: make_provider(transport).models[MODEL_A]})
    other_b = make_provider(transport, models={
        **make_provider(transport).models,
        MODEL_B: OpenRouterModel(price_version=PRICE, prompt="0.000005", completion="0.000012",
                                 cost_scale=SCALE)})
    for provider in (only_a, other_b, make_provider(transport, provider_id="other-provider")):
        with pytest.raises(ConfigError):
            adapter(provider)
        assert not (tmp_path / "a.db").exists()
    # A catalog is one service, provider and asset, each model and id once.
    for catalog in ((QUOTE_A,), (dataclasses.replace(QUOTE_B, model_id=MODEL_A),),
                    (dataclasses.replace(QUOTE_B, service_id="other-service"),)):
        with pytest.raises(ConfigError):
            adapter(make_provider(transport), catalog=catalog)
    # Membership is fixed with the quote: a catalog quote is never offered
    # in another catalog, and a quote offered alone never joins one.
    first = adapter(make_provider(transport))
    first.close()
    model_c = "fixture-vendor/text-medium"
    q_c = dataclasses.replace(QUOTE_B, quote_id="quote-or-medium-1", model_id=model_c,
                              input_rate=4, output_rate=9)
    wider = make_provider(transport, models={
        **make_provider(transport).models,
        model_c: OpenRouterModel(price_version=PRICE, prompt="0.000004", completion="0.000009",
                                 cost_scale=SCALE)})
    with pytest.raises(ConfigError, match="another approved catalog"):
        adapter(wider, catalog=(QUOTE_B, q_c))
    alone = adapter(make_provider(transport), catalog=(), name="b.db")
    alone.close()
    with pytest.raises(ConfigError, match="offered alone"):
        adapter(make_provider(transport), name="b.db")
    again = adapter(make_provider(transport))                 # the same catalog again
    try:
        key = catalog_digest((QUOTE_A, QUOTE_B))
        assert [tuple(r) for r in again.db.execute(
            "SELECT quote_id, catalog_digest FROM inference_quote_catalog ORDER BY quote_id")] == [
            (QUOTE_B.quote_id, key), (QUOTE_A.quote_id, key)]
    finally:
        again.close()


# --------------------------------------------------------------------------
# The request and response shape, through the actual integration
# --------------------------------------------------------------------------


async def test_the_openrouter_request_and_response_shape_through_the_integration(world):
    alice = world.alice
    answer = await infer(world, alice, "r-1", model=MODEL_A)
    view, result = answer["charge"], answer["result"]
    dispatch = dispatch_of(world, alice, "r-1")
    [generation] = world.transport.executions

    # Exactly the OpenRouter chat completions body reached the endpoint:
    # no identity, wallet, token, request id, price or cost.
    assert world.transport.requests == [{
        "model": MODEL_A, "messages": [{"role": "user", "content": PROMPT}],
        "max_tokens": 8, "stream": False, "usage": {"include": True}}]
    assert world.provider.received == [{"key": dispatch, **chat_request(
        {"model": MODEL_A, "input": PROMPT, "max_output_tokens": 8})}]
    # The chat.completion reply became the private result ...
    assert result["outcome"] == "succeeded" and result["finish_reason"] == "stop"
    assert result["output"].startswith("fx-") and len(result["output"].split()) == 4
    # ... and its usage.cost (0.000037 credits, a JSON number) one exact charge.
    assert (view["state"], view["settlement_basis"], view["quote_id"], view["max_amount"],
            view["actual_cost"], view["charged_amount"], view["released_amount"]) == (
        "settled", "usage_evidence", QUOTE_A.quote_id, QUOTE_A.max_cost, COST_A, COST_A,
        QUOTE_A.max_cost - COST_A)
    assert bal(world, "wallet-a") == (10_000 - COST_A, 0, 10_000 - COST_A)
    assert bal(world, REVENUE) == (COST_A, 0, COST_A)
    assert (ops(world, "hold"), ops(world, "capture"), ops(world, "void")) == (1, 1, 0)
    # The generation id was captured, durably, and is the statement reference.
    assert world.adapter.generation_of(dispatch) == generation
    [final] = world.adapter.evidence(dispatch)
    row = balance_row(world, alice, "r-1")
    assert (final["statement_ref"], final["role"], final["input_tokens"],
            final["output_tokens"], final["actual_cost"], final["statement_id"]) == (
        generation, "final", 3, 4, COST_A, row["evidence_id"])
    # Attribution and Auth settlement, as for any provider.
    assert (row["account_id"], row["execution_id"], row["payer_account_id"]) == (
        alice.account_id, alice.execution_id, alice.wallet)
    arow = auth_row(world, alice, "r-1")
    assert (arow["state"], arow["charged_amount"]) == ("settled", COST_A)
    events = [e["event_type"] for e in world.auth.store.db.execute(
        "SELECT event_type FROM audit_outbox WHERE event_type LIKE 'auth.metered_%' "
        "ORDER BY stream_seq")]
    assert events == ["auth.metered_reserved", "auth.metered_claimed", "auth.metered_settled"]
    receipt = await world.gateway.receipt(ORIGIN, read_args(alice, "r-1"))
    assert receipt["operation"]["amount"] == COST_A
    # A replay is free and identical; nothing is sent again.
    before = (recorded(world), ops(world, "hold", "capture", "void"))
    assert await infer(world, alice, "r-1", model=MODEL_A) == answer
    assert (recorded(world), ops(world, "hold", "capture", "void")) == before
    assert len(world.transport.requests) == 1
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert_ledger(world)


async def test_one_account_switches_between_both_approved_models(world):
    alice = world.alice
    a = await infer(world, alice, "r-1", model=MODEL_A)
    b = await infer(world, alice, "r-2", model=MODEL_B, max_out=20)   # B's own limit
    a2 = await infer(world, alice, "r-3", model=MODEL_A)
    charges = [(x["charge"]["quote_id"], x["charge"]["max_amount"], x["charge"]["charged_amount"])
               for x in (a, b, a2)]
    assert charges == [(QUOTE_A.quote_id, QUOTE_A.max_cost, COST_A),
                       (QUOTE_B.quote_id, QUOTE_B.max_cost, COST_B),
                       (QUOTE_A.quote_id, QUOTE_A.max_cost, COST_A)]
    assert [r["model"] for r in world.transport.requests] == [MODEL_A, MODEL_B, MODEL_A]
    # The same identity and wallet throughout; each binding keeps its quote.
    for request_id, quote in (("r-1", QUOTE_A), ("r-2", QUOTE_B), ("r-3", QUOTE_A)):
        row, b_ = balance_row(world, alice, request_id), binding(world, alice, request_id)
        assert (row["account_id"], row["execution_id"], row["payer_account_id"],
                row["quote_id"], b_["quote_id"]) == (
            alice.account_id, alice.execution_id, alice.wallet, quote.quote_id, quote.quote_id)
        assert world.adapter.quote_of(quote.quote_id) == quote
    spent = 2 * COST_A + COST_B
    assert bal(world, "wallet-a") == (10_000 - spent, 0, 10_000 - spent)
    assert (ops(world, "hold"), ops(world, "capture")) == (3, 3)
    # Earlier requests replay unchanged after the switch.
    assert await infer(world, alice, "r-1", model=MODEL_A) == a
    # Each model's own limits: 20 output tokens are B's, not A's.
    error = await infer_error(world, alice, "r-4", model=MODEL_A, max_out=20)
    assert (error.code, error.detail) == ("policy_denied", "output_limit_exceeded")
    # A model outside the approved catalog is refused before anything is recorded.
    before = recorded(world)
    error = await infer_error(world, alice, "r-5", model="fixture-vendor/text-unknown")
    assert (error.code, error.detail) == ("policy_denied", "model_not_allowed")
    assert recorded(world) == before
    # Reusing a request id with the other model is a conflict, not a switch.
    error = await infer_error(world, alice, "r-1", model=MODEL_B)
    assert error.code == "conflict"
    assert_ledger(world)


async def test_concurrent_requests_for_both_models_keep_their_own_quotes(world):
    alice, bob = world.alice, world.bob
    answers = await asyncio.gather(
        infer(world, alice, "c-1", model=MODEL_A),
        infer(world, alice, "c-2", model=MODEL_B),
        infer(world, bob, "c-1", model=MODEL_B),
        infer(world, alice, "c-3", model=MODEL_A),
    )
    expected = [(QUOTE_A, COST_A), (QUOTE_B, COST_B), (QUOTE_B, COST_B), (QUOTE_A, COST_A)]
    for answer, (quote, cost) in zip(answers, expected):
        assert (answer["charge"]["state"], answer["charge"]["quote_id"],
                answer["charge"]["charged_amount"]) == ("settled", quote.quote_id, cost)
    assert bal(world, "wallet-a") == (10_000 - 2 * COST_A - COST_B, 0,
                                      10_000 - 2 * COST_A - COST_B)
    assert bal(world, "wallet-b") == (1_000 - COST_B, 0, 1_000 - COST_B)
    assert (ops(world, "hold"), ops(world, "capture")) == (4, 4)
    assert_ledger(world)


async def test_unsent_work_for_one_model_admits_work_for_the_other(world):
    """Balance admits new unsent work only beside work one configuration can
    run. Both approved models share the catalog's execution key, so a
    request for model A pending before dispatch (Auth unreachable at
    reservation) does not block one for model B, and each still settles
    under its own quote."""
    alice = world.alice
    world.balance_auth.faults["metered_reserve"] = ["down"]
    pending = await infer(world, alice, "p-1", model=MODEL_A)
    assert pending["charge"]["state"] == "reserving"
    key = catalog_digest((QUOTE_A, QUOTE_B))
    assert balance_row(world, alice, "p-1")["admission_key"] == key
    other = await infer(world, alice, "p-2", model=MODEL_B)
    assert (other["charge"]["state"], other["charge"]["quote_id"],
            other["charge"]["charged_amount"]) == ("settled", QUOTE_B.quote_id, COST_B)
    assert balance_row(world, alice, "p-2")["admission_key"] == key
    restart(world)                                   # pending catalog work keeps the gateway open
    assert (await world.gateway.reconcile())["resolved"] == 1
    done = await world.gateway.status(ORIGIN, read_args(alice, "p-1"))
    assert (done["charge"]["state"], done["charge"]["quote_id"],
            done["charge"]["charged_amount"]) == ("settled", QUOTE_A.quote_id, COST_A)
    assert [r["model"] for r in world.transport.requests] == [MODEL_B, MODEL_A]
    assert_ledger(world)


# --------------------------------------------------------------------------
# Recovery: known generation ids, unknown results
# --------------------------------------------------------------------------


@pytest.mark.parametrize("with_restart", [False, True])
@pytest.mark.parametrize("model,quote,cost", [(MODEL_A, QUOTE_A, COST_A),
                                              (MODEL_B, QUOTE_B, COST_B)])
async def test_a_known_generation_id_recovers_the_charge_without_resending(
        world, with_restart, model, quote, cost):
    alice = world.alice
    world.transport.faults["post"] = ["lost_after_id"]
    if with_restart:
        world.transport.faults["lookup"] = ["down"] * 20
    first = await infer(world, alice, "g-1", model=model)
    dispatch = dispatch_of(world, alice, "g-1")
    [generation] = world.transport.executions
    assert world.adapter.generation_of(dispatch) == generation
    if with_restart:
        # The lookup failed: the outcome is unknown, the hold of the
        # maximum stays, nothing is released or charged.
        assert first["charge"]["state"] == "dispatching" and first["result"] is None
        assert bal(world, "wallet-a") == (10_000, quote.max_cost, 10_000 - quote.max_cost)
        world.transport.faults["lookup"] = []
        restart(world)                       # the integration's memory is gone
        assert world.adapter.generation_of(dispatch) == generation
        assert (await world.gateway.reconcile())["resolved"] == 1
    else:
        # Settled during the submission's own polling, or by this pass.
        await world.gateway.reconcile()
    answer = await world.gateway.status(ORIGIN, read_args(alice, "g-1"))
    assert (answer["charge"]["state"], answer["charge"]["quote_id"],
            answer["charge"]["charged_amount"]) == ("settled", quote.quote_id, cost)
    # Settled from the generation's usage; the text is not in a lookup.
    assert answer["result"] is None
    assert world.adapter._row(dispatch)["state"] == "sending"
    [final] = world.adapter.evidence(dispatch)
    assert (final["statement_ref"], final["role"], final["actual_cost"]) == (
        generation, "final", cost)
    # Never resent: one request, one execution, lookups only.
    assert len(world.transport.requests) == 1 and world.transport.executions == [generation]
    assert generation in world.transport.lookups
    assert bal(world, "wallet-a") == (10_000 - cost, 0, 10_000 - cost)
    assert (ops(world, "hold"), ops(world, "capture")) == (1, 1)
    # Further recovery and status reads charge nothing again.
    await world.gateway.reconcile()
    await world.gateway.status(ORIGIN, read_args(alice, "g-1"))
    assert ops(world, "capture") == 1 and len(world.adapter.evidence(dispatch)) == 1
    assert list_incidents(world.store, CORRECTOR, state=None) == []
    assert_ledger(world)


async def test_reply_and_lookup_usage_are_one_statement(world):
    """The reply's usage and a later lookup of the same generation state
    the same statement: the second is a duplicate, never another charge."""
    alice = world.alice
    await infer(world, alice, "d-1", model=MODEL_B)
    dispatch = dispatch_of(world, alice, "d-1")
    [generation] = world.transport.executions
    record = world.provider._statement(
        dispatch, generation, MODEL_B, 3, 4,
        (await world.transport.get_generation(generation))["data"]["total_cost"], "stop")
    assert world.adapter.ingest_usage(record)["status"] == "duplicate"
    assert ops(world, "capture") == 1 and len(world.adapter.evidence(dispatch)) == 1


@pytest.mark.parametrize("post,lookup", [
    ("lost_before_id", None),           # no generation id: nothing to look up
    ("lost_after_id", "not_found"),     # the lookup does not find it
    ("lost_after_id", "malformed"),     # the lookup answers nothing usable
    ("lost_after_id", "down"),          # the lookup is unavailable
    ("error_body", None),               # an error reply: outcome unknown
])
async def test_an_unknown_result_keeps_the_hold(world, post, lookup):
    alice = world.alice
    world.transport.faults["post"] = [post]
    if lookup is not None:
        world.transport.faults["lookup"] = [lookup] * 50
    answer = await infer(world, alice, "u-1", model=MODEL_B)
    dispatch = dispatch_of(world, alice, "u-1")
    held = (10_000, QUOTE_B.max_cost, 10_000 - QUOTE_B.max_cost)

    def unresolved():
        assert balance_row(world, alice, "u-1")["state"] == "dispatching"
        assert bal(world, "wallet-a") == held
        assert world.adapter._row(dispatch)["state"] == "sending"
        assert world.adapter.evidence(dispatch) == []
        assert ops(world, "capture") == 0 and ops(world, "void") == 0
        assert len(world.transport.requests) == 1             # never resent

    assert answer["charge"]["state"] == "dispatching" and answer["result"] is None
    unresolved()
    for attempt in range(3):
        if attempt == 1:
            restart(world)
        assert (await world.gateway.reconcile())["resolved"] == 0
        status = await world.gateway.status(ORIGIN, read_args(alice, "u-1"))
        assert status["charge"]["state"] == "dispatching" and status["result"] is None
        unresolved()
    if post == "lost_before_id":
        assert world.adapter.generation_of(dispatch) is None
        assert world.transport.lookups == []
    elif post == "lost_after_id":
        assert world.adapter.generation_of(dispatch) == world.transport.executions[0]
    # Other work proceeds meanwhile.
    other = await infer(world, alice, "u-2", model=MODEL_A)
    assert other["charge"]["charged_amount"] == COST_A
    assert_ledger(world)


async def test_valid_evidence_later_resolves_a_held_unknown_result(world):
    """A generation whose lookup failed stays held; once the lookup answers,
    the existing recovery path settles it exactly once."""
    alice = world.alice
    world.transport.faults["post"] = ["lost_after_id"]
    world.transport.faults["lookup"] = ["not_found"] * 50
    await infer(world, alice, "v-1", model=MODEL_A)
    assert (await world.gateway.reconcile())["resolved"] == 0
    world.transport.faults["lookup"] = []
    assert (await world.gateway.reconcile())["resolved"] == 1
    assert balance_row(world, alice, "v-1")["charged_amount"] == COST_A
    assert len(world.transport.requests) == 1
    assert ops(world, "capture") == 1
    assert_ledger(world)


async def test_an_inexact_cost_is_never_rounded_into_a_charge(world):
    """A reply whose cost is not an exact number of subunits yields no
    usage statement: the result is returned, the cost stays unknown and the
    hold stays."""
    alice = world.alice
    world.transport.faults["post"] = ["inexact_cost"]
    answer = await infer(world, alice, "x-1", model=MODEL_A)
    dispatch = dispatch_of(world, alice, "x-1")
    assert answer["result"]["outcome"] == "succeeded"
    assert answer["charge"]["state"] == "dispatching"
    assert world.adapter.evidence(dispatch) == []
    assert bal(world, "wallet-a") == (10_000, QUOTE_A.max_cost, 10_000 - QUOTE_A.max_cost)
    assert (await world.gateway.reconcile())["resolved"] == 0
    assert ops(world, "capture") == 0
    assert_ledger(world)


async def test_a_reply_naming_another_model_is_never_accepted_as_its_result(world):
    alice = world.alice
    world.transport.faults["post"] = ["other_model"]
    world.transport.faults["lookup"] = ["malformed"] * 50
    answer = await infer(world, alice, "m-1", model=MODEL_A)
    assert answer["result"] is None and answer["charge"]["state"] == "dispatching"
    assert world.adapter._row(dispatch_of(world, alice, "m-1"))["state"] == "sending"
    assert ops(world, "capture") == 0
    assert_ledger(world)


async def test_a_failed_generation_is_charged_its_verified_cost(world):
    alice = world.alice
    world.transport.finish = ["error"]
    answer = await infer(world, alice, "f-1", model=MODEL_B)
    assert answer["result"] == {"outcome": "failed", "output": None, "finish_reason": "error"}
    assert (answer["charge"]["action_outcome"], answer["charge"]["charged_amount"]) == (
        "failed", 3 * 5)
    assert_ledger(world)


async def test_generation_ids_are_recorded_once_and_only_for_sends(world):
    alice = world.alice
    await infer(world, alice, "i-1", model=MODEL_A)
    dispatch = dispatch_of(world, alice, "i-1")
    generation = world.adapter.generation_of(dispatch)
    assert world.adapter.record_generation(dispatch, generation) is True
    assert world.adapter.record_generation(dispatch, "gen-other") is False
    assert world.adapter.generation_of(dispatch) == generation
    assert world.adapter.record_generation("dsp_unsent", "gen-x") is False
    assert world.adapter.record_generation(dispatch, "bad id") is False
    import sqlite3

    from common.dbutil import transaction
    for sql in ("UPDATE inference_provider_generations SET generation_id = 'x'",
                "DELETE FROM inference_provider_generations"):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(world.adapter.db) as conn:
                conn.execute(sql)
