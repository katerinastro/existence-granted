"""Offline OpenRouter-compatible fixture transport (tests and local use only).

An in-memory stand-in for the two OpenRouter endpoints the
integration uses (services/gateway_service/openrouter.py): non-streaming
chat completions and generation lookup. No network, credential, real model,
real price or real content. Replies are plain JSON data (round-tripped
through `json`), shaped like OpenRouter's, with `usage.cost` and
`total_cost` as JSON numbers in fixture credits.

Fixture pricing: `prices` maps each model id the fixture "serves" to its
decimal credits per prompt and completion token (strings). Tokens are
whitespace-separated words (the Gateway's synthetic count).

Fault injection, one mode consumed per call:
`faults["post"]`: "down" (raises before anything runs), "lost_after_id"
(runs; the generation id is reported, then the reply is lost),
"lost_before_id" (runs; the reply is lost before any id is known),
"error_body" (runs nothing; replies with an `error` object),
"other_model" (runs; the reply names another model), "inexact_cost" (runs;
the reply's cost is not an exact number of subunits).
`faults["lookup"]`: "down", "not_found", "malformed".
`finish`: per execution, the finish reason ("stop" by default).
"""

from __future__ import annotations

import secrets
import json
from decimal import Decimal
from typing import Any, Callable

from common.sockrpc import RpcError

__all__ = ["OpenRouterFixtureTransport"]

#: Completion tokens of a normal fixture completion (capped by max_tokens).
DEFAULT_COMPLETION_TOKENS = 4


class OpenRouterFixtureTransport:
    #: The only kind of transport the integration accepts.
    offline_fixture = True

    def __init__(self, prices: dict[str, tuple[str, str]]) -> None:
        self.prices = {m: (Decimal(p), Decimal(c)) for m, (p, c) in prices.items()}
        self.faults: dict[str, list[str]] = {}
        self.finish: list[str] = []
        #: Request bodies exactly as received, and generation ids that ran.
        self.requests: list[dict[str, Any]] = []
        self.executions: list[str] = []
        self.lookups: list[str] = []
        self._generations: dict[str, dict[str, Any]] = {}

    def _fault(self, verb: str) -> str | None:
        pending = self.faults.get(verb) or []
        return pending.pop(0) if pending else None

    @staticmethod
    def _json(body: Any) -> Any:
        return json.loads(json.dumps(body))

    async def post_chat_completion(self, body: dict[str, Any], *,
                                   on_generation: Callable[[str], None]) -> dict[str, Any]:
        mode = self._fault("post")
        if mode == "down":
            raise RpcError("unavailable", "fixture transport down")
        body = self._json(body)
        self.requests.append(body)
        if mode == "error_body":
            return {"error": {"code": 502, "message": "fixture upstream error"}}
        model = body["model"]
        if model not in self.prices or body.get("stream") is not False:
            return {"error": {"code": 400, "message": "fixture: unsupported request"}}
        [message] = body["messages"]
        prompt_tokens = len(message["content"].split())
        completion_tokens = min(body["max_tokens"], DEFAULT_COMPLETION_TOKENS)
        finish = self.finish.pop(0) if self.finish else "stop"
        if finish == "error":
            completion_tokens = 0
        # A fresh endpoint must never reconstruct an earlier request's ID.
        generation_id = "gen-fixture-" + secrets.token_hex(16)
        self.executions.append(generation_id)
        prompt_price, completion_price = self.prices[model]
        cost = prompt_tokens * prompt_price + completion_tokens * completion_price
        if mode == "inexact_cost":
            cost += Decimal("0.0000001")
        content = None if finish == "error" else " ".join(
            ["fx-" + generation_id[-8:]] + [f"t{i}" for i in range(1, completion_tokens)])
        self._generations[generation_id] = {
            "id": generation_id, "model": model, "tokens_prompt": prompt_tokens,
            "tokens_completion": completion_tokens, "total_cost": float(cost),
            "finish_reason": finish,
        }
        if mode == "lost_before_id":
            raise RpcError("timeout", "fixture: reply lost")
        on_generation(generation_id)
        if mode == "lost_after_id":
            raise RpcError("timeout", "fixture: reply lost after its generation id")
        reply = {
            "id": generation_id, "object": "chat.completion", "created": 1_700_000_000,
            "model": "fixture-other/model" if mode == "other_model" else model,
            "choices": [{"index": 0, "finish_reason": finish, "native_finish_reason": finish,
                         "message": {"role": "assistant", "content": content}}],
            "usage": {"prompt_tokens": prompt_tokens, "completion_tokens": completion_tokens,
                      "total_tokens": prompt_tokens + completion_tokens,
                      "cost": float(cost)},
        }
        return self._json(reply)

    async def get_generation(self, generation_id: str) -> dict[str, Any]:
        self.lookups.append(generation_id)
        mode = self._fault("lookup")
        if mode == "down":
            raise RpcError("unavailable", "fixture lookup down")
        if mode == "malformed":
            return {"data": {"id": generation_id}}
        found = self._generations.get(generation_id)
        if mode == "not_found" or found is None:
            raise RpcError("not_found", "fixture: unknown generation")
        return self._json({"data": found})
