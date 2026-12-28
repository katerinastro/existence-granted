"""OpenRouter-compatible provider integration (offline fixtures only).

What this is
------------
The provider side of the Universal Gateway's metered inference adapter
(services/gateway_service/inference.py) for an OpenRouter-compatible chat
completions interface: text in, text out, non-streaming. It plugs into the
EXISTING adapter as its `InferenceProvider`; it is not a gateway, a ledger,
a store or a service. Balance, Auth, metering, settlement, recovery and the
Trusted Log delivery are the existing ones, unchanged.

Offline only
------------
There is no network transport in this repository. The integration talks to
a `transport` object, and refuses any transport that does not declare
itself an offline fixture (`offline_fixture = True`; see
services/synthetic_service/openrouter_fixture.py). No API key, endpoint,
live inference, paid call or real price exists here. Prices are fixture
values, stated per approved model at setup.

Supported interface (exactly)
-----------------------------
Request (one per dispatch, never resent), the OpenRouter chat completions
body::

    {"model": "<approved model id>", "stream": false,
     "messages": [{"role": "user", "content": "<input>"}],
     "max_tokens": <max_output_tokens>, "usage": {"include": true}}

No identity, wallet, token, request id, price or cost is sent.

Response (`object: chat.completion`)::

    {"id": "gen-...", "object": "chat.completion", "model": "<the same id>",
     "choices": [{"index": 0, "finish_reason": "stop" | "length" | "error",
                  "message": {"role": "assistant", "content": "<text>"}}],
     "usage": {"prompt_tokens": n, "completion_tokens": m,
               "total_tokens": n + m, "cost": <decimal credits>}}

Generation lookup (recovery, never executes)::

    {"data": {"id": "gen-...", "model": "<id>", "tokens_prompt": n,
              "tokens_completion": m, "total_cost": <decimal credits>,
              "finish_reason": "stop" | "length" | "error"}}

Anything else (streaming, tools, other roles, several choices, another
model in the reply, a missing or malformed field, an `error` body) is not
supported: nothing is invented from it (see below).

Behaviour
---------
* Approved models: `models` maps each approved model id (one name, or a
  slash-qualified `vendor/name`) to its fixture price: a price version and
  OpenRouter-style decimal credits per prompt and completion token. They
  are converted EXACTLY to integer subunits per token at `cost_scale`
  subunits per credit; a price that is not an exact integer number of
  subunits is refused at construction. The adapter connects the
  integration only if every approved quote's model, price version and
  rates are listed exactly (`inference.provider_mismatch`).
* Cost: the reply's `usage.cost` (or the lookup's `total_cost`) is
  converted exactly (decimal, no binary rounding, no rounding at all) to
  subunits; a cost that is not an exact number of subunits, negative or
  not a number yields NO usage statement (the hold stays). The statement
  is then checked by the adapter against the cost derived from the bound
  quote's integer rates, as for any provider.
* Generation ids: captured as soon as the transport learns one (it may
  learn it before a reply is lost) and recorded durably in the adapter's
  database (`InferenceAdapter.record_generation`), with the send.
* Usage: one provider-neutral statement (`seq` 1, `statement_ref` = the
  generation id) per generation, through `telemetry_sink`, identical
  whether it comes from the reply or from a later lookup, so the second is
  a duplicate, never a second charge. Unacknowledged statements are queued.
* Recovery (`retrieve`): a reply already received is returned. Otherwise,
  for a known generation id, the generation is looked up (never resent):
  its usage is delivered as the completion statement and the charge
  settles on it; the generated text is not part of the lookup, so the
  caller's result stays unavailable. Without a known generation id, or if
  the lookup fails or is malformed, the outcome stays UNKNOWN: the hold is
  kept until valid evidence arrives or an authorized owner resolves it.
  This integration never answers "never received" for a request it handed
  to the transport, so a lost request is never released at zero.
* Idempotency: OpenRouter has no idempotency key. The adapter sends each
  dispatch at most once (its durable `accepted -> sending` step); the
  integration refuses to hand a key to the transport twice. Its
  `idempotency_scope` is configured, stable across restarts, and only names
  where generation ids are recorded; it is never used to claim that work
  did not run.
"""

from __future__ import annotations

import logging
import json
import hashlib
import math
import re
from collections import OrderedDict
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any

from common.sockrpc import RpcError
from services.evidence_changes import named_audit

__all__ = ["OpenRouterModel", "OpenRouterCompatibleProvider", "to_subunits",
           "chat_request"]

log = logging.getLogger(__name__)

#: The supported finish reasons and what the adapter records for them.
_FINISH = {"stop": "succeeded", "length": "succeeded", "error": "failed"}
_GENERATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-:.]{0,127}$")
_SCOPE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")


def _decimal(value: Any) -> Decimal | None:
    """An exact decimal of a JSON number or decimal string, or None. A
    binary float is read by its shortest round-trip text (what a JSON
    decoder was given), never by its binary expansion."""
    if isinstance(value, bool):
        return None
    if isinstance(value, float):
        if not math.isfinite(value):
            return None
        text = repr(value)
    elif isinstance(value, (int, str, Decimal)):
        text = str(value)
    else:
        return None
    # Decimal itself also accepts separators, whitespace and Unicode digits.
    if isinstance(value, str) and not re.fullmatch(
            r"[+-]?(?:[0-9]+(?:\.[0-9]*)?|\.[0-9]+)(?:[eE][+-]?[0-9]+)?", text):
        return None
    try:
        number = Decimal(text)
    except (InvalidOperation, ValueError):
        return None
    return number if number.is_finite() else None


#: Significant digits (and integer-part digits) beyond which a value is
#: refused before any integer arithmetic: far above any amount the adapter
#: accepts, so an extreme exponent or overlong string is never expanded.
_MAX_DIGITS = 64


def to_subunits(value: Any, scale: int) -> int | None:
    """`value` credits as an exact non-negative integer of subunits, at
    `scale` subunits per credit, or None (not a number, negative, or not an
    exact number of subunits: never rounded). Computed in exact integer
    arithmetic from the decimal's digits, never under a decimal context, so
    no precision limit can round a value before exactness is checked."""
    # Match the decimal input bound before Python converts a huge int to text.
    if isinstance(value, int) and (value < 0 or value >= 10**_MAX_DIGITS):
        return None
    number = _decimal(value)
    if number is None or number < 0 or type(scale) is not int or scale < 1:
        return None
    if not number:
        return 0
    _, digits, exponent = number.as_tuple()
    end = len(digits)
    while digits[end - 1] == 0:
        end -= 1
    exponent += len(digits) - end
    digits = digits[:end]
    if len(digits) > _MAX_DIGITS or len(digits) + exponent > _MAX_DIGITS:
        return None
    coefficient = int("".join(map(str, digits)))
    if exponent >= 0:
        return coefficient * 10**exponent * scale
    # coefficient * scale < 10**(len(digits) + scale.bit_length()): a larger
    # divisor can never divide it exactly (and is never computed).
    if -exponent > len(digits) + scale.bit_length():
        return None
    quotient, remainder = divmod(coefficient * scale, 10**-exponent)
    return None if remainder else quotient


@dataclass(frozen=True)
class OpenRouterModel:
    """One approved model's fixture price: OpenRouter-style decimal credits
    per prompt and per completion token, converted exactly to the integer
    subunit rates the adapter's quotes are stated in."""

    price_version: str
    prompt: str
    completion: str
    cost_scale: int
    input_rate: int = field(init=False)
    output_rate: int = field(init=False)

    def __post_init__(self) -> None:
        if type(self.cost_scale) is not int or not 1 <= self.cost_scale < 10**640:
            raise ValueError("cost_scale must be a positive integer of at most 640 digits")
        for name, attr in (("prompt", "input_rate"), ("completion", "output_rate")):
            rate = to_subunits(getattr(self, name), self.cost_scale)
            if rate is None or not isinstance(getattr(self, name), str):
                raise ValueError(f"the {name} price must be a decimal string of an exact "
                                 "number of subunits")
            object.__setattr__(self, attr, rate)


def chat_request(request: dict[str, Any]) -> dict[str, Any]:
    """The OpenRouter chat completions body of one adapter request."""
    return {
        "model": request["model"],
        "messages": [{"role": "user", "content": request["input"]}],
        "max_tokens": request["max_output_tokens"],
        "stream": False,
        "usage": {"include": True},
    }


def _tokens(value: Any) -> bool:
    return type(value) is int and value >= 0


class _PendingUsage:
    """One copy per complete statement, including distinct conflicting evidence."""
    def __init__(self) -> None:
        self.items = OrderedDict()

    @staticmethod
    def key(record):
        return json.dumps(record, sort_keys=True, separators=(",", ":"))

    def append(self, record):
        self.items.setdefault(self.key(record), dict(record))

    def __len__(self):
        return len(self.items)

    def __iter__(self):
        return iter(self.items.values())

    def __getitem__(self, index):
        if index == 0 and self.items:
            return next(iter(self.items.values()))
        return list(self.items.values())[index]


class OpenRouterCompatibleProvider:
    #: Offline fixtures only (checked at construction); the adapter connects
    #: nothing that does not declare this.
    synthetic = True

    def __init__(self, *, provider_id: str, models: Mapping[str, OpenRouterModel],
                 telemetry_source: str, idempotency_scope: str, transport: Any) -> None:
        if getattr(transport, "offline_fixture", False) is not True:
            raise ValueError("only an offline fixture transport is supported")
        if not isinstance(models, Mapping) or not models or not all(
                isinstance(m, str) and isinstance(t, OpenRouterModel) for m, t in models.items()):
            raise ValueError("approved models must be named with their fixture prices")
        if not isinstance(idempotency_scope, str) or not _SCOPE_RE.fullmatch(idempotency_scope):
            raise ValueError("a stable idempotency scope must be configured")
        self.provider_id = provider_id
        #: Approved model id -> its terms (read-only; see `_model_terms`).
        self.models: Mapping[str, OpenRouterModel] = MappingProxyType(dict(models))
        self.telemetry_source = telemetry_source
        self.idempotency_scope = idempotency_scope
        self.transport = transport
        self.telemetry_sink: Callable[[dict[str, Any]], Any] | None = None
        self.pending_telemetry = _PendingUsage()
        #: Bodies handed to the transport, with their key (tests).
        self.received: list[dict[str, Any]] = []
        self._responses: dict[str, dict[str, Any]] = {}
        self._handed: set[str] = set()
        #: Keys refused before reaching the transport (truly never run).
        self._refused: set[str] = set()
        self._generations: dict[str, str] = {}
        self._record: Callable[[str, str], Any] | None = None
        self._lookup: Callable[[str], str | None] | None = None

    def attach_generation_record(self, record: Callable[[str, str], Any],
                                 lookup: Callable[[str], str | None]) -> None:
        """Where generation ids are kept durably (the adapter's database)."""
        if self._record is not None or self._lookup is not None:
            raise ValueError("use a dedicated provider per adapter")
        self._record, self._lookup = record, lookup

    def _undo_failed_attachment(self, record, lookup) -> None:
        if self._record == record and self._lookup == lookup:
            self._record = self._lookup = None

    # -- generation ids ----------------------------------------------------------

    def transport_ready(self) -> bool:
        """Preflight only. The actual handoff still checks its own transport."""
        try:
            self._offline_transport()
        except RpcError:
            return False
        return True

    def _offline_transport(self):
        transport = self.transport
        if getattr(transport, "offline_fixture", False) is not True:
            raise RpcError("unavailable", "offline fixture transport required")
        return transport

    def _capture(self, key: str, generation_id: Any) -> None:
        if not isinstance(generation_id, str) or not _GENERATION_RE.fullmatch(generation_id):
            log.warning("openrouter %s: malformed generation id ignored", key)
            raise RpcError("bad_gateway", "invalid generation id")
        existing = self._generations.get(key)
        if existing is not None and existing != generation_id:
            raise RpcError("bad_gateway", "conflicting generation id")
        if self._record is not None and self._record(key, generation_id) is not True:
            raise RpcError("bad_gateway", "generation id refused")
        self._generations[key] = generation_id

    def generation_of(self, key: str) -> str | None:
        if self._lookup is not None:
            found = self._lookup(key)
            if found is not None:
                return found
        return self._generations.get(key)

    # -- telemetry ---------------------------------------------------------------

    def _statement(self, key: str, generation_id: str, model: str, prompt: Any,
                   completion: Any, cost: Any, finish: Any, *, original=None) -> dict[str, Any] | None:
        """The provider-neutral usage statement of one generation, or None
        if its usage or cost cannot be stated exactly."""
        terms = self.models.get(model) if isinstance(model, str) else None
        if original is not None:
            model_id, version, scale, source = original
            if model != model_id or not isinstance(model, str):
                return None
        elif terms is not None:
            version, scale, source = terms.price_version, terms.cost_scale, self.telemetry_source
        else:
            return None
        outcome = _FINISH.get(finish) if isinstance(finish, str) else None
        if outcome is None or not (_tokens(prompt) and _tokens(completion)):
            log.warning("openrouter %s: usage unusable; no statement", key)
            return None
        subunits = to_subunits(cost, scale)
        if subunits is None:
            log.critical("openrouter %s: cost is not an exact number of subunits; "
                         "no statement, the hold stays", key)
            return None
        return {
            "source": source, "statement_ref": generation_id,
            "request_key": key, "seq": 1, "provider": self.provider_id, "model": model,
            "price_version": version,
            "usage": {"input_tokens": prompt, "output_tokens": completion},
            "cost": subunits, "outcome": outcome,
        }

    def _send(self, record: dict[str, Any]) -> bool:
        sink = self.telemetry_sink
        if sink is None:
            return False
        try:
            # Match the durable statement identity used by ingest_usage.
            body = json.dumps({"kind": "inference_usage", **record},
                              sort_keys=True, separators=(",", ":"))
            expected = "use_" + hashlib.sha256(body.encode()).hexdigest()[:32]
            reply = sink(dict(record))
            return (isinstance(reply, dict) and reply.get("status") in ("accepted", "duplicate")
                    and reply.get("statement_id") == expected)
        except Exception:                # noqa: BLE001 - the sink is another component
            log.warning("openrouter: usage delivery failed; kept for redelivery", exc_info=True)
            return False

    def _emit(self, record: dict[str, Any]) -> None:
        queue = self.pending_telemetry
        # A lookup during a named audit may rediscover an unsent record.
        # Only ordinary delivery may submit and acknowledge that queue entry.
        if named_audit.get() and queue.key(record) in queue.items:
            return
        if self._send(record):
            queue.items.pop(queue.key(record), None)
        else:
            queue.append(record)

    def emit_pending(self) -> int:
        if named_audit.get():
            return 0
        delivered = 0
        queue = self.pending_telemetry.items
        for key in tuple(queue):
            if key in queue and self._send(queue[key]):
                queue.pop(key, None)
                delivered += 1
        return delivered

    # -- the provider API (InferenceProvider) --------------------------------------

    async def complete(self, key: str, request: dict[str, Any]) -> dict[str, Any]:
        if key in self._responses:
            return dict(self._responses[key])
        if key in self._handed:
            # Handed to the transport already: its outcome is unknown, and
            # it is never handed over again.
            raise RpcError("timeout", "outcome unknown; not resent")
        model = request.get("model")
        if key in self._refused or model not in self.models:
            # Refused before anything reached the transport: definitively
            # not run, and the key is never handed over later.
            self._refused.add(key)
            return {"key": key, "refused": "never_received"}
        transport = self._offline_transport()
        body = chat_request(request)
        self._handed.add(key)
        self.received.append({"key": key, **body})
        try:
            reply = await transport.post_chat_completion(
                body, on_generation=lambda gid: self._capture(key, gid))
        except RpcError:
            raise
        except Exception as exc:          # noqa: BLE001 - a transport failure: outcome unknown
            raise RpcError("unavailable", f"transport failure ({type(exc).__name__})") from None
        return self._accept_reply(key, model, reply)

    def _accept_reply(self, key: str, model: str, reply: Any) -> dict[str, Any]:
        """Parse one chat completion reply: capture its generation id, state
        its usage, and map it to the adapter's response shape."""
        if not isinstance(reply, dict) or "error" in reply:
            raise RpcError("bad_gateway", "error or malformed reply; outcome unknown")
        generation_id = reply.get("id")
        self._capture(key, generation_id)
        if reply.get("object") != "chat.completion" or reply.get("model") != model:
            raise RpcError("bad_gateway", "unsupported reply; outcome unknown")
        usage = reply.get("usage")
        choices = reply.get("choices")
        choice = choices[0] if isinstance(choices, list) and len(choices) == 1 else None
        finish = choice.get("finish_reason") if isinstance(choice, dict) else None
        message = choice.get("message") if isinstance(choice, dict) else None
        outcome = _FINISH.get(finish) if isinstance(finish, str) else None
        content = message.get("content") if isinstance(message, dict) else None
        if (outcome is None or type(choice.get("index")) is not int or choice["index"] != 0
                or not isinstance(message, dict) or "content" not in message
                or message.get("role") != "assistant"
                or "tool_calls" in message or "function_call" in message or "error" in choice
                or not (isinstance(content, str) or (outcome == "failed" and content is None))
                or not isinstance(usage, dict)):
            raise RpcError("bad_gateway", "unsupported reply shape; outcome unknown")
        if isinstance(content, str):
            try:
                content.encode("utf-8")
            except UnicodeEncodeError:
                raise RpcError("bad_gateway", "invalid message encoding") from None
        prompt, completion = usage.get("prompt_tokens"), usage.get("completion_tokens")
        total = usage.get("total_tokens")
        if not (_tokens(prompt) and _tokens(completion) and
                _tokens(total) and total == prompt + completion):
            raise RpcError("bad_gateway", "invalid token counts")
        # A usable result may still lack an exact cost. Preserve its hold.
        statement = self._statement(key, generation_id, model, prompt, completion,
                                    usage.get("cost"), finish)
        if statement is not None:
            self._emit(statement)
        response = {"key": key, "outcome": outcome,
                    "output": content if outcome == "succeeded" else None,
                    "finish_reason": finish, "provider": self.provider_id, "model": model}
        self._responses[key] = response
        return dict(response)

    def cached_response(self, key: str, generation: str) -> dict[str, Any] | None:
        """Only the reply retained by this instance. Never look up or execute."""
        if self._generations.get(key) != generation or key not in self._responses:
            return None
        return dict(self._responses[key])

    def send_scale(self, model: str) -> int:
        return self.models[model].cost_scale

    async def retrieve(self, key: str) -> dict[str, Any]:
        """Never executes. A received reply; else the known generation's
        usage (the result text is not recoverable from a lookup); else
        unknown. Never "not received"."""
        if key in self._responses:
            return {"state": "completed", "response": dict(self._responses[key])}
        if key in self._refused:
            return {"state": "not_received"}
        return await self.retrieve_generation(key)

    async def retrieve_generation(self, key: str, *, original=None) -> dict[str, Any]:
        """Resolve only a captured generation. Never hand off another request."""
        generation_id = self.generation_of(key)
        if generation_id is None:
            return {"state": "unknown"}
        try:
            found = await self._offline_transport().get_generation(generation_id)
        except RpcError:
            raise
        except Exception as exc:          # noqa: BLE001 - lookup failure: outcome unknown
            raise RpcError("unavailable", f"lookup failure ({type(exc).__name__})") from None
        data = found.get("data") if isinstance(found, dict) and "error" not in found else None
        if not isinstance(data, dict) or data.get("id") != generation_id:
            log.warning("openrouter %s: malformed generation lookup; outcome unknown", key)
            return {"state": "unknown"}
        if original is not None and data.get("model") != original[0]:
            log.warning("openrouter: generation model differs from original send")
            return {"state": "unknown"}
        statement = self._statement(key, generation_id, data.get("model"),
                                    data.get("tokens_prompt"), data.get("tokens_completion"),
                                    data.get("total_cost"), data.get("finish_reason"),
                                    original=original)
        if statement is None:
            return {"state": "unknown"}
        self._emit(statement)
        return {"state": "usage_only", "generation_id": generation_id}
