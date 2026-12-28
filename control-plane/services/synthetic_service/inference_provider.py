"""Synthetic inference provider: deterministic, in-memory, no network.

Stands in for an external model provider behind the Gateway's inference
adapter (services/gateway_service/inference.py). It is "external": it is not
restarted when the Gateway restarts, and the adapter only reaches it through
the three calls below. No real model, credential, price or content.

Provider contract (what the adapter relies on)
----------------------------------------------
* `complete(key, request)` runs a request at most once per `key` (the
  adapter's dispatch id). A repeated call with a known key never re-executes:
  it answers from the provider's record. A key the provider has tombstoned
  (see `retrieve`) is refused, never run.
* A request is executed, priced and reported under the configuration the
  provider had when it RECEIVED it (provider, model, price version, rates and
  telemetry source: what the adapter checked immediately before sending).
  Reconfiguring the provider while a received request waits to execute
  changes only later requests. A request for a model the provider does not
  execute at receipt is refused and tombstoned, never run.
* `retrieve(key)` never executes anything. It returns a completed response,
  `running` for a key received and still executing, or, for a key never
  received, records a tombstone first, so a delayed `complete` for that key
  is refused: that is what makes "never received" permanent.
* Keys and tombstones are honoured within `idempotency_scope`: the
  provider's own record of what it received. Another provider object, even
  one configured with the same `provider_id`, has another scope and knows
  nothing of these keys; only the scope that received a key can say what
  became of it.
* Usage telemetry is emitted separately, through `telemetry_sink`, as
  provider-neutral usage records (see `usage_record`). The response itself
  carries no cost. Pending records stay queued until a sink acknowledges
  acceptance or a duplicate. Each flush tries every queued record once.

Fault injection (tests only), one mode consumed per call:
`faults["complete"]`: "down" (never received, nothing recorded), "lost" (it
runs; the reply is lost). `faults["retrieve"]`: "down".
`plans`: per execution, what the synthetic work does: "ok", "failed_cost"
(fails after reading the input: input tokens billed), "failed_zero"
(fails before any processing), "free" (succeeds with zero usage), "overrun"
(ignores the output limit). `telemetry`: per execution, "now" (default),
"delayed" (held in `pending_telemetry` until `emit_pending`), "duplicate"
(sent twice).
"""

from __future__ import annotations

import asyncio
from collections import deque
import hashlib
import logging
import json
import secrets
from collections.abc import Callable
from typing import Any

from common.sockrpc import RpcError

__all__ = ["SyntheticInferenceProvider", "synthetic_token_count"]

log = logging.getLogger(__name__)

#: Output tokens of a normal synthetic completion (capped by the request).
DEFAULT_OUTPUT_TOKENS = 4
#: Output tokens of an "overrun" execution, whatever the request asked.
OVERRUN_OUTPUT_TOKENS = 100
#: What a request is executed, priced and reported under, fixed at receipt.
_CONFIGURATION = ("provider_id", "model_id", "price_version", "input_rate", "output_rate",
                  "telemetry_source")


def synthetic_token_count(text: str) -> int:
    """The synthetic tokenizer: whitespace-separated words."""
    return len(text.split())


class SyntheticInferenceProvider:
    #: Marks this provider as synthetic; the adapter refuses anything else.
    synthetic = True

    def __init__(self, *, provider_id: str, model_id: str, price_version: str,
                 input_rate: int, output_rate: int, telemetry_source: str) -> None:
        self.provider_id = provider_id
        self.model_id = model_id
        self.price_version = price_version
        self.input_rate = input_rate
        self.output_rate = output_rate
        self.telemetry_source = telemetry_source
        #: The record that honours keys and tombstones (this object's memory).
        self.idempotency_scope = f"synscope-{secrets.token_hex(16)}"
        #: Where usage telemetry goes (the adapter's `ingest_usage`).
        self.telemetry_sink: Callable[[dict[str, Any]], Any] | None = None
        self.faults: dict[str, list[str]] = {}
        self.plans: list[str] = []
        self.telemetry: list[str] = []
        self.pending_telemetry: deque[dict[str, Any]] = deque()
        #: Keys whose synthetic work actually ran (tests).
        self.executions: list[str] = []
        #: Requests exactly as received (tests check what reached the provider).
        self.received: list[dict[str, Any]] = []
        #: Pause points before execution, for deterministic interleaving.
        self.gates: list[tuple[asyncio.Event, asyncio.Event]] = []
        self._responses: dict[str, dict[str, Any]] = {}
        self._usage: dict[str, dict[str, Any]] = {}
        self._tombstones: set[str] = set()
        #: Calls of `complete` currently active per key (several may be).
        self._in_progress: dict[str, int] = {}

    def _fault(self, verb: str) -> str | None:
        pending = self.faults.get(verb) or []
        return pending.pop(0) if pending else None

    def gate(self) -> tuple[asyncio.Event, asyncio.Event]:
        pair = (asyncio.Event(), asyncio.Event())
        self.gates.append(pair)
        return pair

    # -- telemetry -------------------------------------------------------------

    def _configuration(self) -> dict[str, Any]:
        """What the provider executes and prices with, as of now."""
        return {name: getattr(self, name) for name in _CONFIGURATION}

    def usage_record(self, key: str, *, input_tokens: int, output_tokens: int,
                     outcome: str, seq: int = 1, statement_ref: str | None = None,
                     **overrides: Any) -> dict[str, Any]:
        """One provider-neutral usage record, priced by the provider itself
        (at its current configuration)."""
        return self._usage_record(self._configuration(), key, input_tokens=input_tokens,
                                  output_tokens=output_tokens, outcome=outcome, seq=seq,
                                  statement_ref=statement_ref, **overrides)

    @staticmethod
    def _usage_record(config: dict[str, Any], key: str, *, input_tokens: int,
                      output_tokens: int, outcome: str, seq: int = 1,
                      statement_ref: str | None = None, **overrides: Any) -> dict[str, Any]:
        record = {
            "source": config["telemetry_source"],
            "statement_ref": statement_ref or f"stmt-{key[4:20]}-{seq}",
            "request_key": key,
            "seq": seq,
            "provider": config["provider_id"],
            "model": config["model_id"],
            "price_version": config["price_version"],
            "usage": {"input_tokens": input_tokens, "output_tokens": output_tokens},
            "cost": input_tokens * config["input_rate"] + output_tokens * config["output_rate"],
            "outcome": outcome,
        }
        record.update(overrides)
        return record

    def _send(self, record: dict[str, Any]) -> bool:
        """Only acceptance or a duplicate acknowledges a usage record."""
        sink = self.telemetry_sink
        if sink is None:
            return False
        try:
            # Match the durable statement identity used by ingest_usage.
            body = json.dumps({"kind": "inference_usage", **record},
                              sort_keys=True, separators=(",", ":"))
            expected = "use_" + hashlib.sha256(body.encode()).hexdigest()[:32]
            reply = sink(record)
            return (isinstance(reply, dict) and reply.get("status") in ("accepted", "duplicate")
                    and reply.get("statement_id") == expected)
        except Exception:                # noqa: BLE001 - the sink is another component
            log.warning("synthetic provider: usage delivery failed; kept for redelivery",
                        exc_info=True)
            return False

    def _emit(self, record: dict[str, Any]) -> None:
        """Deliver now, or keep it queued until `emit_pending` delivers it:
        usage is never dropped (`retrieve` returns only the response, so
        the queue is its one copy)."""
        if not self._send(record):
            self.pending_telemetry.append(record)

    def emit_pending(self) -> int:
        """Try one pass, retain unacknowledged records and count deliveries."""
        delivered = 0
        for _ in range(len(self.pending_telemetry)):
            record = self.pending_telemetry[0]
            if self._send(record):
                self.pending_telemetry.popleft()
                delivered += 1
            else:
                self.pending_telemetry.rotate(-1)
        return delivered

    # -- the provider API --------------------------------------------------------

    def _execute(self, key: str, request: dict[str, Any],
                 config: dict[str, Any]) -> dict[str, Any]:
        """Run under `config`, the configuration at receipt (never the
        current one: the object may have been reconfigured meanwhile)."""
        self.executions.append(key)
        plan = self.plans.pop(0) if self.plans else "ok"
        tokens_in = synthetic_token_count(request["input"])
        limit = request["max_output_tokens"]
        tag = "syn-" + hashlib.sha256(key.encode()).hexdigest()[:12]
        if plan == "ok":
            n_out = min(limit, DEFAULT_OUTPUT_TOKENS)
            usage, outcome = (tokens_in, n_out), "succeeded"
        elif plan == "overrun":
            n_out = OVERRUN_OUTPUT_TOKENS
            usage, outcome = (tokens_in, n_out), "succeeded"
        elif plan == "free":
            n_out = min(limit, DEFAULT_OUTPUT_TOKENS)
            usage, outcome = (0, 0), "succeeded"
        elif plan == "failed_cost":
            usage, outcome = (tokens_in, 0), "failed"
        elif plan == "failed_zero":
            usage, outcome = (0, 0), "failed"
        else:
            raise ValueError(f"unknown synthetic plan {plan!r}")
        if outcome == "succeeded":
            words = [tag] + [f"w{i}" for i in range(1, n_out)]
            output, finish = " ".join(words[:max(n_out, 1)]), "stop"
        else:
            output, finish = None, "error"
        response = {"key": key, "outcome": outcome, "output": output, "finish_reason": finish,
                    "provider": config["provider_id"], "model": config["model_id"]}
        self._responses[key] = response
        record = self._usage_record(config, key, input_tokens=usage[0],
                                    output_tokens=usage[1], outcome=outcome)
        self._usage[key] = record
        mode = self.telemetry.pop(0) if self.telemetry else "now"
        if mode == "delayed":
            self.pending_telemetry.append(record)
        else:
            self._emit(record)
            if mode == "duplicate":
                self._emit(dict(record))
        return response

    async def complete(self, key: str, request: dict[str, Any]) -> dict[str, Any]:
        mode = self._fault("complete")
        if mode == "down":
            raise RpcError("unavailable", "synthetic provider outage")
        self.received.append({"key": key, **request})
        if key in self._tombstones:
            return {"key": key, "refused": "never_received"}
        if key not in self._responses:
            # Fixed at receipt: what this request runs, and is priced and
            # reported, under, whatever the object is reconfigured to while
            # it waits below.
            config = self._configuration()
            if request.get("model") != config["model_id"]:
                # Not a model this provider executes: never run.
                if key in self._in_progress:
                    # Another call for the key may still execute it: this
                    # one is refused without excluding the key.
                    raise RpcError("bad_request", "model not executed by this provider")
                self._tombstones.add(key)
                return {"key": key, "refused": "never_received"}
            # Counted, not a set: while ANY call for the key is active,
            # `retrieve` must answer `running`, never tombstone it.
            self._in_progress[key] = self._in_progress.get(key, 0) + 1
            try:
                if self.gates:
                    reached, release = self.gates.pop(0)
                    reached.set()
                    await release.wait()
                # Exclusion is rechecked after every pause: a key tombstoned
                # meanwhile is never executed.
                if key in self._tombstones:
                    return {"key": key, "refused": "never_received"}
                if key not in self._responses:
                    self._execute(key, request, config)
            finally:
                remaining = self._in_progress[key] - 1
                if remaining:
                    self._in_progress[key] = remaining
                else:
                    del self._in_progress[key]
        response = dict(self._responses[key])
        if mode == "lost":
            raise RpcError("timeout", "synthetic lost reply")
        return response

    async def retrieve(self, key: str) -> dict[str, Any]:
        if self._fault("retrieve") == "down":
            raise RpcError("unavailable", "synthetic provider outage")
        if key in self._responses:
            return {"state": "completed", "response": dict(self._responses[key])}
        if key in self._in_progress:
            return {"state": "running"}
        # Never received: tombstone first, so it can never run later.
        self._tombstones.add(key)
        return {"state": "not_received"}
