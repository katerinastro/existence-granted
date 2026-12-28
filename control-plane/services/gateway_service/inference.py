"""Universal Gateway: metered inference adapter (opt-in, synthetic, in-process).

What this is
------------
The first, offline integration of non-streaming inference with metered
settlement. A caller presents two credentials of ONE account and execution
(an `infer` token and a `balance_metered` token), names its paying wallet and
a request id, and sends a request. The Gateway enforces model, provider,
limit and stop policy, runs the request once through a provider, returns the
result privately to that caller, and lets Balance charge the verified cost.

Nothing here moves money or decides authority. It reuses, unchanged:

* Account & Authority for identity and permission (token introspection, the
  dedicated `balance_metered` grant, reservation, claim and settlement);
* Balance's metered coordinator (balance_service/metered.py) for the quote,
  wallet ownership, funds, hold, capture/void, release, receipts, incidents
  and audit events;
* common/metered_intent.py for the intent, dispatch and statement shapes.

`InferenceAdapter` is a `MeteringService` (the coordinator's service
contract) whose work is an inference call. `InferenceGateway` is the front
door. Provider details stay behind the adapter: Balance sees only an opaque
request reference, a dispatch reference and cost statements.

Off by default
--------------
Both classes refuse to exist unless `gateway.metered_inference` is the
boolean `true`, Balance metered settlement is enabled, and the mode is not
production. The provider must declare itself synthetic, and be the quote's
provider executing the quote's model at the quote's price version and
integer rates, reporting usage from a trusted source and naming its
idempotency scope. The shipped configuration enables none of it, and
nothing starts it.

Trusted origin
--------------
The source address that Auth checks against a token's IP binding comes
only from the transport, as a `RequestOrigin` passed beside the arguments
(like the kernel's CallContext). A `source_ip` argument is refused.

The quote (setup time only)
---------------------------
One immutable `InferenceQuote`: service, approved provider, model, input
and output token limits, exact price version and integer per-token rates,
asset, beneficiary and the authorized maximum. The maximum must be
enforceable: the cost of a request at both limits cannot exceed it. It is
persisted on first construction; a different quote under the same id is
refused. The matching Balance quote is registered by a setup caller
(`define_quote`); the request path holds no setup capability. Before
anything is recorded, the Gateway checks that Balance's quote of this id
names this adapter's service, asset, maximum and beneficiary (Balance
dispatches to, and authorizes against, the service of ITS quote); a
mismatch is refused. A dispatch that still disagrees is answered
`not_dispatched` (`unsupported_quote`) at zero cost.

Approved catalog (optional): further quotes offered beside the primary one
(`catalog=`), one per approved model, of the same service, provider and
asset. A new request is bound under the quote of the model it names, so one
account may choose another approved model per invocation without changing
its identity, wallet or earlier bindings. Catalog membership is fixed with
the quote (`inference_quote_catalog`) and gives every member the catalog's
execution key (`admission_key`), so concurrent unsent work for different
models of one catalog is admitted. A provider is connected only if it
executes every member exactly (a multi-model provider lists them in
`models`; see services/gateway_service/openrouter.py).

Every binding records the quote it was made under, and every request is
judged against that quote for good: its retries, its provider response, its
recovery, its usage evidence and the service its Balance record must name.
A later quote changes only new requests. A binding that Balance refused
before recording anything (insufficient funds, a gated service, ...) has
no Balance record; it is first submitted only while its quote is still the
one served, and is otherwise refused (`conflict`) before Balance records,
reserves or claims anything. A request Balance has already recorded is
dispatched under the quote it was bound under, provided the connected
provider executes that quote exactly. The Gateway refuses to start while
an unresolved Balance record of its requests could still be claimed under
a quote the provider does not execute (except one bound under a stored
quote no provider may execute any more: it is kept pending for an owner
decision, never claimed or repriced, while everything else proceeds; and
except while sends with an unknown outcome are outstanding: only their
provider scope may then be connected, so a request it does not execute is
kept pending, never reserved or claimed, rather than leaving no
configuration able to start). Two configurations of one database (e.g. two
processes opened under quotes no single provider executes, before either
had work) cannot both leave work undispatched: Balance asks the adapter, in
the transaction that would record a new request, whether one provider
could run it beside the service's bound, undispatched requests. The adapter
provides the new binding's execution key. Balance checks its index without
reading other quotes or calling back for each pending record.

A Gateway database serves ONE service, for good (`inference_store_service`,
bound when it is first opened, before any request; see
`InferenceAdapter._bind_service_in`). Quotes, providers, models and prices
may change; the service may not: opened for another service, the database
is refused before anything is written, so its history keeps its routing,
recovery and evidence review, and no second service id is claimed for it.

The provider's model, price version, rates, telemetry source and scope are
checked against the bound quote at setup, at dispatch and again just
before every send (a provider object is mutable). Each offered quote's rates
are bounded so that any usage the adapter accepts has a cost Balance can
settle (an overrun included). Stored quotes are decoded without re-applying
that bound to the past, so requests bound under an earlier quote keep their
status, receipt and recovery; their unrepresentable usage is rejected.

Every send is recorded with the provider id and idempotency scope that
receive it. Only a provider with that same id AND scope is asked what
became of it, and no other is connected while such a send's outcome is
unknown: another provider object, even under the same id, has none of the
records and would answer "never received" for work that ran. All sends
whose outcome is unknown share one scope: a send to another scope while
they are outstanding (another process's provider, or one replaced at run
time) is refused with the send record, and that dispatch is not sent
(`provider_scope_conflict`, at zero). The provider is asked at all only
for a dispatch Balance records as sent to this database
(`BalanceMetered.dispatcher_service`), by status, replay or review.

Request binding
---------------
`bind` records, once per (verified account, request id): the verified
execution, the paying wallet, the normalized request, its digest (over the
request, the verified context, the policy version and the quote) and a
random opaque `request_ref`. The ref is what Balance and Auth see; it says
nothing about the content. The `dispatch_id` the coordinator will derive
from the full metered intent is computed and stored with the binding, so
exactly one dispatch can ever run the request. The same id with a changed
request, wallet or execution is a conflict. Bindings are immutable.

Dispatch (durable, no blind resend)
-----------------------------------
`dispatch(d)` for a fresh, bound, policy-conforming dispatch records
`accepted`, reads the stop condition (Auth system state; unreachable counts
as stopped), and then, in one transaction, either `accepted ->
not_dispatched(stopped)` or `accepted -> sending`. Only the coroutine that
made `accepted -> sending` calls the provider, once. An answer already
recorded is returned as recorded; nothing is sent twice.

`status(d)` never sends. Unknown dispatch of a request bound HERE: a
`never_received` tombstone. Unknown dispatch not bound here: no answer (an
error; Balance keeps the hold), since another adapter may have run it. The
same holds for a recorded `not_dispatched` row whose request reference is not
bound here (a refused unbound dispatch, or a tombstone an earlier version
recorded): it is never repeated as a negative answer.

Supported configuration
-----------------------
Per Balance store, each inference service has ONE logical Gateway with ONE
durable request and evidence database. The database has a stable identity
(`inference_store_identity`, created with it; `recovery_owner`). The first
Balance coordinator that registers its adapter claims the service for it
(`metered_service_owners`, never reassigned). Supported: many accounts and
executions; distinct services (each with its own database, or a service
without this adapter) on one store and one coordinator; reopening the same
database after a restart, from any number of coordinators.

Not supported, and refused at runtime: a second, independent Gateway
database serving the same service on the same Balance store, and any other
instance registered under a service another database owns. Balance refuses
such a coordinator at construction, before it can record, reserve, claim,
dispatch, poll or settle anything (a coordinator built before the claim
never serves the service either). Concurrent setups serialize on Balance's
write lock: one claims, the other is refused. A claim is refused while
Balance holds unresolved records of the service that the database does not
bind: their ownership cannot be established, nothing is adopted, discarded
or reassigned, and moving a service to another database is an owner
decision (a migration), not something done at start. A copy of a database
file carries its identity; running copies side by side is not supported.

Upgrade from a store without ownership records: a database claims the
service only if every record of it that Balance holds is verifiably its own:
dispatched with this database recorded as the dispatcher, or not yet
dispatched and bound here. Records dispatched to another database or store,
to an unidentified one, or with no dispatcher recorded at all mean that
another store may have run the work, as where two databases served one
service before. In that case every database is refused at start with an
owner-action error before anything is claimed, accepted or changed.
Records, evidence, receipts and holds are kept as they are. Nothing is
recovered in part, assigned to the database that starts first or migrated:
an owner decision. Binding a request here does not establish that this
database ran its dispatch. A service that no store has claimed is served by
no coordinator, including coordinators built earlier.

Within that configuration, a database that owns no request of its service is
still refused (at start and at reconcile) while Balance holds a record
routed to its adapter that may still be reserved, claimed or dispatched but
is not bound in its database: driven from there, it would be authorized and
claimed, then refused and settled at zero without running. Recovery never
drives such a record: both the Gateway's `reconcile` and Balance's own
select only the database's own records (`binds_dispatch`, applied before the
batch limit), bounded per pass, from Balance's per-store cursor, and
reserve, hold, claim or dispatch one only if the connected provider executes
its bound quote (`executes_dispatch`); otherwise it stays pending.
Dispatched records are always polled, so verified usage settles whatever is
connected now. One Balance `reconcile` call drives at most `limit` records
across all of its groups (each owning database and the shared group), and
the groups take turns durably across restarts. The shared group's cursor is
per coordinator configuration, so a coordinator serving other services
never moves it.
`accepted` (the send never started): `not_dispatched(never_sent)`; the
compare-and-set means a late sender can no longer start. `sending` (the
outcome is unknown): the provider is asked to `retrieve`, which never
executes; "never received" there is permanent (the provider tombstones the
key), so `not_dispatched(provider_not_received)` is safe. Otherwise the
answer is `running` until usage evidence arrives. Only these paths answer
`not_dispatched`: each permanently excludes later execution.

Usage evidence
--------------
Provider-neutral usage records reach `ingest_usage`. Each is checked:
trusted source (configured now, or the one recorded with that dispatch's
send, which was trusted when it was sent, so a reconfiguration of trusted
sources never rejects the delayed usage or amendments of work already
sent), exact shape, a dispatch that was actually sent, the actual
provider and model, the price version, the usage dimensions and the
provider-stated cost against the cost derived from the integer rates of the
quote that dispatch is bound to. Accepted records are persisted and
deduplicated by content. Usage above the quote's token limits is still
verified usage: Balance charges it in full while its cost is within the
maximum, and opens an overrun incident only for a cost above it. The
provider's completion statement (`seq` 1) becomes the `final` statement;
anything else (later statements, a second completion statement, changed
content under a statement reference) is passed on as an amendment, which
the coordinator records as an incident and never charges. A final
statement that arrives after later ones still becomes the final one. Until
a completion statement is accepted, the cost is unknown and the hold stays.
Rejected records are kept (digest and reason only) for review.

Ordering assumptions
--------------------
* Auth's claim is the authorization ordering point (unchanged). The stop
  condition is read again immediately before the durable `sending` marker,
  including during recovery; a freeze committed after that read does not
  stop that one send.
* The provider honours its idempotency key and its tombstones (the synthetic
  provider does); without that, "not received" could not be trusted.
* Telemetry is trusted only from configured sources; a trusted source that
  reports wrong usage is not detectable here beyond the checks above.
* Request input is bounded before NFC normalization (its raw length, and
  runs of combining marks, per UAX #15), and its normalized size after.
"""

from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import logging
import re
import secrets
import sqlite3
import unicodedata
from collections.abc import Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from dataclasses import asdict, dataclass, fields
from pathlib import Path
from typing import Any, Protocol

from common.config import (
    BALANCE_METERED_CAPABILITY,
    Config,
    ConfigError,
    Role,
    balance_account_metered_enabled,
)
from common.dbutil import connect, transaction, utc_now
from services.evidence_changes import named_audit
from common.metered_intent import (
    ACTION_OUTCOMES,
    DISPATCH_FIELDS,
    InvalidMeteredIntent,
    answer_digest,
    dispatch_digest,
    dispatch_id,
)
from common.purchase_intent import SERVICE_ID_RE
from common.sockrpc import CallContext, RpcError
from common.transfer_intent import AMOUNT_MAX, ASSET_RE, ID_RE, REQUEST_ID_RE
from services.evidence_changes import install_changes, pending_notices
from services.balance_service.external_schema import _no_replace, _rowid_fixed

log = logging.getLogger(__name__)

GATEWAY_SECTION = "gateway"
GATEWAY_INFERENCE_FLAG = "metered_inference"
INFER_CAPABILITY = "infer"
POLICY_VERSION = 1
USABLE_STATES = frozenset({"ACTIVE", "THROTTLED"})

REQUEST_FIELDS = ("model", "input", "max_output_tokens")
MAX_INPUT_CHARS = 16_384
#: Raw (pre-normalization) input bound: room for decomposed text whose NFC
#: form is within MAX_INPUT_CHARS, checked before any normalization work.
MAX_RAW_INPUT_CHARS = 4 * MAX_INPUT_CHARS
#: Longest run of non-starters accepted (UAX #15 stream-safe text format).
MAX_COMBINING_RUN = 30
TOKENS_MAX = 2**31 - 1
USAGE_FIELDS = ("input_tokens", "output_tokens")
TELEMETRY_FIELDS = (
    "source", "statement_ref", "request_key", "seq", "provider", "model",
    "price_version", "usage", "cost", "outcome",
)
RESPONSE_FIELDS = ("key", "outcome", "output", "finish_reason", "provider", "model")
FINISH_REASONS = ("stop", "length", "error")

#: A model id: one lowercase name, or a slash-qualified `vendor/name` (the
#: OpenRouter-compatible form, e.g. `fixture-vendor/text-small`). Exactly
#: one optional slash; no spaces, upper case, `..` segments or empty parts.
_MODEL_RE = re.compile(
    r"^[a-z0-9][a-z0-9._\-]{0,63}(?:/[a-z0-9][a-z0-9._\-]{0,63})?$")
#: A provider generation id (OpenRouter-compatible: `gen-...`).
_GENERATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_\-:.]{0,127}$")
#: Caller-supplied arguments common to every verb. The source address is
#: NOT one of them: it comes only from the transport (RequestOrigin).
_COMMON_ARGS = frozenset({"infer_token", "metered_token"})


class InvalidInferenceRequest(ValueError):
    """The request is malformed. Nothing was recorded."""


class BindingConflict(ValueError):
    """The request id is already bound to a different request."""


def gateway_inference_enabled(config: Config) -> bool:
    """True only if `gateway.metered_inference` is the boolean true and
    Balance metered settlement is enabled. Never raises."""
    section = config.raw.get(GATEWAY_SECTION)
    if not isinstance(section, dict) or section.get(GATEWAY_INFERENCE_FLAG) is not True:
        return False
    return balance_account_metered_enabled(config)


def check_gateway_inference_config(config: Config) -> None:
    """Fail closed: disabled, or production (this path is synthetic only)."""
    if not gateway_inference_enabled(config):
        raise ConfigError(
            f"Gateway metered inference is not enabled ({GATEWAY_SECTION}."
            f"{GATEWAY_INFERENCE_FLAG} and balance.account_metered must both be true)"
        )
    if config.is_production:
        raise ConfigError("Gateway metered inference is synthetic only; refused in production")


def _canonical(body: Any) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def _is_int(value: Any, low: int, high: int) -> bool:
    return type(value) is int and low <= value <= high


def token_count(text: str) -> int:
    """The Gateway's token count for policy limits (synthetic: words)."""
    return len(text.split())


# --------------------------------------------------------------------------
# Quote, request and policy
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class InferenceQuote:
    quote_id: str
    service_id: str
    provider_id: str
    model_id: str
    max_input_tokens: int
    max_output_tokens: int
    price_version: str
    input_rate: int
    output_rate: int
    asset_code: str
    max_cost: int
    beneficiary_account_id: str

    def __post_init__(self) -> None:
        self._check_fields()
        self.check_offerable()

    def rates_fit(self) -> bool:
        return self.cost(TOKENS_MAX, TOKENS_MAX) <= AMOUNT_MAX

    def check_offerable(self) -> None:
        """Whether new requests may be offered under this quote."""
        if not self.rates_fit():
            # Usage beyond the token limits is still verified usage (an
            # overrun Balance must record and charge up to the maximum).
            # Every usage the adapter accepts as well-formed must therefore
            # have a cost Balance can represent, or genuine overrun evidence
            # would be unsettleable and the hold would stay pending.
            # (Applies to quotes offered now; see `stored`.)
            raise ValueError("the rates are too high: verified usage could cost more "
                             "than can be settled")

    @classmethod
    def stored(cls, body: Any) -> InferenceQuote:
        """A quote persisted earlier, decoded for the requests bound under
        it. Its fields are checked as when it was offered, but the rate
        bound on NEW quotes is not re-applied: a quote stored before that
        bound stays readable, so its requests keep their status, receipt and
        recovery. Usage whose cost it cannot represent is rejected per
        record (see `_check_record`); representable usage still settles."""
        names = [f.name for f in fields(cls)]
        if not isinstance(body, dict) or set(body) != set(names):
            raise ValueError("a stored quote has exactly the quote fields")
        quote = object.__new__(cls)
        for name in names:
            object.__setattr__(quote, name, body[name])
        quote._check_fields()
        return quote

    def _check_fields(self) -> None:
        for name in ("quote_id", "price_version", "beneficiary_account_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not ID_RE.fullmatch(value):
                raise ValueError(f"{name} is malformed")
        for name in ("service_id", "provider_id"):
            value = getattr(self, name)
            if not isinstance(value, str) or not SERVICE_ID_RE.fullmatch(value):
                raise ValueError(f"{name} is malformed")
        if not isinstance(self.model_id, str) or not _MODEL_RE.fullmatch(self.model_id):
            raise ValueError("model_id is malformed")
        if not isinstance(self.asset_code, str) or not ASSET_RE.fullmatch(self.asset_code):
            raise ValueError("asset_code is malformed")
        for name in ("max_input_tokens", "max_output_tokens"):
            if not _is_int(getattr(self, name), 1, TOKENS_MAX):
                raise ValueError(f"{name} must be a positive integer")
        for name in ("input_rate", "output_rate"):
            if not _is_int(getattr(self, name), 0, AMOUNT_MAX):
                raise ValueError(f"{name} must be a non-negative integer of subunits")
        if not _is_int(self.max_cost, 1, AMOUNT_MAX):
            raise ValueError("max_cost must be a positive integer of subunits")
        if self.cost(self.max_input_tokens, self.max_output_tokens) > self.max_cost:
            raise ValueError("the maximum is not enforceable: the limits can cost more")

    def cost(self, input_tokens: int, output_tokens: int) -> int:
        """Exact integer cost of the given usage at this quote's price."""
        return input_tokens * self.input_rate + output_tokens * self.output_rate

    def body(self) -> dict[str, Any]:
        return asdict(self)

    @property
    def digest(self) -> str:
        return hashlib.sha256(_canonical({"kind": "inference_quote", **self.body()}).encode()
                              ).hexdigest()


def _overlong_combining_run(text: str) -> bool:
    """UAX #15 counts non-starters after decomposition. Decompose just one
    character at a time, never an unchecked run. Keep the original text
    for the actual NFC conversion and for the normalized-size check."""
    run = 0
    for char in text:
        if char.isascii():
            run = 0
            continue
        for part in unicodedata.normalize("NFKD", char):
            if unicodedata.combining(part):
                run += 1
                if run > MAX_COMBINING_RUN:
                    return True
            else:
                run = 0
    return False


def normalize_request(raw: Any) -> dict[str, Any]:
    """A validated copy with exactly REQUEST_FIELDS (input NFC-normalized)."""
    if not isinstance(raw, dict) or set(raw) != set(REQUEST_FIELDS):
        raise InvalidInferenceRequest(
            "request must have exactly model, input and max_output_tokens")
    model = raw["model"]
    if not isinstance(model, str) or not _MODEL_RE.fullmatch(model):
        raise InvalidInferenceRequest("model is malformed")
    text = raw["input"]
    if not isinstance(text, str):
        raise InvalidInferenceRequest("input must be text")
    # Bounded BEFORE normalization: canonical reordering of a run of
    # combining marks costs time quadratic in its length, synchronously, on
    # the loop that also runs recovery. The raw text is bounded in length,
    # and no run of non-starters may exceed the stream-safe limit (UAX #15);
    # the normalized text is then checked against the policy size below.
    if len(text) > MAX_RAW_INPUT_CHARS or _overlong_combining_run(text):
        raise InvalidInferenceRequest("input is empty, too long or not text")
    text = unicodedata.normalize("NFC", text)
    if not 0 < len(text) <= MAX_INPUT_CHARS or "\x00" in text or token_count(text) == 0:
        raise InvalidInferenceRequest("input is empty, too long or not text")
    limit = raw["max_output_tokens"]
    if not _is_int(limit, 1, TOKENS_MAX):
        raise InvalidInferenceRequest("max_output_tokens must be a positive integer")
    return {"model": model, "input": text, "max_output_tokens": limit}


def policy_refusal(quote: InferenceQuote, request: dict[str, Any]) -> str | None:
    """Why policy forbids running this request under this quote, or None."""
    if request["model"] != quote.model_id:
        return "model_not_allowed"
    if token_count(request["input"]) > quote.max_input_tokens:
        return "input_too_large"
    if request["max_output_tokens"] > quote.max_output_tokens:
        return "output_limit_exceeded"
    return None


def request_digest(quote: InferenceQuote, *, account_id: str, execution_id: str,
                   request_id: str, payer_account_id: str,
                   request: dict[str, Any]) -> str:
    body = {
        "kind": "inference_request", "policy": POLICY_VERSION, "quote": quote.digest,
        "account_id": account_id, "execution_id": execution_id, "request_id": request_id,
        "payer_account_id": payer_account_id, "request": request,
    }
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


# --------------------------------------------------------------------------
# Durable records
# --------------------------------------------------------------------------

SCHEMA: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS inference_quote (
        quote_id   TEXT PRIMARY KEY,
        digest     TEXT NOT NULL,
        body       TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS inference_requests (
        account_id       TEXT NOT NULL,
        request_id       TEXT NOT NULL,
        execution_id     TEXT NOT NULL,
        payer_account_id TEXT NOT NULL,
        quote_id         TEXT NOT NULL REFERENCES inference_quote(quote_id),
        request_ref      TEXT NOT NULL UNIQUE,
        request_digest   TEXT NOT NULL,
        dispatch_id      TEXT NOT NULL UNIQUE,
        body             TEXT NOT NULL,
        created_at       TEXT NOT NULL,
        PRIMARY KEY (account_id, request_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS inference_dispatches (
        dispatch_id     TEXT PRIMARY KEY,
        dispatch_digest TEXT NOT NULL,
        request_ref     TEXT NOT NULL,
        state           TEXT NOT NULL CHECK (state IN
                        ('not_dispatched', 'accepted', 'sending', 'completed')),
        reason          TEXT,
        created_at      TEXT NOT NULL,
        updated_at      TEXT NOT NULL,
        CHECK ((state = 'not_dispatched') = (reason IS NOT NULL))
    )
    """,
    # One dispatch that may run per request reference.
    """
    CREATE UNIQUE INDEX IF NOT EXISTS ux_inference_one_dispatch
    ON inference_dispatches(request_ref) WHERE state != 'not_dispatched'
    """,
    # Who received each send: the provider and the idempotency scope that
    # honours its key and tombstone. Only that scope may be asked about it.
    """
    CREATE TABLE IF NOT EXISTS inference_sends (
        dispatch_id    TEXT PRIMARY KEY REFERENCES inference_dispatches(dispatch_id),
        provider_id    TEXT NOT NULL,
        provider_scope TEXT NOT NULL,
        created_at     TEXT NOT NULL
    )
    """,
    # An already running writer that omits the source must roll back its
    # sending transition before it calls the provider.
    """
    CREATE TRIGGER IF NOT EXISTS inference_sending_requires_source
    BEFORE UPDATE OF state ON inference_dispatches
    WHEN NEW.state = 'sending' AND NOT EXISTS (
        SELECT 1 FROM inference_send_sources WHERE dispatch_id = NEW.dispatch_id)
    BEGIN SELECT RAISE(ABORT, 'send requires recorded telemetry source'); END
    """,
    # The telemetry source the provider reported from when it received each
    # send (checked trusted just before, `provider_mismatch`), recorded with
    # the send: that dispatch's usage, delayed or amended, stays acceptable
    # from it after a reconfiguration of the trusted sources (`_check_record`).
    """
    CREATE TABLE IF NOT EXISTS inference_send_sources (
        dispatch_id      TEXT PRIMARY KEY REFERENCES inference_sends(dispatch_id),
        telemetry_source TEXT NOT NULL,
        created_at       TEXT NOT NULL
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS inference_send_sources_with_send
    BEFORE INSERT ON inference_send_sources
    WHEN NOT EXISTS (SELECT 1 FROM inference_dispatches
                     WHERE dispatch_id = NEW.dispatch_id AND state = 'accepted')
      OR NOT EXISTS (SELECT 1 FROM inference_sends WHERE dispatch_id = NEW.dispatch_id)
    BEGIN SELECT RAISE(ABORT, 'a send source is recorded only with its send'); END
    """,
    """
    CREATE TABLE IF NOT EXISTS inference_results (
        dispatch_id   TEXT PRIMARY KEY REFERENCES inference_dispatches(dispatch_id),
        outcome       TEXT NOT NULL CHECK (outcome IN ('succeeded', 'failed')),
        output        TEXT,
        finish_reason TEXT NOT NULL,
        created_at    TEXT NOT NULL,
        CHECK ((outcome = 'succeeded') = (output IS NOT NULL))
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS usage_evidence (
        statement_id   TEXT PRIMARY KEY,
        dispatch_id    TEXT NOT NULL REFERENCES inference_dispatches(dispatch_id),
        source         TEXT NOT NULL,
        statement_ref  TEXT NOT NULL,
        seq            INTEGER NOT NULL CHECK (typeof(seq) = 'integer' AND seq >= 1),
        role           TEXT NOT NULL CHECK (role IN ('final', 'additional', 'conflicting')),
        input_tokens   INTEGER NOT NULL
                       CHECK (typeof(input_tokens) = 'integer' AND input_tokens >= 0),
        output_tokens  INTEGER NOT NULL
                       CHECK (typeof(output_tokens) = 'integer' AND output_tokens >= 0),
        price_version  TEXT NOT NULL,
        actual_cost    INTEGER NOT NULL
                       CHECK (typeof(actual_cost) = 'integer' AND actual_cost >= 0),
        action_outcome TEXT NOT NULL CHECK (action_outcome IN ('succeeded', 'failed')),
        created_at     TEXT NOT NULL,
        CHECK (role != 'final' OR seq = 1)
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS ux_usage_one_final
    ON usage_evidence(dispatch_id) WHERE role = 'final'
    """,
    "CREATE INDEX IF NOT EXISTS ix_inference_requests_quote ON inference_requests(quote_id)",
    # Every read of one dispatch's evidence (status, review, ingestion) is a
    # seek of this index in statement order, never a walk of other
    # dispatches' evidence.
    """
    CREATE INDEX IF NOT EXISTS ix_usage_evidence_dispatch
    ON usage_evidence(dispatch_id, seq)
    """,
    # The sends whose outcome is unknown, read at every send and start.
    """
    CREATE INDEX IF NOT EXISTS ix_inference_dispatches_sending
    ON inference_dispatches(state) WHERE state = 'sending'
    """,
    """
    CREATE TABLE IF NOT EXISTS evidence_rejections (
        rejection_id TEXT PRIMARY KEY,
        reason       TEXT NOT NULL,
        request_key  TEXT,
        created_at   TEXT NOT NULL
    )
    """,
    # Where recovery of this database's own Balance records last stopped (a
    # metered_requests rowid), kept across restarts. A position only: it
    # never decides what is driven or how.
    # This database's stable identity, created once with it: the one Gateway
    # store that owns its service's records in Balance (`recovery_owner`).
    # Reopening the database after a restart is the same owner.
    """
    CREATE TABLE IF NOT EXISTS inference_store_identity (
        balance_pin TEXT NOT NULL,
        singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
        store_id   TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    # The one inference service this database serves, bound when the
    # database is first opened, before its first request. Its requests,
    # dispatches and evidence are Balance's records of that service, and
    # only that service's owning store may answer for or review them.
    """
    CREATE TABLE IF NOT EXISTS inference_store_service (
        singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
        service_id TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS inference_dispatches_created
    BEFORE INSERT ON inference_dispatches
    WHEN NEW.state NOT IN ('accepted', 'not_dispatched')
    BEGIN SELECT RAISE(ABORT, 'a dispatch is recorded as accepted or refused first'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS inference_dispatches_transitions
    BEFORE UPDATE ON inference_dispatches
    WHEN NOT ((OLD.state = 'accepted' AND NEW.state IN ('sending', 'not_dispatched'))
              OR (OLD.state = 'sending' AND NEW.state IN ('completed', 'not_dispatched')))
      OR NEW.dispatch_id IS NOT OLD.dispatch_id
      OR NEW.dispatch_digest IS NOT OLD.dispatch_digest
      OR NEW.request_ref IS NOT OLD.request_ref OR NEW.created_at IS NOT OLD.created_at
    BEGIN SELECT RAISE(ABORT, 'invalid inference dispatch transition'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS inference_dispatches_evidence_means_sent
    BEFORE UPDATE ON inference_dispatches
    WHEN NEW.state = 'not_dispatched'
      AND EXISTS (SELECT 1 FROM usage_evidence WHERE dispatch_id = NEW.dispatch_id)
    BEGIN SELECT RAISE(ABORT, 'a dispatch with usage evidence was dispatched'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS inference_sends_from_accepted
    BEFORE INSERT ON inference_sends
    WHEN NOT EXISTS (SELECT 1 FROM inference_dispatches
                     WHERE dispatch_id = NEW.dispatch_id AND state = 'accepted')
    BEGIN SELECT RAISE(ABORT, 'a send is recorded only for an accepted dispatch'); END
    """,
    # While a send's outcome is unknown, only the provider scope that
    # received it can resolve it; so every send whose outcome is unknown
    # goes to ONE provider id and scope, whichever process or provider
    # object records it (one scope can always resolve all of them).
    #
    "DROP TRIGGER IF EXISTS inference_sends_one_outstanding_scope",
    "DROP TRIGGER IF EXISTS inference_sends_one_outstanding_scope_seek",
    """CREATE TABLE IF NOT EXISTS inference_scope_pins (
       dispatch_id TEXT PRIMARY KEY REFERENCES inference_sends(dispatch_id)) WITHOUT ROWID""",
    """CREATE TRIGGER IF NOT EXISTS inference_pin_send AFTER UPDATE OF state ON inference_dispatches
       WHEN NEW.state='sending'
       BEGIN INSERT INTO inference_scope_pins VALUES(NEW.dispatch_id); END""",
    "DROP TRIGGER IF EXISTS inference_unpin_result",
    "DROP TRIGGER IF EXISTS inference_keep_unknown",
    """CREATE TRIGGER IF NOT EXISTS inference_unpin_result AFTER UPDATE OF state ON inference_dispatches
       WHEN NEW.state='not_dispatched' OR (NEW.state='completed' AND (
            (NOT EXISTS (SELECT 1 FROM inference_provider_generations WHERE dispatch_id=NEW.dispatch_id)
             AND NOT EXISTS (SELECT 1 FROM inference_send_scale WHERE dispatch_id=NEW.dispatch_id))
            OR EXISTS (SELECT 1 FROM usage_evidence u JOIN inference_provider_generations g
                       ON u.dispatch_id=g.dispatch_id AND u.statement_ref=g.generation_id
                       WHERE u.dispatch_id=NEW.dispatch_id AND u.role='final')))
       BEGIN DELETE FROM inference_scope_pins WHERE dispatch_id=NEW.dispatch_id; END""",
    """CREATE TRIGGER IF NOT EXISTS inference_unpin_usage AFTER INSERT ON usage_evidence
       WHEN NEW.role='final' AND EXISTS (SELECT 1 FROM inference_provider_generations
         WHERE dispatch_id=NEW.dispatch_id AND generation_id=NEW.statement_ref)
       BEGIN DELETE FROM inference_scope_pins WHERE dispatch_id=NEW.dispatch_id; END""",
    """CREATE TRIGGER IF NOT EXISTS inference_keep_unknown BEFORE DELETE ON inference_scope_pins
       WHEN EXISTS (SELECT 1 FROM inference_dispatches WHERE dispatch_id=OLD.dispatch_id
                    AND (state='sending' OR (state='completed' AND (EXISTS (
                      SELECT 1 FROM inference_provider_generations WHERE dispatch_id=OLD.dispatch_id)
                      OR EXISTS (SELECT 1 FROM inference_send_scale WHERE dispatch_id=OLD.dispatch_id))))) AND NOT EXISTS (
           SELECT 1 FROM usage_evidence u JOIN inference_provider_generations g
           ON u.dispatch_id=g.dispatch_id AND u.statement_ref=g.generation_id
           WHERE u.dispatch_id=OLD.dispatch_id AND u.role='final')
       BEGIN SELECT RAISE(ABORT, 'unknown send must remain pinned'); END""",
    """CREATE TRIGGER IF NOT EXISTS inference_pin_fixed BEFORE UPDATE ON inference_scope_pins
       BEGIN SELECT RAISE(ABORT, 'scope pins cannot be reassigned'); END""",
    """CREATE TRIGGER IF NOT EXISTS inference_sends_scope_guard BEFORE INSERT ON inference_sends
       WHEN EXISTS (SELECT 1 FROM (SELECT s.provider_id, s.provider_scope
           FROM inference_scope_pins p CROSS JOIN inference_sends s ON s.dispatch_id=p.dispatch_id
           LIMIT 1) o WHERE o.provider_id IS NOT NEW.provider_id OR o.provider_scope IS NOT NEW.provider_scope)
       BEGIN SELECT RAISE(ABORT, 'sends with an unknown outcome are outstanding with another provider scope'); END""",
    """
    CREATE TRIGGER IF NOT EXISTS inference_dispatches_send_recorded
    BEFORE UPDATE ON inference_dispatches
    WHEN NEW.state = 'sending' AND NOT EXISTS (
        SELECT 1 FROM inference_sends WHERE dispatch_id = NEW.dispatch_id)
    BEGIN SELECT RAISE(ABORT, 'a send records the provider scope that receives it'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS inference_results_for_sent
    BEFORE INSERT ON inference_results
    WHEN NOT EXISTS (SELECT 1 FROM inference_dispatches
                     WHERE dispatch_id = NEW.dispatch_id AND state = 'sending')
    BEGIN SELECT RAISE(ABORT, 'a result needs a sent dispatch'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS usage_evidence_for_sent
    BEFORE INSERT ON usage_evidence
    WHEN NOT EXISTS (SELECT 1 FROM inference_dispatches
                     WHERE dispatch_id = NEW.dispatch_id AND state IN ('sending', 'completed'))
    BEGIN SELECT RAISE(ABORT, 'usage evidence needs a sent dispatch'); END
    """,
    *(
        f"""
        CREATE TRIGGER IF NOT EXISTS {table}_no_{verb.lower()}
        BEFORE {verb} ON {table}
        BEGIN SELECT RAISE(ABORT, '{table} rows are immutable'); END
        """
        for table in ("inference_quote", "inference_requests", "inference_sends",
                      "inference_send_sources", "inference_results", "usage_evidence",
                      "evidence_rejections", "inference_store_identity",
                      "inference_store_service")
        for verb in ("UPDATE", "DELETE")
    ),
    """
    CREATE TRIGGER IF NOT EXISTS inference_dispatches_no_delete
    BEFORE DELETE ON inference_dispatches
    BEGIN SELECT RAISE(ABORT, 'inference_dispatches rows cannot be deleted'); END
    """,
    # A conflicting insert (its keys, or an existing row's rowid) is
    # refused: SQLite's REPLACE would otherwise delete the existing row
    # without its delete guard (recursive triggers are off on every
    # connection, dbutil.connect), changing an identity, a binding, a send's
    # scope or a dispatch's state. Balance's rule (external_schema).
    *_no_replace("inference_store_identity", "singleton = NEW.singleton"),
    *_no_replace("inference_store_service", "singleton = NEW.singleton"),
    *_no_replace("inference_quote", "quote_id = NEW.quote_id"),
    *_no_replace("inference_requests",
                 "(account_id = NEW.account_id AND request_id = NEW.request_id) "
                 "OR request_ref = NEW.request_ref OR dispatch_id = NEW.dispatch_id"),
    *_no_replace("inference_dispatches", "dispatch_id = NEW.dispatch_id "
                 "OR (NEW.state != 'not_dispatched' AND state != 'not_dispatched' "
                 "AND request_ref = NEW.request_ref)"),
    _rowid_fixed("inference_dispatches"),
    *_no_replace("inference_sends", "dispatch_id = NEW.dispatch_id"),
    *_no_replace("inference_send_sources", "dispatch_id = NEW.dispatch_id"),
    *_no_replace("inference_results", "dispatch_id = NEW.dispatch_id"),
    *_no_replace("usage_evidence", "statement_id = NEW.statement_id "
                 "OR (NEW.role = 'final' AND role = 'final' AND dispatch_id = NEW.dispatch_id)"),
    *_no_replace("evidence_rejections", "rejection_id = NEW.rejection_id"),
    # The approved catalog each multi-model quote was first offered in (its
    # admission key, `admission_key`), fixed with the quote: a quote offered
    # alone keeps its own execution key for good, and a catalog quote keeps
    # its catalog's. A quote id offered in another catalog is refused.
    """
    CREATE TABLE IF NOT EXISTS inference_quote_catalog (
        quote_id       TEXT PRIMARY KEY REFERENCES inference_quote(quote_id),
        catalog_digest TEXT NOT NULL CHECK (length(catalog_digest) = 64),
        created_at     TEXT NOT NULL
    )
    """,
    *(
        f"""
        CREATE TRIGGER IF NOT EXISTS inference_quote_catalog_no_{verb.lower()}
        BEFORE {verb} ON inference_quote_catalog
        BEGIN SELECT RAISE(ABORT, 'inference_quote_catalog rows are immutable'); END
        """
        for verb in ("UPDATE", "DELETE")
    ),
    *_no_replace("inference_quote_catalog", "quote_id = NEW.quote_id"),
    # A provider generation id captured for a send (an OpenRouter-compatible
    # `gen-...` id), recorded once, as soon as the integration learns it, so
    # recovery can look the generation up after a lost reply or a restart
    # without resending (`record_generation`, `generation_of`).
    """
    CREATE TABLE IF NOT EXISTS inference_provider_generations (
        dispatch_id   TEXT PRIMARY KEY REFERENCES inference_sends(dispatch_id),
        generation_id TEXT NOT NULL,
        created_at    TEXT NOT NULL
    )
    """,
    *(
        f"""
        CREATE TRIGGER IF NOT EXISTS inference_provider_generations_no_{verb.lower()}
        BEFORE {verb} ON inference_provider_generations
        BEGIN SELECT RAISE(ABORT, 'inference_provider_generations rows are immutable'); END
        """
        for verb in ("UPDATE", "DELETE")
    ),
    *_no_replace("inference_provider_generations", "dispatch_id = NEW.dispatch_id"),
    """CREATE TRIGGER IF NOT EXISTS inference_unpin_generation
       AFTER INSERT ON inference_provider_generations
       WHEN EXISTS (SELECT 1 FROM usage_evidence WHERE dispatch_id=NEW.dispatch_id
                    AND role='final' AND statement_ref=NEW.generation_id)
       BEGIN DELETE FROM inference_scope_pins WHERE dispatch_id=NEW.dispatch_id; END""",
    # A quote records the subunit rates, but the provider's original decimal
    # scale cannot be reconstructed from them when prices change.
    """CREATE TABLE IF NOT EXISTS inference_send_scale (
        dispatch_id TEXT PRIMARY KEY REFERENCES inference_sends(dispatch_id),
        scale TEXT NOT NULL
    )""",
    """CREATE TRIGGER IF NOT EXISTS inference_scale_at_send BEFORE INSERT ON inference_send_scale
       WHEN NOT EXISTS (SELECT 1 FROM inference_sends s JOIN inference_dispatches d
         ON d.dispatch_id=s.dispatch_id WHERE s.dispatch_id=NEW.dispatch_id AND d.state='accepted')
       BEGIN SELECT RAISE(ABORT, 'scale must be recorded with send'); END""",
    *_no_replace("inference_send_scale", "dispatch_id = NEW.dispatch_id"),
    *(f"""CREATE TRIGGER IF NOT EXISTS inference_scale_no_{verb} BEFORE {verb}
          ON inference_send_scale BEGIN SELECT RAISE(ABORT, 'immutable scale'); END"""
      for verb in ("UPDATE", "DELETE")),
)


class InferenceProvider(Protocol):
    """What the adapter needs from a provider (see
    services/synthetic_service/inference_provider.py for the contract).

    `model_id`, `price_version`, `input_rate` and `output_rate` are what the
    provider actually executes and prices with, and `telemetry_source` is
    where its usage comes from; the adapter connects a provider, and sends
    it a request, only if all of them are the bound quote's (and the source
    is trusted), so nothing runs whose response or usage would be rejected.
    The provider executes, prices and reports a received request under the
    configuration it had at receipt (the one checked just before the send),
    and refuses, without running it, a request for a model it does not
    execute: reconfiguring it while a request waits changes later ones only.

    `idempotency_scope` names the record in which the provider honours its
    keys and tombstones. A send is recorded with it, and only a provider of
    the same id AND scope is asked what became of that send: another one,
    even under the same id, would answer "never received" for work that
    ran."""

    provider_id: str
    model_id: str
    price_version: str
    input_rate: int
    output_rate: int
    telemetry_source: str
    idempotency_scope: str
    synthetic: bool

    async def complete(self, key: str, request: dict[str, Any]) -> dict[str, Any]: ...

    async def retrieve(self, key: str) -> dict[str, Any]: ...


def _model_terms(provider: Any, model_id: str) -> tuple[Any, Any, Any, Any]:
    """(model, price version, input rate, output rate) that `provider`
    CURRENTLY executes `model_id` at. A single-model provider (the
    synthetic one) states them as attributes; a multi-model integration
    (the OpenRouter-compatible one) states them per approved model in its
    `models` mapping (model id -> object with `price_version`,
    `input_rate`, `output_rate`). A model it does not list: all None."""
    models = getattr(provider, "models", None)
    if models is None:
        return (getattr(provider, "model_id", None), getattr(provider, "price_version", None),
                getattr(provider, "input_rate", None), getattr(provider, "output_rate", None))
    terms = models.get(model_id) if isinstance(models, Mapping) else None
    if terms is None:
        return (None, None, None, None)
    return (model_id, getattr(terms, "price_version", None),
            getattr(terms, "input_rate", None), getattr(terms, "output_rate", None))


def _execution_terms(quote: InferenceQuote | InferenceProvider) -> tuple[Any, ...]:
    """What a provider must match to execute requests bound under `quote`
    (`provider_mismatch`, apart from the configuration's own telemetry
    source and scope): one provider configuration executes two quotes
    exactly when their terms are equal. For a multi-model provider: its
    provider id and the sorted terms of every model it lists."""
    models = getattr(quote, "models", None)
    if not isinstance(quote, InferenceQuote) and isinstance(models, Mapping):
        return (quote.provider_id, tuple(sorted(
            (str(m), *_model_terms(quote, m)[1:]) for m in models)))
    return (quote.provider_id, quote.model_id, quote.price_version, quote.input_rate,
            quote.output_rate)


def catalog_digest(quotes: Sequence[InferenceQuote]) -> str:
    """The execution key of an approved catalog (several models of ONE
    provider offered together): one provider configuration that executes
    every member runs any of their requests. Balance's admission check
    then admits concurrent unsent work for different models of the same
    catalog, and still refuses work no single configuration could run."""
    terms = sorted(list(_execution_terms(q)) for q in quotes)
    return hashlib.sha256(_canonical({"kind": "inference_catalog", "terms": terms}).encode()
                          ).hexdigest()


def provider_mismatch(provider: Any, quote: InferenceQuote,
                      trusted_sources: frozenset[str]) -> str | None:
    """Why `provider` cannot execute requests bound under `quote` (its
    response or usage would be rejected), or None. Read from the provider's
    CURRENT configuration: it is checked at setup, at dispatch and again
    immediately before every send, since a provider object is mutable."""
    if getattr(provider, "synthetic", False) is not True:
        return "only a synthetic provider may be connected"
    if getattr(provider, "provider_id", None) != quote.provider_id:
        return "the provider is not the quote's approved provider"
    model, price_version, input_rate, output_rate = _model_terms(provider, quote.model_id)
    if model != quote.model_id:
        return "the provider does not execute the quote's model"
    if price_version != quote.price_version:
        return "the provider does not price at the quote's price version"
    for name, rate in (("input_rate", input_rate), ("output_rate", output_rate)):
        # The provider states the cost of its usage at its own rates; any
        # other rate makes every genuine statement a cost mismatch.
        if type(rate) is not int or rate != getattr(quote, name):
            return f"the provider does not price at the quote's {name}"
    source = getattr(provider, "telemetry_source", None)
    if not isinstance(source, str) or source not in trusted_sources:
        return "the provider's telemetry source is not a trusted source"
    scope = getattr(provider, "idempotency_scope", None)
    if not isinstance(scope, str) or not ID_RE.fullmatch(scope):
        return "the provider must name its idempotency scope"
    return None


# --------------------------------------------------------------------------
# The adapter: a trusted metering service whose work is one inference call
# --------------------------------------------------------------------------


class InferenceAdapter:
    requires_ledger_pin = True
    RETRIEVE_TIMEOUT = 2.0

    def __init__(
        self,
        db_path: str | Path,
        config: Config,
        *,
        quote: InferenceQuote,
        provider: InferenceProvider,
        authority: Any,
        trusted_sources: frozenset[str],
        catalog: Sequence[InferenceQuote] = (),
    ) -> None:
        """`quote` is the primary offered quote. `catalog` lists the other
        approved quotes offered beside it, one per approved model, of the
        same service, provider and asset: a request names its model and is
        bound under that model's quote, for good. Empty (the default): the
        single-quote Gateway, unchanged."""
        check_gateway_inference_config(config)
        offered = (quote, *catalog)
        if not all(isinstance(q, InferenceQuote) for q in offered):
            raise ConfigError("the inference quote must be an InferenceQuote")
        for q in offered:
            try:
                # The configured quote is offered to new requests: the bound on
                # offered quotes applies (also to one decoded with `stored`).
                q.check_offerable()
            except ValueError as exc:
                raise ConfigError(str(exc)) from None
        if (len({q.model_id for q in offered}) != len(offered)
                or len({q.quote_id for q in offered}) != len(offered)):
            raise ConfigError("an approved catalog offers each model and quote id once")
        if any((q.service_id, q.provider_id, q.asset_code) != (
                quote.service_id, quote.provider_id, quote.asset_code) for q in offered):
            raise ConfigError("an approved catalog is one service, provider and asset")
        sources = frozenset(trusted_sources)
        if not sources or not all(isinstance(s, str) and ID_RE.fullmatch(s) for s in sources):
            raise ConfigError("trusted telemetry sources must be named explicitly")
        for q in offered:
            mismatch = provider_mismatch(provider, q, sources)
            if mismatch is not None:
                raise ConfigError(mismatch)
        scope = provider.idempotency_scope
        self.quote = quote
        #: Every quote offered to new requests, by the model it runs.
        self.offered: dict[str, InferenceQuote] = {q.model_id: q for q in offered}
        catalog_key = catalog_digest(offered) if len(offered) > 1 else None
        self.service_id = quote.service_id
        self.provider = provider
        #: Anything with AuthClient.system_state (the stop condition).
        self.authority = authority
        self.trusted_sources = sources
        #: Dispatch ids this process is sending right now; recovery does not
        #: ask the provider about them meanwhile.
        self._sending: set[str] = set()
        #: Quotes persisted here, by digest (each dispatch is bound to one).
        self._quotes: dict[str, InferenceQuote] = {q.digest: q for q in offered}
        pin = config.raw[GATEWAY_SECTION].get("balance_pin")
        if not isinstance(pin, str) or not re.fullmatch(r"[a-f0-9]{32}:[0-9]+:[0-9]+", pin):
            raise ConfigError("trusted Balance ledger pin required")
        self._recording_provider = None
        self.db = connect(Path(db_path))
        try:
            with transaction(self.db) as conn:
                # Old stores have no trustworthy pairing. Never infer one
                # from the first ledger supplied on restart.
                existing = conn.execute("SELECT 1 FROM sqlite_master WHERE type='table'").fetchone()
                if existing:
                    columns = {r[1] for r in conn.execute("PRAGMA table_info(inference_store_identity)")}
                    if "balance_pin" not in columns:
                        raise ConfigError("unpaired Gateway ledger needs an owner decision")
                    row = conn.execute(
                        "SELECT balance_pin FROM inference_store_identity WHERE singleton = 1"
                    ).fetchone()
                    if row is None or row[0] != pin:
                        raise ConfigError("Gateway belongs to another Balance ledger")
                # On first installation of the guard, check even completed
                # sends: delayed evidence and amendments still need their source.
                guarded = conn.execute(
                    "SELECT COUNT(*) FROM sqlite_master WHERE "
                    "(type='trigger' AND name='inference_sending_requires_source') OR "
                    "(type='table' AND name='inference_send_sources')").fetchone()[0] == 2
                first_pins = not conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='inference_scope_pins'"
                ).fetchone()
                upgrade_pins = not first_pins and not conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='trigger' AND name='inference_unpin_generation'"
                ).fetchone()
                for statement in SCHEMA:
                    conn.execute(statement)
                install_changes(conn, "usage_evidence", "role")
                # A generation ID may arrive last, even after settlement.
                # Preserve newer amendment notices. Backfill once on upgrade.
                if not conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='trigger' "
                        "AND name='notify_generation_conflict'").fetchone():
                    conn.execute("""CREATE TRIGGER notify_generation_conflict
                        AFTER INSERT ON inference_provider_generations
                        BEGIN
                            INSERT INTO evidence_pending(dispatch_id, statement_id)
                            SELECT dispatch_id, statement_id FROM usage_evidence
                            WHERE dispatch_id=NEW.dispatch_id AND role='final'
                              AND statement_ref<>NEW.generation_id
                            ON CONFLICT(dispatch_id) DO NOTHING;
                        END""")
                    conn.execute("""INSERT INTO evidence_pending(dispatch_id, statement_id)
                        SELECT u.dispatch_id, u.statement_id FROM usage_evidence u
                        JOIN inference_provider_generations g ON g.dispatch_id=u.dispatch_id
                        WHERE u.role='final' AND u.statement_ref<>g.generation_id
                        ORDER BY g.rowid
                        ON CONFLICT(dispatch_id) DO NOTHING""")
                if existing and not guarded and conn.execute(
                    "SELECT 1 FROM inference_sends s WHERE NOT EXISTS "
                    "(SELECT 1 FROM inference_send_sources u "
                    "WHERE u.dispatch_id = s.dispatch_id) LIMIT 1"
                ).fetchone():
                    raise ConfigError("send without telemetry source needs an owner decision")
                conn.execute(
                    "INSERT INTO inference_store_identity (singleton, store_id, created_at, balance_pin) "
                    "SELECT 1, ?, ?, ? WHERE NOT EXISTS "
                    "(SELECT 1 FROM inference_store_identity WHERE singleton = 1)",
                    (f"gws_{secrets.token_hex(16)}", utc_now(), pin),
                )
                #: This database's identity (see `recovery_owner`).
                self.store_id: str = conn.execute(
                    "SELECT store_id FROM inference_store_identity WHERE singleton = 1"
                ).fetchone()["store_id"]
                # Before anything else is written: the one service this
                # database serves, for good (`_bind_service_in`).
                self._bind_service_in(conn, quote.service_id, fresh=not existing)
                for q in offered:
                    self._persist_quote_in(conn, q, catalog_key)
                # A send whose outcome is unknown can only be resolved by the
                # provider scope that received it: any other, even one with
                # the same provider id, would answer "never received" for work
                # that ran. Refuse to connect it while such work is
                # outstanding. (A send without a record is never asked; see
                # `recover`.)
                if first_pins or upgrade_pins:
                    # Backfill completed generation-based sends even when their
                    # response arrived before their generation identifier.
                    conn.execute(
                        "INSERT OR IGNORE INTO inference_scope_pins SELECT d.dispatch_id FROM inference_dispatches d "
                        "WHERE (d.state='sending' OR (d.state='completed' AND (EXISTS "
                        "(SELECT 1 FROM inference_provider_generations WHERE dispatch_id=d.dispatch_id) "
                        "OR EXISTS (SELECT 1 FROM inference_send_scale WHERE dispatch_id=d.dispatch_id)))) "
                        "AND NOT EXISTS (SELECT 1 FROM usage_evidence u "
                        "JOIN inference_provider_generations g ON g.dispatch_id=u.dispatch_id "
                        "AND g.generation_id=u.statement_ref WHERE u.dispatch_id=d.dispatch_id AND u.role='final')")
                    # Only a final for this exact generation clears an old pin.
                    conn.execute(
                        "DELETE FROM inference_scope_pins WHERE EXISTS (SELECT 1 FROM "
                        "inference_provider_generations g JOIN usage_evidence u "
                        "ON u.dispatch_id=g.dispatch_id AND u.statement_ref=g.generation_id "
                        "WHERE g.dispatch_id=inference_scope_pins.dispatch_id AND u.role='final')")
                    if conn.execute(
                        "SELECT 1 FROM inference_scope_pins p LEFT JOIN inference_sends s "
                        "ON s.dispatch_id=p.dispatch_id WHERE s.provider_id IS NOT ? OR s.provider_scope IS NOT ?",
                        (provider.provider_id, scope)).fetchone():
                        raise ConfigError("unknown sends require another provider scope")
                outstanding = self._outstanding_scope_in(conn)
                if outstanding is not None and outstanding != (provider.provider_id, scope):
                    raise ConfigError("sends with an unknown outcome are outstanding with another "
                                      "provider; it must stay connected until they are resolved")
                # Validate existing sends once, then enforce the single immutable
                # service at the point where a dispatch is first accepted.
                if not conn.execute("SELECT 1 FROM sqlite_master WHERE type='trigger' "
                                    "AND name='inference_dispatch_service'").fetchone():
                    for r in conn.execute(
                        "SELECT DISTINCT q.digest, q.body FROM inference_dispatches d "
                        "JOIN inference_requests r ON r.dispatch_id = d.dispatch_id "
                        "JOIN inference_quote q ON q.quote_id = r.quote_id "
                        "WHERE d.state IN ('accepted', 'sending') "
                        "OR (d.state = 'completed' AND NOT EXISTS (SELECT 1 FROM usage_evidence u "
                        "WHERE u.dispatch_id = d.dispatch_id AND u.role = 'final'))"
                    ):
                        bound = self._stored_quote(r)
                        if bound is None or bound.service_id != quote.service_id:
                            raise ConfigError(
                                "requests of another service are awaiting resolution; the "
                                "service cannot change until they are settled")
                    conn.execute("""
                        CREATE TRIGGER inference_dispatch_service
                        BEFORE INSERT ON inference_dispatches
                        WHEN NEW.state != 'not_dispatched' AND NOT EXISTS (
                            SELECT 1 FROM inference_requests r
                            JOIN inference_quote q ON q.quote_id = r.quote_id
                            JOIN inference_store_service b ON b.singleton = 1
                            WHERE r.dispatch_id = NEW.dispatch_id AND r.request_ref = NEW.request_ref
                              AND json_extract(q.body, '$.service_id') = b.service_id)
                        BEGIN SELECT RAISE(ABORT, 'incompatible dispatch service'); END
                    """)
                # Refusal of a shared recorder must roll back even the
                # initial service binding, quotes and catalog of a new store.
                attach = getattr(provider, "attach_generation_record", None)
                if callable(attach):
                    try:
                        attach(self.record_generation, self.generation_of)
                    except ValueError as exc:
                        raise ConfigError("generation recorder already bound") from exc
                    self._recording_provider = provider
        except BaseException:
            self.db.close()
            # COMMIT may itself fail after a successful attachment. Never
            # detach a provider whose recorder belongs to another adapter.
            undo = getattr(self._recording_provider, "_undo_failed_attachment", None)
            if callable(undo):
                undo(self.record_generation, self.generation_of)
            raise

    @staticmethod
    def _persist_quote_in(conn: sqlite3.Connection, quote: InferenceQuote,
                          catalog_key: str | None) -> None:
        """Persist an offered quote once (a different quote under the same
        id is refused) with the catalog it is first offered in. A quote's
        admission key is fixed by its first offer: a quote first offered
        alone is never later offered in a catalog, and a catalog quote is
        never offered in another catalog."""
        row = conn.execute(
            "SELECT digest FROM inference_quote WHERE quote_id = ?", (quote.quote_id,)
        ).fetchone()
        member = conn.execute(
            "SELECT catalog_digest FROM inference_quote_catalog WHERE quote_id = ?",
            (quote.quote_id,)).fetchone()
        if row is None:
            conn.execute(
                "INSERT INTO inference_quote (quote_id, digest, body, created_at) "
                "VALUES (?,?,?,?)",
                (quote.quote_id, quote.digest, _canonical(quote.body()), utc_now()),
            )
        elif row["digest"] != quote.digest:
            raise ConfigError(f"inference quote {quote.quote_id} exists with other values")
        if catalog_key is None:
            if member is not None:
                raise ConfigError("a catalog quote requires the entire approved catalog")
            return
        if member is None:
            if row is not None:
                raise ConfigError(f"inference quote {quote.quote_id} was offered alone; "
                                  "a catalog offers new quote ids")
            conn.execute(
                "INSERT INTO inference_quote_catalog (quote_id, catalog_digest, created_at) "
                "VALUES (?,?,?)", (quote.quote_id, catalog_key, utc_now()))
        elif member["catalog_digest"] != catalog_key:
            raise ConfigError(f"inference quote {quote.quote_id} belongs to another "
                              "approved catalog")

    def quote_for(self, model: Any) -> InferenceQuote:
        """The quote a NEW request for `model` is offered under: its approved
        model's quote, or the primary quote (whose policy then refuses the
        request, `model_not_allowed`). Bindings keep their own quote."""
        return self.offered.get(model, self.quote) if isinstance(model, str) else self.quote

    def offers(self, quote_id: str) -> InferenceQuote | None:
        """The quote offered now under `quote_id`, or None."""
        for q in self.offered.values():
            if q.quote_id == quote_id:
                return q
        return None

    def record_generation(self, dispatch_ref: str, generation_id: str) -> bool:
        """Record the provider generation id captured for a send, once.
        Only for a dispatch sent here (its send record), only a well-formed
        id; the same id again is a no-op, a different one is refused (and
        logged) and the first kept. Never changes a dispatch or evidence."""
        if not (isinstance(dispatch_ref, str) and ID_RE.fullmatch(dispatch_ref)
                and isinstance(generation_id, str) and _GENERATION_RE.fullmatch(generation_id)):
            log.critical("inference: malformed provider generation id; not recorded")
            return False
        with transaction(self.db) as conn:
            if conn.execute("SELECT 1 FROM inference_sends WHERE dispatch_id = ?",
                            (dispatch_ref,)).fetchone() is None:
                log.critical("inference %s: generation id for a dispatch not sent here; "
                             "not recorded", dispatch_ref)
                return False
            row = conn.execute(
                "SELECT generation_id FROM inference_provider_generations WHERE dispatch_id = ?",
                (dispatch_ref,)).fetchone()
            if row is not None:
                if row["generation_id"] != generation_id:
                    log.critical("inference %s: a second, different generation id; the first "
                                 "is kept", dispatch_ref)
                    return False
                return True
            conn.execute(
                "INSERT INTO inference_provider_generations (dispatch_id, generation_id, "
                "created_at) VALUES (?,?,?)", (dispatch_ref, generation_id, utc_now()))
        return True

    def generation_of(self, dispatch_ref: str) -> str | None:
        """The provider generation id recorded for a send, or None."""
        if not isinstance(dispatch_ref, str):
            return None
        row = self.db.execute(
            "SELECT generation_id FROM inference_provider_generations WHERE dispatch_id = ?",
            (dispatch_ref,)).fetchone()
        return None if row is None else row["generation_id"]

    def close(self) -> None:
        self.db.close()

    def _bind_service_in(self, conn: sqlite3.Connection, service_id: str, *, fresh: bool) -> None:
        """Only a new database can acquire a service binding. Never infer one from quotes."""
        if fresh:
            conn.execute(
                "INSERT INTO inference_store_service (singleton, service_id, created_at) "
                "VALUES (1, ?, ?)", (service_id, utc_now()))
            return
        row = conn.execute(
            "SELECT service_id FROM inference_store_service WHERE singleton = 1"
        ).fetchone()
        if row is None:
            raise ConfigError("missing Gateway service binding needs an owner decision")
        bound = row["service_id"]
        if bound != service_id:
            raise ConfigError(
                f"this Gateway database serves service {bound}; it cannot serve {service_id}. "
                "A service is served by its own Gateway database; nothing was changed")

    # -- request binding (Gateway) ---------------------------------------------

    def bind(self, *, guard: AbstractContextManager[None] | None,
             account_id: str, execution_id: str, request_id: Any,
             payer_account_id: Any, request: dict[str, Any]) -> sqlite3.Row:
        """Record the request once per (account, request id), or return the
        existing binding of the SAME request; BindingConflict otherwise."""
        if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
            raise InvalidInferenceRequest("request_id is malformed")
        if not isinstance(payer_account_id, str) or not ID_RE.fullmatch(payer_account_id):
            raise InvalidInferenceRequest("from_account_id is malformed")
        def digest_under(quote: InferenceQuote) -> str:
            return request_digest(
                quote, account_id=account_id, execution_id=execution_id,
                request_id=request_id, payer_account_id=payer_account_id, request=request,
            )
        # A new request is bound under its model's approved quote (immutable
        # from then on); a retry is judged against the quote it was bound under.
        offered = self.quote_for(request.get("model") if isinstance(request, dict) else None)
        digest = digest_under(offered)
        # Existing immutable bindings are replayable under their original terms.
        # A new one must hold the Balance guard until the Gateway commits.
        with (guard if guard is not None else nullcontext()), transaction(self.db) as conn:
            existing = conn.execute(
                "SELECT * FROM inference_requests WHERE account_id = ? AND request_id = ?",
                (account_id, request_id),
            ).fetchone()
            if existing is not None:
                # A retry is the same request under the quote it was bound
                # under, whatever quote is configured now.
                bound = self.quote_of(existing["quote_id"])
                if bound is None or existing["request_digest"] != digest_under(bound):
                    raise BindingConflict("request_id was already used for another request")
                return existing
            if guard is None:
                raise RpcError("service_unavailable", "missing binding guard")
            ref = f"irf_{secrets.token_hex(16)}"
            q = offered
            try:
                dispatch_ref = dispatch_id({
                    "account_id": account_id, "execution_id": execution_id,
                    "request_id": request_id, "payer_account_id": payer_account_id,
                    "service_id": q.service_id, "quote_id": q.quote_id, "request_ref": ref,
                    "asset_code": q.asset_code, "max_amount": q.max_cost,
                    "beneficiary_account_id": q.beneficiary_account_id,
                })
            except InvalidMeteredIntent as exc:
                raise InvalidInferenceRequest(str(exc)) from None
            conn.execute(
                "INSERT INTO inference_requests (account_id, request_id, execution_id, "
                "payer_account_id, quote_id, request_ref, request_digest, dispatch_id, body, "
                "created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (account_id, request_id, execution_id, payer_account_id, q.quote_id, ref,
                 digest, dispatch_ref, _canonical(request), utc_now()),
            )
            return conn.execute(
                "SELECT * FROM inference_requests WHERE account_id = ? AND request_id = ?",
                (account_id, request_id),
            ).fetchone()

    def binding(self, account_id: str, request_id: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM inference_requests WHERE account_id = ? AND request_id = ?",
            (account_id, request_id),
        ).fetchone()

    def result(self, dispatch_ref: str) -> dict[str, Any] | None:
        """The stored result of a dispatch, or None. Callers must have
        established that the dispatch is the verified caller's own."""
        row = self.db.execute(
            "SELECT outcome, output, finish_reason FROM inference_results WHERE dispatch_id = ?",
            (dispatch_ref,),
        ).fetchone()
        return None if row is None else dict(row)

    # -- the metering service contract ---------------------------------------------

    def _row(self, dispatch_ref: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM inference_dispatches WHERE dispatch_id = ?", (dispatch_ref,)
        ).fetchone()

    @staticmethod
    def _check_shape(d: Any) -> None:
        if (
            not isinstance(d, dict) or set(d) != set(DISPATCH_FIELDS)
            or not all(isinstance(d[k], str) for k in DISPATCH_FIELDS if k != "max_amount")
            or type(d["max_amount"]) is not int
            or not ID_RE.fullmatch(d["dispatch_id"])
        ):
            raise RpcError("bad_request", "malformed dispatch request")

    def _refusal_in(self, conn: sqlite3.Connection, d: dict[str, Any]) -> str | None:
        """Why this dispatch may never run, or None.

        A dispatch is judged against the quote its request was bound under
        (as its response, recovery and usage are), not against the quote
        configured now: Balance may already have recorded, reserved and
        claimed a request bound under an earlier quote (e.g. its reservation
        was interrupted before a quote rotation), and it must still run. It
        runs only if the connected provider executes that quote exactly."""
        binding = conn.execute(
            "SELECT * FROM inference_requests WHERE request_ref = ?", (d["request_ref"],)
        ).fetchone()
        if binding is None:
            return "unbound_request"
        q = self.quote_of(binding["quote_id"])
        if q is None or (d["service_id"], d["quote_id"], d["asset_code"], d["max_amount"],
                         d["beneficiary_account_id"]) != (
                q.service_id, q.quote_id, q.asset_code, q.max_cost, q.beneficiary_account_id):
            return "unsupported_quote"
        if binding["dispatch_id"] != d["dispatch_id"]:
            return "unbound_request"
        if not self._offerable(q):
            # Never started under a stored quote over today's bound, even
            # by a writer that did not ask `executes_dispatch` first: refused
            # before any send, definitively, at zero (see `_startable`).
            log.critical("inference %s: the request is bound under a stored quote no "
                         "work may start under; not sent", d["dispatch_id"])
            return "unofferable_quote"
        if provider_mismatch(self.provider, q, self.trusted_sources) is not None:
            log.critical("inference %s: the connected provider cannot execute the quote "
                         "this request is bound under; not sent", d["dispatch_id"])
            return "provider_mismatch"
        return policy_refusal(q, json.loads(binding["body"]))

    def _bound_quote(self, dispatch_ref: str) -> InferenceQuote | None:
        """The quote the dispatch's request was bound under (immutable), or
        None if the dispatch is not the one bound to a request. Responses,
        recovery and usage evidence of a dispatch are judged against this
        quote, never against whatever quote is configured now."""
        row = self.db.execute(
            "SELECT q.digest, q.body FROM inference_dispatches d "
            "JOIN inference_requests r "
            "ON r.dispatch_id = d.dispatch_id AND r.request_ref = d.request_ref "
            "JOIN inference_quote q ON q.quote_id = r.quote_id WHERE d.dispatch_id = ?",
            (dispatch_ref,),
        ).fetchone()
        if row is None:
            return None
        return self._stored_quote(row)

    def quote_of(self, quote_id: str) -> InferenceQuote | None:
        """A quote persisted here (a binding's quote), or None."""
        row = self.db.execute(
            "SELECT digest, body FROM inference_quote WHERE quote_id = ?", (quote_id,)
        ).fetchone()
        return None if row is None else self._stored_quote(row)

    def _stored_quote(self, row: sqlite3.Row) -> InferenceQuote | None:
        quote = self._quotes.get(row["digest"])
        if quote is None:
            try:
                # Decoded, not re-offered: a quote stored before a newer
                # bound on offered quotes stays readable (see `stored`).
                quote = InferenceQuote.stored(json.loads(row["body"]))
            except (TypeError, ValueError):
                quote = None
            if quote is None or quote.digest != row["digest"]:
                log.critical("inference: a stored quote is unreadable; kept unresolved")
                return None
            self._quotes[row["digest"]] = quote
        return quote

    def _answer(self, row: sqlite3.Row) -> dict[str, Any]:
        bound = {"dispatch_id": row["dispatch_id"], "dispatch_digest": row["dispatch_digest"]}
        if row["state"] == "not_dispatched":
            return {"outcome": "not_dispatched", "reason": row["reason"], **bound}
        if named_audit.get():
            # A disputed final can be compared for audit only. Never return
            # it as a payable answer, including through an inherited context.
            statements, disputed = self._statement_snapshot(row["dispatch_id"])
            if disputed:
                return {"outcome": "generation_conflict", "statements": statements, **bound}
        else:
            statements = self._statements(row["dispatch_id"])
        if statements is None:
            return {"outcome": "running", **bound}
        return {"outcome": "final", "statements": statements, **bound}

    def _statements(self, dispatch_ref: str) -> list[dict[str, Any]] | None:
        statements, disputed = self._statement_snapshot(dispatch_ref)
        return None if disputed else statements

    def _statement_snapshot(self, dispatch_ref: str) -> tuple[list[dict[str, Any]] | None, bool]:
        rows = self.db.execute(
            "SELECT * FROM usage_evidence WHERE dispatch_id = ? ORDER BY seq, rowid",
            (dispatch_ref,),
        ).fetchall()
        finals = [r for r in rows if r["role"] == "final"]
        if not finals:
            return None, False
        # Pre-upgrade records may already contain an unrelated final.
        # Keep the original and its notices for inspection. Never present
        # it as verified: pending work waits and a settled audit flags it.
        captured = self.generation_of(dispatch_ref)
        disputed = captured is not None and finals[0]["statement_ref"] != captured
        if disputed:
            log.critical("inference %s: final evidence refers to another generation",
                         dispatch_ref)
        ordered = finals + [r for r in rows if r["role"] != "final"]
        return [
            {"statement_id": r["statement_id"],
             "kind": "final" if r["role"] == "final" else "amendment",
             "actual_cost": r["actual_cost"], "action_outcome": r["action_outcome"]}
            for r in ordered
        ], disputed

    @contextmanager
    def guard_usage_evidence(self, dispatch_ref: str, final: dict[str, Any]
                             ) -> Iterator[list[dict[str, Any]] | None]:
        """Hold the local evidence stable until Balance commits settlement.

        Generation recording and usage ingestion use the same SQLite write
        lock. Checking the snapshot under that lock also covers a generation
        ID recorded by another connection. No provider lookup is needed.
        """
        with transaction(self.db):
            statements, disputed = self._statement_snapshot(dispatch_ref)
            yield statements if statements and not disputed and statements[0] == final else None

    @contextmanager
    def guard_stored_dispatch(self, dispatch_ref: str, digest: str) -> Iterator[dict[str, Any] | None]:
        """Read all local evidence without contacting the provider or consuming notices."""
        with transaction(self.db):
            row = self._row(dispatch_ref)
            yield self._answer(row) if row is not None and row["dispatch_digest"] == digest else None

    @contextmanager
    def guard_not_dispatched(self, dispatch_ref: str, digest: str, reason: str) -> Iterator[bool]:
        """Keep the durable refusal and absence of usage stable through the void."""
        with transaction(self.db) as conn:
            row = self._row(dispatch_ref)
            yield (row is not None
                   and (row["state"], row["dispatch_digest"], row["reason"]) == ("not_dispatched", digest, reason)
                   and conn.execute("SELECT 1 FROM usage_evidence WHERE dispatch_id = ? LIMIT 1",
                                    (dispatch_ref,)).fetchone() is None)

    async def _stop_reason(self) -> str | None:
        """The stop condition, read just before a first send. Fails closed."""
        try:
            state = await self.authority.system_state()
        except RpcError:
            return "stopped"
        return None if state in USABLE_STATES else "stopped"

    async def dispatch(self, d: dict[str, Any]) -> dict[str, Any]:
        self._check_shape(d)
        ref = d["dispatch_id"]
        digest = dispatch_digest(d)
        now = utc_now()
        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT * FROM inference_dispatches WHERE dispatch_id = ?", (ref,)
            ).fetchone()
            if row is not None and row["dispatch_digest"] != digest:
                return {"outcome": "conflict"}
            fresh = row is None
            if fresh:
                refusal = self._refusal_in(conn, d)
                conn.execute(
                    "INSERT INTO inference_dispatches (dispatch_id, dispatch_digest, "
                    "request_ref, state, reason, created_at, updated_at) VALUES (?,?,?,?,?,?,?)",
                    (ref, digest, d["request_ref"],
                     "not_dispatched" if refusal else "accepted", refusal, now, now),
                )
                fresh = refusal is None
        if fresh:
            await self._send_once(ref)
        return self._answer(self._row(ref))

    async def _send_once(self, ref: str) -> None:
        """From `accepted`: the stop check, then ONE provider call."""
        self._sending.add(ref)
        # The provider this send goes to, fixed now: the send is recorded
        # with its id and scope, and only that one is ever asked about it.
        provider = self.provider
        try:
            stop = await self._stop_reason()
            # Re-checked after the last await and before the durable
            # `sending` marker, with no await in between: the provider object
            # is mutable (and may have been replaced), and one that no longer
            # executes the bound quote's model, price and rates would run a
            # request whose response and usage are then rejected.
            quote = self._bound_quote(ref)
            if stop is None and quote is not None and not self._offerable(quote):
                # Never sent under a stored quote over today's bound,
                # whatever the provider is reconfigured to (`_startable`).
                log.critical("inference %s: the bound quote may not start work; not sent", ref)
                stop = "unofferable_quote"
            # A matching tariff alone does not bind a replacement to this store.
            if (stop is None and provider is not self._recording_provider
                    and (self._recording_provider is not None
                         or callable(getattr(provider, "attach_generation_record", None)))):
                log.critical("inference %s: generation recorder not bound; not sent", ref)
                stop = "provider_mismatch"
            if stop is None and (quote is None or provider_mismatch(
                    provider, quote, self.trusted_sources) is not None):
                log.critical("inference %s: the provider no longer executes the bound "
                             "quote; not sent", ref)
                stop = "provider_mismatch"
            if stop is None:
                # Refuse before recording a send or pinning a scope. An actual
                # provider call that fails later is still of unknown outcome.
                ready = getattr(provider, "transport_ready", None)
                if ready is not None and ready() is not True:
                    log.critical("inference %s: transport ineligible; not sent", ref)
                    stop = "provider_mismatch"
            with transaction(self.db) as conn:
                outstanding = self._outstanding_scope_in(conn) if stop is None else None
                if outstanding is not None and outstanding != (
                        provider.provider_id, provider.idempotency_scope):
                    # Checked with the send record (one write transaction;
                    # the database refuses it too): sends whose outcome is
                    # unknown are outstanding with another provider scope
                    # (another process's provider object, or one replaced at
                    # run time). Sending here would leave outstanding sends
                    # that no single provider can resolve; this one is not
                    # sent, definitively, at zero.
                    log.critical("inference %s: sends with an unknown outcome are "
                                 "outstanding with another provider scope; not sent", ref)
                    stop = "provider_scope_conflict"
                if stop is not None:
                    conn.execute(
                        "UPDATE inference_dispatches SET state = 'not_dispatched', reason = ?, "
                        "updated_at = ? WHERE dispatch_id = ? AND state = 'accepted'",
                        (stop, utc_now(), ref),
                    )
                    return
                cursor = conn.execute(
                    "INSERT INTO inference_sends (dispatch_id, provider_id, provider_scope, "
                    "created_at) SELECT ?,?,?,? WHERE EXISTS (SELECT 1 FROM "
                    "inference_dispatches WHERE dispatch_id = ? AND state = 'accepted')",
                    (ref, provider.provider_id, provider.idempotency_scope, utc_now(), ref),
                )
                if cursor.rowcount != 1:
                    return      # excluded meanwhile (status saw it never sent)
                conn.execute(
                    "INSERT INTO inference_send_sources (dispatch_id, telemetry_source, "
                    "created_at) VALUES (?,?,?)",
                    (ref, provider.telemetry_source, utc_now()),
                )
                scale_for = getattr(provider, "send_scale", None)
                if scale_for is not None:
                    scale = scale_for(quote.model_id)
                    if type(scale) is not int or not 1 <= scale < 10**640:
                        raise ConfigError("invalid generation scale")
                    conn.execute("INSERT INTO inference_send_scale VALUES (?,?)", (ref, str(scale)))
                conn.execute(
                    "UPDATE inference_dispatches SET state = 'sending', updated_at = ? "
                    "WHERE dispatch_id = ? AND state = 'accepted'",
                    (utc_now(), ref),
                )
                binding = conn.execute(
                    "SELECT body FROM inference_requests r JOIN inference_dispatches d "
                    "ON d.request_ref = r.request_ref WHERE d.dispatch_id = ?", (ref,),
                ).fetchone()
            request = json.loads(binding["body"])
            provider_request = {"model": quote.model_id, "input": request["input"],
                                "max_output_tokens": request["max_output_tokens"]}
            try:
                response = await provider.complete(ref, provider_request)
            except RpcError as exc:
                log.warning("inference %s: provider outcome unknown (%s); not resent",
                            ref, exc.code)
                return
            self._apply_response(ref, response)
        finally:
            self._sending.discard(ref)

    @staticmethod
    def _outstanding_scope_in(conn: sqlite3.Connection) -> tuple[str, str] | None:
        """(provider id, scope) of the sends whose outcome is unknown, or
        None if there are none. All of them share ONE scope: verified when
        the database is opened (the constructor refuses any other provider
        while such sends exist, in the transaction that installs the guard)
        and kept by the scope guard. Only confirmed generation usage
        releases a pin without a result. The original sending row remains."""
        row = conn.execute(
            "SELECT s.provider_id, s.provider_scope FROM inference_scope_pins p "
            "CROSS JOIN inference_sends s ON s.dispatch_id = p.dispatch_id LIMIT 1"
        ).fetchone()
        return None if row is None else (row["provider_id"], row["provider_scope"])

    def _apply_response(self, ref: str, response: Any) -> None:
        """Store a provider response bound to this dispatch; anything else
        leaves the dispatch `sending` (outcome unknown)."""
        q = self._bound_quote(ref)
        if q is None:
            log.critical("inference %s: response for a dispatch not bound to a request; "
                         "kept unresolved", ref)
            return
        if isinstance(response, dict) and set(response) == {"key", "refused"} and (
            response["key"] == ref and response["refused"] == "never_received"
        ):
            self._exclude(ref, "provider_not_received")
            return
        ok = (
            isinstance(response, dict) and set(response) == set(RESPONSE_FIELDS)
            and response["key"] == ref
            and response["provider"] == q.provider_id and response["model"] == q.model_id
            and response["outcome"] in ACTION_OUTCOMES
            and response["finish_reason"] in FINISH_REASONS
            and (isinstance(response["output"], str)
                 if response["outcome"] == "succeeded" else response["output"] is None)
        )
        if ok and response["output"] is not None:
            try:
                response["output"].encode("utf-8")
            except UnicodeEncodeError:
                ok = False
        if not ok:
            log.critical("inference %s: provider response malformed or not bound to this "
                         "dispatch; kept unresolved", ref)
            return
        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT state FROM inference_dispatches WHERE dispatch_id = ?", (ref,)
            ).fetchone()
            if row is None or row["state"] != "sending":
                return
            conn.execute(
                "INSERT INTO inference_results (dispatch_id, outcome, output, finish_reason, "
                "created_at) VALUES (?,?,?,?,?)",
                (ref, response["outcome"], response["output"], response["finish_reason"],
                 utc_now()),
            )
            conn.execute(
                "UPDATE inference_dispatches SET state = 'completed', updated_at = ? "
                "WHERE dispatch_id = ? AND state = 'sending'",
                (utc_now(), ref),
            )

    def _exclude(self, ref: str, reason: str) -> None:
        """`sending` -> `not_dispatched`, only when the provider has
        permanently refused the key and no usage evidence exists."""
        with transaction(self.db) as conn:
            if conn.execute(
                "SELECT 1 FROM usage_evidence WHERE dispatch_id = ? LIMIT 1", (ref,)
            ).fetchone() is not None:
                log.critical("inference %s: provider says never received, but usage "
                             "evidence exists; kept unresolved", ref)
                return
            conn.execute(
                "UPDATE inference_dispatches SET state = 'not_dispatched', reason = ?, "
                "updated_at = ? WHERE dispatch_id = ? AND state = 'sending'",
                (reason, utc_now(), ref),
            )

    async def recover(self, dispatch_ref: str) -> None:
        """Recover a missing response or a captured generation's missing
        evidence via its original scope. Never send another request."""
        row = self._row(dispatch_ref)
        if row is None or row["state"] not in ("sending", "completed") or dispatch_ref in self._sending:
            return
        captured = self.generation_of(dispatch_ref)
        usage_final = captured is not None and self.db.execute(
            "SELECT 1 FROM usage_evidence WHERE dispatch_id=? AND role='final' "
            "AND statement_ref=?", (dispatch_ref, captured)).fetchone() is not None
        if row["state"] == "completed" and (captured is None or usage_final):
            return
        bound = self._bound_quote(dispatch_ref)
        sent = self.db.execute(
            "SELECT provider_id, provider_scope FROM inference_sends WHERE dispatch_id = ?",
            (dispatch_ref,),
        ).fetchone()
        provider = self.provider
        if (bound is None or sent is None or getattr(provider, "synthetic", False) is not True
                or (sent["provider_id"], sent["provider_scope"]) != (
                    getattr(provider, "provider_id", None),
                    getattr(provider, "idempotency_scope", None))
                or sent["provider_id"] != bound.provider_id):
            # Only the provider scope that received the send can say what
            # became of it; any other, even under the same provider id,
            # would report "never received" for work that ran.
            log.critical("inference %s: the connected provider is not the one this "
                         "dispatch was sent to; kept unresolved", dispatch_ref)
            return
        try:
            async with asyncio.timeout(self.RETRIEVE_TIMEOUT):
                lookup = getattr(provider, "retrieve_generation", None)
                if captured is not None:
                    scale = self.db.execute(
                        "SELECT scale FROM inference_send_scale WHERE dispatch_id=?",
                        (dispatch_ref,)).fetchone()
                    source = self._send_source(dispatch_ref)
                    if (not callable(lookup) or not source or scale is None
                            or not callable(getattr(provider, "generation_of", None))
                            or provider.generation_of(dispatch_ref) != captured
                            or not re.fullmatch(r"[1-9][0-9]{0,639}", scale[0])):
                        log.warning("inference: original generation terms unavailable; hold kept")
                        return
                    # Usage and response persistence are independent. Only a
                    # local reply for this exact generation can restore text.
                    cached = getattr(provider, "cached_response", None)
                    if (row["state"] == "sending" and provider is self._recording_provider
                            and callable(cached)):
                        response = cached(dispatch_ref, captured)
                        if response is not None:
                            self._apply_response(dispatch_ref, response)
                    if usage_final:
                        return
                    original = (bound.model_id, bound.price_version, int(scale[0]), source)
                    got = await lookup(dispatch_ref, original=original)
                else:
                    got = await provider.retrieve(dispatch_ref)
        except TimeoutError:
            # Leave time for status to return any verified usage already here.
            return
        except RpcError as exc:
            log.warning("inference %s: provider unavailable (%s)", dispatch_ref, exc.code)
            return
        state = got.get("state") if isinstance(got, dict) else None
        if state == "completed":
            self._apply_response(dispatch_ref, got.get("response"))
        elif state == "not_received":
            self._exclude(dispatch_ref, "provider_not_received")

    @staticmethod
    def _binds_in(conn: sqlite3.Connection, request_ref: str, dispatch_ref: str) -> bool:
        """Whether this database binds `dispatch_ref` as THE dispatch of the
        request `request_ref`: the only case in which a negative answer about
        it ("never received", "not dispatched") is this adapter's to give."""
        binding = conn.execute(
            "SELECT dispatch_id FROM inference_requests WHERE request_ref = ?", (request_ref,)
        ).fetchone()
        return binding is not None and binding["dispatch_id"] == dispatch_ref

    def binds_dispatch(self, d: Any) -> bool:
        """Balance's recovery hook (MeteringService.binds_dispatch): whether
        this database binds `d` as the dispatch of its request. Another
        Gateway database's request is never reserved, claimed or dispatched
        by a coordinator recovering through this adapter: it would be
        refused here (`unbound_request`) and settled at zero unrun."""
        if (not isinstance(d, dict) or not isinstance(d.get("request_ref"), str)
                or not isinstance(d.get("dispatch_id"), str)):
            return False
        conn = getattr(self, "db", None)
        if not callable(getattr(conn, "execute", None)):
            raise RpcError("service_unavailable", "Gateway store unavailable")
        return self._binds_in(conn, d["request_ref"], d["dispatch_id"])

    def executes_dispatch(self, d: Any) -> bool:
        """Balance's recovery hook (MeteringService.executes_dispatch):
        whether a dispatch of `d` now would reach the provider, as far as
        the configuration decides: bound here, and the connected provider
        executes the quote its request is bound under. If not, Balance
        reserves, holds and claims nothing for it: claimed, it would be
        refused (`provider_mismatch`) and settled at zero without running.
        It stays pending until a provider that runs its quote is connected.
        A dispatch already recorded here is answered as recorded (never sent
        again), so it is never held back."""
        if not self.binds_dispatch(d):
            return False
        if self._row(d["dispatch_id"]) is not None:
            return True
        return self.provider_runs(self.binding_by_ref(d["request_ref"]))

    def recovery_incompatible(self, d: dict[str, Any]) -> bool:
        """Whether the durable quote is incompatible with this recovery scope."""
        binding = self.binding_by_ref(d["request_ref"])
        if (binding is None or binding["dispatch_id"] != d["dispatch_id"]
                or binding["quote_id"] != d["quote_id"] or self._row(d["dispatch_id"]) is not None):
            return False
        quote = self.quote_of(binding["quote_id"])
        return quote is not None and provider_mismatch(self.provider, quote, self.trusted_sources) is not None

    def recovery_scope(self) -> str:
        """Equivalent providers share progress. A sent request remains
        bound to its original idempotency scope in inference_sends: while
        sends with an unknown outcome are outstanding under another scope
        (`_outstanding_scope_in`), this configuration cannot recover them,
        so it keeps its own progress instead of consuming the turns of the
        configuration that can."""
        conn = getattr(self, "db", None)
        if not callable(getattr(conn, "execute", None)):
            raise ConfigError("Gateway store unavailable")
        p = getattr(self, "provider", None)
        if getattr(p, "synthetic", False) is not True:
            raise ConfigError("offline Gateway provider unavailable")
        try:
            terms = (*_execution_terms(p), p.telemetry_source, p.telemetry_source in self.trusted_sources)
        except AttributeError as exc:
            raise ConfigError("incomplete Gateway execution terms") from exc
        # A standalone quote cannot execute work bound to a multi-model catalog.
        if len(self.offered) > 1:
            terms = (*terms, "catalog", catalog_digest(tuple(self.offered.values())))
        outstanding = self._outstanding_scope_in(conn)
        scope = getattr(p, "idempotency_scope", None)
        if not isinstance(scope, str) or not ID_RE.fullmatch(scope):
            terms = (*terms, "invalid-provider-scope", None)
        elif outstanding is not None and outstanding != (getattr(p, "provider_id", None), scope):
            terms = (*terms, scope)
        return hashlib.sha256(_canonical(terms).encode()).hexdigest()

    def admission_key(self, d: dict[str, Any]) -> str:
        """Only verified bindings constrain new work. A quote alone does
        not establish a binding. Retries keep the original execution terms."""
        if (not isinstance(d, dict) or not isinstance(d.get("request_ref"), str)
                or not isinstance(d.get("dispatch_id"), str)):
            raise RpcError("service_unavailable", "invalid_dispatch")
        binding = self.binding_by_ref(d["request_ref"])
        if binding is None or binding["dispatch_id"] != d["dispatch_id"]:
            return ""
        quote = self.quote_of(binding["quote_id"])
        if quote is None or quote.quote_id != d.get("quote_id"):
            raise RpcError("service_unavailable", "invalid_bound_quote")
        # Historical quotes outside the settlement range can never be sent.
        if not quote.rates_fit():
            return ""
        member = self.db.execute(
            "SELECT catalog_digest FROM inference_quote_catalog WHERE quote_id = ?",
            (quote.quote_id,)).fetchone()
        if member is not None:
            if len(self.offered) < 2 or catalog_digest(tuple(self.offered.values())) != member["catalog_digest"]:
                raise RpcError("service_unavailable", "incomplete_catalog")
            # A catalog quote: any configuration executing the whole approved
            # catalog runs it, so work for its other models is compatible.
            return member["catalog_digest"]
        return hashlib.sha256(_canonical(_execution_terms(quote)).encode()).hexdigest()

    def binding_by_ref(self, request_ref: str) -> sqlite3.Row | None:
        return self.db.execute(
            "SELECT * FROM inference_requests WHERE request_ref = ?", (request_ref,)
        ).fetchone()

    def provider_runs(self, binding: sqlite3.Row | None) -> bool:
        """Whether the connected provider executes the quote `binding` is
        bound under (model, price version, rates, telemetry source, scope),
        and that quote may still start work (`_startable`)."""
        quote = None if binding is None else self.quote_of(binding["quote_id"])
        if quote is not None:
            member = self.db.execute(
                "SELECT catalog_digest FROM inference_quote_catalog WHERE quote_id=?",
                (quote.quote_id,)).fetchone()
            if member is not None and (len(self.offered) < 2 or
                    catalog_digest(tuple(self.offered.values())) != member["catalog_digest"]):
                log.warning("inference: pending request requires its complete catalog")
                return False
        if quote is None or not self._startable(quote):
            log.critical("inference: the connected provider does not execute the quote a "
                         "request is bound under; nothing reserved or claimed for it")
            return False
        return True

    def _startable(self, quote: InferenceQuote) -> bool:
        """Whether NEW work (a reservation, a claim, a first send) may start
        under `quote`: the connected provider executes it exactly, and its
        rates are within today's bound on offered quotes. A quote stored
        before that bound (`InferenceQuote.stored`) stays readable for the
        status, receipts and recovery of work already dispatched under it,
        but nothing new is started under it, whatever the (mutable) provider
        is reconfigured to later: genuine overrun evidence at its rates could
        cost more than Balance can settle, leaving the hold pending. Such
        requests stay pending, before dispatch, for an owner decision."""
        if not self._offerable(quote):
            log.critical("inference: a request is bound under a stored quote whose rates are "
                         "over the bound on offered quotes; nothing is started under it")
            return False
        return provider_mismatch(self.provider, quote, self.trusted_sources) is None

    @staticmethod
    def _offerable(quote: InferenceQuote) -> bool:
        """Whether `quote` is within today's bound on offered quotes."""
        try:
            quote.check_offerable()
        except ValueError:
            return False
        return True

    @property
    def balance_pin(self) -> str | None:
        """Read the fixed pairing before Balance grants service ownership."""
        row = self.db.execute(
            "SELECT balance_pin FROM inference_store_identity WHERE singleton = 1"
        ).fetchone()
        return row[0] if row else None

    def recovery_owner(self) -> str:
        """Balance's ownership hook (MeteringService.recovery_owner): this
        database's stable identity. One Gateway database owns a service's
        records in a Balance store; another one is refused there."""
        return self.store_id

    def _negative_binding(self, conn, request_ref, ref):
        # A negative can release funds. Always query inside the transaction
        # and retry only a transient read, never a definitive mismatch.
        try:
            return self._binds_in(conn, request_ref, ref)
        except (sqlite3.OperationalError, OSError):
            if not conn.in_transaction:
                raise
            log.warning("inference %s: retrying unavailable negative binding", ref)
            return self._binds_in(conn, request_ref, ref)

    async def status(self, d: dict[str, Any]) -> dict[str, Any]:
        self._check_shape(d)
        ref = d["dispatch_id"]
        digest = dispatch_digest(d)
        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT * FROM inference_dispatches WHERE dispatch_id = ?", (ref,)
            ).fetchone()
            if row is None:
                # "Never received" is a permanent, negative answer: Balance
                # releases the hold at zero on it. Only the adapter that holds
                # this dispatch's binding can give it (its tombstone is what
                # excludes a later send). Any other (e.g. a second adapter
                # database, which Balance refuses to register under the same
                # service, asked directly) may not know of work that ran
                # elsewhere: it answers nothing definitive.
                if not self._negative_binding(conn, d["request_ref"], ref):
                    log.critical("inference %s: status asked of a dispatch not bound here; "
                                 "no answer given", ref)
                    raise RpcError("not_found", "dispatch not bound to a request here")
                now = utc_now()
                conn.execute(
                    "INSERT INTO inference_dispatches (dispatch_id, dispatch_digest, "
                    "request_ref, state, reason, created_at, updated_at) "
                    "VALUES (?,?,?,'not_dispatched','never_received',?,?)",
                    (ref, digest, d["request_ref"], now, now),
                )
            elif row["dispatch_digest"] != digest:
                return {"outcome": "conflict"}
            elif row["state"] == "not_dispatched" and not self._negative_binding(
                    conn, row["request_ref"], ref):
                # The same rule for a recorded negative answer: only the
                # adapter that binds THIS dispatch to its request reference
                # may repeat it. A row about a dispatch bound elsewhere (an
                # unbound dispatch refused here, even one naming a request
                # reference bound here to another dispatch, or a tombstone
                # recorded by an earlier version) says nothing about work
                # another adapter database may have run.
                log.critical("inference %s: status asked of a dispatch not bound here; "
                             "no answer given", ref)
                raise RpcError("not_found", "dispatch not bound to a request here")
            elif row["state"] == "accepted" and ref not in self._sending:
                conn.execute(
                    "UPDATE inference_dispatches SET state = 'not_dispatched', "
                    "reason = 'never_sent', updated_at = ? "
                    "WHERE dispatch_id = ? AND state = 'accepted'",
                    (utc_now(), ref),
                )
        await self.recover(ref)
        return self._answer(self._row(ref))

    # -- usage evidence (provider-neutral telemetry) ---------------------------------

    def _check_record(self, record: Any) -> str | None:
        """Why a usage record is not acceptable evidence, or None."""
        if not isinstance(record, dict) or set(record) != set(TELEMETRY_FIELDS):
            return "malformed"
        if not isinstance(record["source"], str) or (
                record["source"] not in self.trusted_sources
                and record["source"] != self._send_source(record["request_key"])):
            # Trusted now, or the source recorded with THIS dispatch's send
            # (trusted when it was sent, and the one the provider reports
            # that work from): its delayed usage and later amendments stay
            # acceptable after the trusted sources are reconfigured, and
            # only for the dispatch it was recorded for.
            return "untrusted_source"
        for key in ("statement_ref", "request_key"):
            if not isinstance(record[key], str) or not ID_RE.fullmatch(record[key]):
                return "malformed"
        if not _is_int(record["seq"], 1, TOKENS_MAX) or record["outcome"] not in ACTION_OUTCOMES:
            return "malformed"
        usage = record["usage"]
        if (not isinstance(usage, dict) or set(usage) != set(USAGE_FIELDS)
                or not all(_is_int(usage[k], 0, TOKENS_MAX) for k in USAGE_FIELDS)):
            return "malformed_usage"
        # Judged against the quote the dispatch was bound under, so genuine
        # delayed evidence stays valid after a reconfiguration.
        q = self._bound_quote(record["request_key"])
        if q is None:
            return "unbound_dispatch"
        if record["provider"] != q.provider_id:
            return "provider_mismatch"
        if record["model"] != q.model_id:
            return "model_mismatch"
        if record["price_version"] != q.price_version:
            return "price_version_mismatch"
        derived = q.cost(usage["input_tokens"], usage["output_tokens"])
        if derived > AMOUNT_MAX:
            # Only under a quote stored before offered quotes were bounded:
            # this usage cannot be settled; representable usage still is.
            log.critical("inference: usage cost not representable under a stored quote")
            return "malformed_usage"
        if type(record["cost"]) is not int or record["cost"] != derived:
            return "cost_mismatch"
        return None

    def _send_source(self, dispatch_ref: Any) -> str | None:
        """The telemetry source recorded with the dispatch's send, or None
        (not sent here, or sent before sources were recorded)."""
        if not isinstance(dispatch_ref, str) or not ID_RE.fullmatch(dispatch_ref):
            return None
        row = self.db.execute(
            "SELECT telemetry_source FROM inference_send_sources WHERE dispatch_id = ?",
            (dispatch_ref,),
        ).fetchone()
        return None if row is None else row["telemetry_source"]

    def _reject(self, record: Any, reason: str) -> dict[str, Any]:
        key = record.get("request_key") if isinstance(record, dict) else None
        if not (isinstance(key, str) and ID_RE.fullmatch(key)):
            key = None
        with transaction(self.db) as conn:
            rejection_id = f"rej_{answer_digest(record)[:32]}"
            conn.execute(
                "INSERT INTO evidence_rejections (rejection_id, reason, request_key, "
                "created_at) SELECT ?,?,?,? WHERE NOT EXISTS "
                "(SELECT 1 FROM evidence_rejections WHERE rejection_id = ?)",
                (rejection_id, reason, key, utc_now(), rejection_id),
            )
        log.warning("inference usage record rejected (%s)", reason)
        return {"status": "rejected", "reason": reason}

    def ingest_usage(self, record: Any) -> dict[str, Any]:
        # Later statements are stored with their durable notice in the same
        # transaction and logged; nothing reviews them automatically (issue
        # 63). An operator audits a dispatch with `review_evidence`.
        return self._store_usage(record)

    def _store_usage(self, record: Any) -> dict[str, Any]:
        """Validate, persist and deduplicate one usage record. Never moves
        money and never changes a dispatch."""
        reason = self._check_record(record)
        if reason is not None:
            return self._reject(record, reason)
        ref = record["request_key"]
        usage = record["usage"]
        content = {k: record[k] for k in TELEMETRY_FIELDS}
        statement_id = "use_" + hashlib.sha256(_canonical(
            {"kind": "inference_usage", **content}).encode()).hexdigest()[:32]
        with transaction(self.db) as conn:
            dispatch = conn.execute(
                "SELECT state FROM inference_dispatches WHERE dispatch_id = ?", (ref,)
            ).fetchone()
            if dispatch is None:
                reason = "unbound_dispatch"
            elif dispatch["state"] not in ("sending", "completed"):
                reason = "not_sent"
            elif conn.execute(
                "SELECT 1 FROM usage_evidence WHERE statement_id = ?", (statement_id,)
            ).fetchone() is not None:
                return {"status": "duplicate", "statement_id": statement_id}
            else:
                same_ref = conn.execute(
                    "SELECT 1 FROM usage_evidence WHERE dispatch_id = ? AND source = ? "
                    "AND statement_ref = ? LIMIT 1",
                    (ref, record["source"], record["statement_ref"]),
                ).fetchone() is not None
                has_final = conn.execute(
                    "SELECT 1 FROM usage_evidence WHERE dispatch_id = ? AND role = 'final'",
                    (ref,),
                ).fetchone() is not None
                captured = self.generation_of(ref)
                if (record["seq"] == 1 and captured is not None
                        and record["statement_ref"] != captured):
                    # Retain this discrepancy and its notice, never settle from it.
                    role = "conflicting"
                elif record["seq"] == 1 and not has_final:
                    # The completion statement settles even if it arrives
                    # after later statements, including one that reused its
                    # reference: that earlier record is already accepted and
                    # passed to Balance as additional evidence, so judging
                    # the completion by it would leave no final and the hold
                    # open for good.
                    role = "final"
                    if same_ref:
                        log.critical("inference %s: an earlier statement reused the completion "
                                     "statement's reference; kept for review", ref)
                elif same_ref or record["seq"] == 1:
                    role = "conflicting"
                else:
                    role = "additional"
                conn.execute(
                    "INSERT INTO usage_evidence (statement_id, dispatch_id, source, "
                    "statement_ref, seq, role, input_tokens, output_tokens, price_version, "
                    "actual_cost, action_outcome, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                    (statement_id, ref, record["source"], record["statement_ref"],
                     record["seq"], role, usage["input_tokens"], usage["output_tokens"],
                     record["price_version"], record["cost"], record["outcome"], utc_now()),
                )
                if role != "final":
                    log.critical("inference %s: %s usage evidence recorded for review; "
                                 "if already settled, audit it by dispatch id "
                                 "(review_evidence)", ref, role)
                return {"status": "accepted", "role": role, "statement_id": statement_id}
        return self._reject(record, reason)

    def evidence(self, dispatch_ref: str) -> list[dict[str, Any]]:
        """Accepted usage evidence of one dispatch (owner review)."""
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM usage_evidence WHERE dispatch_id = ? ORDER BY seq, rowid",
            (dispatch_ref,),
        )]

    def rejections(self) -> list[dict[str, Any]]:
        return [dict(r) for r in self.db.execute(
            "SELECT * FROM evidence_rejections ORDER BY rowid")]

    def evidence_notices(self) -> list[tuple]:
        """Diagnostics only: the durable notices of later statements
        (services/evidence_changes.py). Nothing consumes them."""
        return pending_notices(self.db)


# --------------------------------------------------------------------------
# The front door
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class VerifiedCaller:
    account_id: str
    execution_id: str


@dataclass(frozen=True)
class RequestOrigin:
    """Trusted transport metadata of one call, established by whatever
    receives the request (as CallContext is by the kernel), never taken from
    the request arguments. `source_ip` is the observed peer address, or None
    if the transport has none; Auth enforces token IP binding against it."""

    source_ip: str | None

    def __post_init__(self) -> None:
        if self.source_ip is None:
            return
        if not isinstance(self.source_ip, str):
            raise ValueError("source_ip must be an address")
        try:
            ipaddress.ip_address(self.source_ip)
        except ValueError:
            raise ValueError("source_ip must be an address") from None


class InferenceGateway:
    """Verifies the caller, enforces policy, binds the request, and drives
    it through Balance's metered interface. Results go only to the verified
    account and execution the request is bound to."""

    def __init__(self, config: Config, *, metered: Any, adapter: InferenceAdapter,
                 authority: Any) -> None:
        check_gateway_inference_config(config)
        self.config = config
        self.metered = metered.for_service(adapter)
        self._check_pending(self.metered, adapter, startup=True)
        self.adapter = adapter
        #: The Gateway's own Auth client (introspect, system_state).
        self.authority = authority
        #: What Balance's metered handlers would see from the Gateway's socket.
        self.ctx = CallContext(uid=config.uid(Role.INFER), gid=None, pid=None)

    @staticmethod
    def _check_pending(port: Any, adapter: InferenceAdapter, *, startup: bool) -> None:
        """Refuse foreign claims on an empty store and incompatible routes on restart."""
        empty = not InferenceGateway._serves_service(adapter)
        if not startup and not empty:
            return
        # While sends with an unknown outcome are outstanding, the constructor
        # admits only the provider scope that received them, so no other
        # configuration can start until they are resolved (`recover`).
        pinned = startup and adapter._outstanding_scope_in(adapter.db) is not None

        def check(record: dict[str, str], routed: bool, unsent: bool) -> None:
            # This database's request only if the record is exactly its
            # binding (reference, identity and dispatch: `_owns`): a request
            # reference is caller-supplied and shown to the caller, so another
            # service's record may name one bound here.
            binding = adapter.db.execute(
                "SELECT account_id, request_id, dispatch_id, quote_id FROM inference_requests "
                "WHERE request_ref = ?", (record["request_ref"],),
            ).fetchone()
            if binding is not None and (
                    binding["account_id"], binding["request_id"], binding["dispatch_id"]) != (
                    record["account_id"], record["request_id"], record["dispatch_id"]):
                binding = None
            if binding is None:
                if empty and routed and unsent:
                    raise ConfigError("unresolved requests of this service are bound in another "
                                      "Gateway database; only one Gateway database may serve "
                                      "a Balance service")
                return
            if not routed:
                raise ConfigError("unresolved requests of this Gateway are routed to a service "
                                  "which this configuration no longer serves")
            if startup and unsent:
                member = adapter.db.execute(
                    "SELECT catalog_digest FROM inference_quote_catalog WHERE quote_id=?",
                    (binding["quote_id"],)).fetchone()
                if member is not None and (len(adapter.offered) < 2 or
                        catalog_digest(tuple(adapter.offered.values())) != member["catalog_digest"]):
                    if not pinned:
                        raise ConfigError("pending requests require their approved catalog")
                    log.critical("inference: unknown sends pin the provider; keep other catalog work pending")
                quote = adapter.quote_of(binding["quote_id"])
                if quote is not None and not adapter._offerable(quote):
                    # An invalid historical quote blocks only its request. No repricing.
                    log.critical("inference: an unresolved request is bound under a stored "
                                 "quote no provider may execute now; kept pending for an "
                                 "owner decision")
                elif quote is None:
                    raise ConfigError("unresolved requests are bound under a quote the connected "
                                      "provider does not execute; keep it until they are settled")
                elif provider_mismatch(
                        adapter.provider, quote, adapter.trusted_sources) is not None:
                    if not pinned:
                        raise ConfigError("unresolved requests are bound under a quote the "
                                          "connected provider does not execute; keep it until "
                                          "they are settled")
                    # Refusing would leave no configuration able to start:
                    # only this provider scope may resolve the outstanding
                    # sends. The request is kept pending, never reserved,
                    # claimed or dispatched (`executes_dispatch`), until a
                    # provider that executes its quote is connected.
                    log.critical("inference: an unresolved request is bound under a quote the "
                                 "connected provider does not execute, while sends only it "
                                 "can resolve are outstanding; kept pending")

        port.check_pending(check, startup=startup)

    @staticmethod
    def _serves_service(adapter: InferenceAdapter) -> bool:
        """Whether this database has bound requests of the service it serves
        (it owns requests of that service). A database serves one service
        for good (`inference_store_service`, checked by the constructor
        against the configured quote before anything is written), so every
        request bound in it is of that service: one existence probe, never
        a walk of the quote history."""
        return adapter.db.execute(
            "SELECT 1 FROM inference_requests LIMIT 1").fetchone() is not None

    @staticmethod
    def _check_args(args: Any, *names: str) -> dict[str, Any]:
        """A snapshot of the arguments, taken before anything is awaited.
        Every later step (verification, binding and every Balance call) uses
        these same values: a caller that changes its argument object while
        verification is suspended cannot have Balance authorize another
        identity than the one verified."""
        if not isinstance(args, dict):
            raise RpcError("bad_request", "arguments must be an object")
        unexpected = set(args) - _COMMON_ARGS - set(names)
        if unexpected:
            # Identity comes from the tokens; quote, price, maximum, provider
            # and beneficiary from setup; cost only from verified usage.
            raise RpcError("bad_request", "unexpected argument(s): "
                           + ", ".join(sorted(map(str, unexpected))))
        snapshot = dict(args)
        if isinstance(snapshot.get("request"), dict):
            snapshot["request"] = dict(snapshot["request"])
        return snapshot

    @staticmethod
    def _source_ip(origin: Any) -> str | None:
        """The transport-observed source address. Anything that is not a
        RequestOrigin is refused: there is no fallback to the arguments."""
        if not isinstance(origin, RequestOrigin):
            raise RpcError("unauthorized")
        return origin.source_ip

    async def verify(self, infer_token: Any, metered_token: Any,
                     origin: Any) -> VerifiedCaller:
        source_ip = self._source_ip(origin)
        for token in (infer_token, metered_token):
            if type(token) is not str or not token:
                raise RpcError("unauthorized")
            try:
                # Auth hashes the UTF-8 encoding; text without one (e.g. a
                # lone surrogate) is no credential, not an Auth failure.
                token.encode("utf-8")
            except UnicodeEncodeError:
                raise RpcError("unauthorized") from None
        results = []
        for token, capability in ((infer_token, INFER_CAPABILITY),
                                  (metered_token, BALANCE_METERED_CAPABILITY)):
            r = await self.authority.introspect(token, capability=capability,
                                                source_ip=source_ip)
            if not r.valid:
                raise RpcError("auth_unavailable" if r.reason == "auth_unavailable"
                               else "unauthorized")
            if (r.capability != capability or r.system_state not in USABLE_STATES
                    or not all(isinstance(v, str) and v
                               for v in (r.account_id, r.execution_id, r.token_id))):
                raise RpcError("unauthorized")
            results.append(r)
        infer, metered = results
        if ((infer.account_id, infer.execution_id) != (metered.account_id, metered.execution_id)
                or infer.token_id == metered.token_id):
            # Both permissions must belong to the same verified identity and
            # execution. Nothing is recorded.
            raise RpcError("unauthorized")
        return VerifiedCaller(metered.account_id, metered.execution_id)

    @staticmethod
    def _request_id(request_id: Any) -> str:
        """A well-formed request id, checked before it reaches any lookup
        (SQLite cannot even encode some strings, e.g. lone surrogates)."""
        if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
            raise RpcError("bad_request", "request_id is malformed")
        return request_id

    def _own_binding(self, caller: VerifiedCaller, request_id: Any) -> sqlite3.Row:
        request_id = self._request_id(request_id)
        binding = self.adapter.binding(caller.account_id, request_id)
        if binding is None or binding["execution_id"] != caller.execution_id:
            raise RpcError("not_found")
        return binding

    def _check_bound(self, binding: sqlite3.Row, view: Any) -> None:
        """Balance looks records up by (account, request id) only; whatever it
        returns must be the record of THIS binding (its random reference, and
        the quote it was bound under with that quote's service), or it is not
        shown. The quote configured now is irrelevant to earlier requests."""
        quote = self.adapter.quote_of(binding["quote_id"])
        if quote is None or not isinstance(view, dict) or (
            view.get("request_ref"), view.get("service_id"), view.get("quote_id")
        ) != (binding["request_ref"], quote.service_id, binding["quote_id"]):
            log.critical("inference %s: Balance record not bound to this request",
                         binding["request_id"])
            raise RpcError("conflict")

    def _check_balance_quote(self, quote: InferenceQuote | None = None) -> None:
        q = self.adapter.quote if quote is None else quote
        self.metered.check_quote(q.quote_id, q.service_id, q.asset_code, q.max_cost,
                                 q.beneficiary_account_id)

    def _check_executable(self, binding: sqlite3.Row) -> None:
        """Before Balance may reserve or claim authority for a binding (a
        first submission, or a record not yet dispatched): the connected
        provider must execute the quote the binding is bound under. Read
        from the provider's current configuration, which may have changed
        since setup; otherwise the request would be authorized and claimed,
        then refused and settled at zero without running. Refused here,
        nothing is reserved, claimed or recorded; the request stays as it is
        and may be retried. Dispatched records are never refused here: their
        verified usage is settled whatever is connected now."""
        if not self.adapter.provider_runs(binding):
            raise RpcError("service_unavailable", "provider_mismatch")

    def _check_first_submission(self, binding: sqlite3.Row) -> None:
        """Before Balance first records (reserves, claims) a binding: it must be
        one this adapter will run. Balance dispatches under the binding's
        quote, and the adapter runs only its current quote; a binding made
        under an earlier quote would be authorized and claimed, then settled
        at zero without running. It is refused here, recording nothing. (A
        Balance record that already exists is replayed or recovered as
        Balance holds it, under its bound quote: see `_check_executable`.)"""
        offered = self.adapter.offers(binding["quote_id"])
        if offered is None:
            raise RpcError("conflict", "request_id is bound under a quote that is no "
                           "longer offered; use a new request_id")
        self._check_balance_quote(offered)

    async def _answer(self, binding: sqlite3.Row, view: dict[str, Any]) -> dict[str, Any]:
        self._check_bound(binding, view)
        result = None
        if view["state"] not in ("cancelled", "denied"):
            if self.metered.can_retrieve(binding["account_id"], binding["request_id"]):
                # Asking the provider (which can record a result or a
                # permanent "never received") only under Balance's own
                # ownership decision: the dispatch is recorded as sent to
                # this database, which owns and serves its service.
                await self.adapter.recover(binding["dispatch_id"])
            else:
                log.info("inference %s: the dispatch is not shown to be this database's; "
                         "its provider is not asked", binding["request_id"])
            result = self.adapter.result(binding["dispatch_id"])
        return {"request_id": binding["request_id"], "charge": view, "result": result}

    async def infer(self, origin: RequestOrigin, args: dict[str, Any]) -> dict[str, Any]:
        """Run (or continue, or replay) one non-streaming request. `origin`
        is the transport's trusted metadata, never part of `args`."""
        args = self._check_args(args, "request_id", "from_account_id", "request")
        caller = await self.verify(args.get("infer_token"), args.get("metered_token"), origin)
        try:
            request = normalize_request(args.get("request"))
        except InvalidInferenceRequest as exc:
            raise RpcError("bad_request", str(exc)) from None
        request_id = self._request_id(args.get("request_id"))
        existing = self.adapter.binding(caller.account_id, request_id)
        guard = None
        if existing is None:
            # A new request: the current quote's policy and Balance quote.
            # A retry of a bound request is judged by `bind` against the
            # quote it was bound under, never re-judged by a later quote.
            # With an approved catalog, the request's model selects its quote
            # (one per invocation; the account, wallet and earlier bindings
            # are unchanged by the choice).
            offered = self.adapter.quote_for(request["model"])
            refusal = policy_refusal(offered, request)
            if refusal is not None:
                raise RpcError("policy_denied", refusal)
            guard = self.metered.guard_binding(
                offered.quote_id, offered.service_id, offered.asset_code,
                offered.max_cost, offered.beneficiary_account_id)
        try:
            binding = self.adapter.bind(
                guard=guard,
                account_id=caller.account_id, execution_id=caller.execution_id,
                request_id=request_id,
                payer_account_id=args.get("from_account_id"), request=request,
            )
        except BindingConflict as exc:
            raise RpcError("conflict", str(exc)) from None
        except InvalidInferenceRequest as exc:
            raise RpcError("bad_request", str(exc)) from None
        first, check_provider = self.metered.submission_checks(
            caller.account_id, caller.execution_id, request_id, binding["request_ref"], binding["quote_id"])
        if first:
            self._check_first_submission(binding)
        if check_provider:
            self._check_executable(binding)
        view = await self.metered.metered_submit(self.ctx, {
            "token": args.get("metered_token"), "source_ip": origin.source_ip,
            "request_id": binding["request_id"],
            "from_account_id": binding["payer_account_id"],
            "quote_id": binding["quote_id"], "request_ref": binding["request_ref"],
        })
        return await self._answer(binding, view)

    async def status(self, origin: RequestOrigin, args: dict[str, Any]) -> dict[str, Any]:
        """Current state and, once available, the private result. Free."""
        args = self._check_args(args, "request_id")
        caller = await self.verify(args.get("infer_token"), args.get("metered_token"), origin)
        binding = self._own_binding(caller, args.get("request_id"))
        view = await self.metered.metered_status(self.ctx, {
            "token": args.get("metered_token"), "source_ip": origin.source_ip,
            "request_id": binding["request_id"],
        })
        return await self._answer(binding, view)

    async def receipt(self, origin: RequestOrigin, args: dict[str, Any]) -> dict[str, Any]:
        """Balance's settlement receipt of the caller's own request, only if
        Balance's record is the one bound to it."""
        args = self._check_args(args, "request_id")
        caller = await self.verify(args.get("infer_token"), args.get("metered_token"), origin)
        binding = self._own_binding(caller, args.get("request_id"))
        read = {"token": args.get("metered_token"), "source_ip": origin.source_ip,
                "request_id": binding["request_id"]}
        refusal: RpcError | None = None
        try:
            receipt = await self.metered.metered_receipt(self.ctx, dict(read))
        except RpcError as exc:
            refusal = exc
        if refusal is None:
            self._check_bound(binding, receipt)
            return receipt
        # A refusal (e.g. not yet settled) describes Balance's record under
        # this (account, request id); it is shown only once that record is
        # established to be this binding's. That is verified OUTSIDE the
        # handler of the refusal: an error raised while verifying (the
        # status read fails, e.g. Auth is unavailable, or the record is not
        # this binding's) then carries no reference to it, not even as its
        # implicit context, so nothing about the record is revealed.
        view = await self.metered.metered_status(self.ctx, dict(read))
        self._check_bound(binding, view)
        raise refusal

    async def reconcile(self, *, limit: int = 100) -> dict[str, int]:
        """Recover exactly the requests this store binds, including Auth finalization.
        Balance limits the scan and tracks its progress across both entry points.
        """
        if type(limit) is not int or not 1 <= limit <= 10_000:
            raise ValueError("limit must be an integer from 1 to 10000")
        self._check_pending(self.metered, self.adapter, startup=False)
        return await self.metered.reconcile(limit, self._owns)

    def _owns(self, row: dict[str, str]) -> bool:
        """Whether a Balance record is exactly this database's binding (its
        reference, identity and dispatch)."""
        b = self.adapter.db.execute(
            "SELECT account_id, request_id, dispatch_id FROM inference_requests "
            "WHERE request_ref = ?", (row["request_ref"],),
        ).fetchone()
        return b is not None and tuple(b) == (
            row["account_id"], row["request_id"], row["dispatch_id"])
