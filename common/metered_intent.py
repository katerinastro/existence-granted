"""The immutable intent of one metered activity, and its dispatch and evidence.

Shared by Account & Authority, Balance & Transactions and the trusted
metering service, so all compute the same digests from the same normalized
fields. Nobody trusts another's digest: each side normalizes what it was
given and computes its own.

A metered activity is identified by (account_id, request_id): the id is
scoped to the verified paying account. The digest binds it to:

* authority context: the verified Auth account and execution, and the
  dedicated metered capability (so a metered digest can never equal a
  transfer or purchase digest, whatever the fields);
* the paying wallet;
* the service and the quote it runs under, and the payer's opaque request
  reference (what is to be done);
* the exact asset, the authorized MAXIMUM cost and the beneficiary wallet.
  These three are copied from the service-side quote, never from the payer.

Unlike a purchase, the price is not known in advance: the agent is charged
the verified cost actually incurred, up to `max_amount`. The dispatch
reference the service uses as its idempotency key is derived from the
digest (`dispatch_id`), so it is bound to the whole intent and stable across
retries and restarts.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .config import BALANCE_METERED_CAPABILITY
from .purchase_intent import SERVICE_ID_RE
from .transfer_intent import AMOUNT_MAX, ASSET_RE, ID_RE, REQUEST_ID_RE

INTENT_VERSION = 1

INTENT_FIELDS = (
    "account_id", "execution_id", "request_id", "payer_account_id",
    "service_id", "quote_id", "request_ref",
    "asset_code", "max_amount", "beneficiary_account_id",
)

#: What the service is asked to run: no payer identity. `dispatch_id`
#: carries the binding to the whole intent.
DISPATCH_FIELDS = (
    "dispatch_id", "service_id", "quote_id", "request_ref",
    "asset_code", "max_amount", "beneficiary_account_id",
)

#: The exact fields of one cost statement in a service answer.
STATEMENT_FIELDS = ("statement_id", "kind", "actual_cost", "action_outcome")
STATEMENT_KINDS = ("final", "amendment")
ACTION_OUTCOMES = ("succeeded", "failed")


class InvalidMeteredIntent(ValueError):
    """A metered intent, dispatch or statement is malformed. Nothing changed."""


def _canonical(body: Any) -> str:
    return json.dumps(body, sort_keys=True, separators=(",", ":"))


def normalize_metered_intent(raw: Any) -> dict[str, Any]:
    """Return a validated copy with exactly INTENT_FIELDS, or raise.

    `max_amount` must be a plain int of subunits, 1 .. 2**63 - 1.
    """
    if not isinstance(raw, dict):
        raise InvalidMeteredIntent("intent must be an object")
    if set(raw) != set(INTENT_FIELDS):
        raise InvalidMeteredIntent("intent must have exactly the metered fields")
    out: dict[str, Any] = {}
    for key in ("account_id", "execution_id", "payer_account_id", "quote_id",
                "request_ref", "beneficiary_account_id"):
        value = raw[key]
        if not isinstance(value, str) or not ID_RE.fullmatch(value):
            raise InvalidMeteredIntent(f"{key} is malformed")
        out[key] = value
    request_id = raw["request_id"]
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        raise InvalidMeteredIntent("request_id is malformed")
    out["request_id"] = request_id
    service_id = raw["service_id"]
    if not isinstance(service_id, str) or not SERVICE_ID_RE.fullmatch(service_id):
        raise InvalidMeteredIntent("service_id is malformed")
    out["service_id"] = service_id
    asset_code = raw["asset_code"]
    if not isinstance(asset_code, str) or not ASSET_RE.fullmatch(asset_code):
        raise InvalidMeteredIntent("asset_code is malformed")
    out["asset_code"] = asset_code
    max_amount = raw["max_amount"]
    if type(max_amount) is not int or not 0 < max_amount <= AMOUNT_MAX:
        raise InvalidMeteredIntent("max_amount must be a positive integer number of subunits")
    out["max_amount"] = max_amount
    if out["payer_account_id"] == out["beneficiary_account_id"]:
        raise InvalidMeteredIntent("payer and beneficiary must differ")
    return out


def metered_digest(intent: dict[str, Any]) -> str:
    """SHA-256 over the normalized intent, its version and the capability."""
    normalized = normalize_metered_intent(intent)
    body = {
        "v": INTENT_VERSION,
        "kind": "metered",
        "capability": BALANCE_METERED_CAPABILITY,
        **normalized,
    }
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


def dispatch_id(intent: dict[str, Any]) -> str:
    """The service-side idempotency key of one metered intent."""
    return f"dsp_{metered_digest(intent)[:40]}"


def dispatch_digest(dispatch: dict[str, Any]) -> str:
    """SHA-256 over exactly the DISPATCH_FIELDS of a dispatch request.

    The service stores it with each dispatch record and echoes it, with the
    `dispatch_id`, in every answer. The coordinator recomputes it from its
    own record and applies an answer only if both match."""
    if not isinstance(dispatch, dict) or set(dispatch) != set(DISPATCH_FIELDS):
        raise InvalidMeteredIntent("dispatch must have exactly the dispatch fields")
    body = {"kind": "metered_dispatch", **{k: dispatch[k] for k in DISPATCH_FIELDS}}
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


def check_statement(raw: Any) -> dict[str, Any]:
    """A validated copy of one cost statement, or InvalidMeteredIntent.

    `actual_cost` is an exact integer of subunits, 0 .. 2**63 - 1 (zero is a
    valid verified cost). `action_outcome` says whether the requested action
    succeeded; it says nothing about cost."""
    if not isinstance(raw, dict) or set(raw) != set(STATEMENT_FIELDS):
        raise InvalidMeteredIntent("statement must have exactly the statement fields")
    statement_id = raw["statement_id"]
    if not isinstance(statement_id, str) or not ID_RE.fullmatch(statement_id):
        raise InvalidMeteredIntent("statement_id is malformed")
    if raw["kind"] not in STATEMENT_KINDS:
        raise InvalidMeteredIntent("statement kind is unknown")
    cost = raw["actual_cost"]
    if type(cost) is not int or not 0 <= cost <= AMOUNT_MAX:
        raise InvalidMeteredIntent("actual_cost must be a non-negative integer of subunits")
    if raw["action_outcome"] not in ACTION_OUTCOMES:
        raise InvalidMeteredIntent("action_outcome is unknown")
    return {k: raw[k] for k in STATEMENT_FIELDS}


def check_statements(raw: Any) -> list[dict[str, Any]]:
    """The validated statement list of a `final` answer: exactly one
    `final` statement, first, then zero or more `amendment` statements,
    all with distinct ids. Anything else is ambiguous evidence."""
    if not isinstance(raw, list) or not raw:
        raise InvalidMeteredIntent("statements must be a non-empty list")
    out = [check_statement(s) for s in raw]
    if out[0]["kind"] != "final" or any(s["kind"] != "amendment" for s in out[1:]):
        raise InvalidMeteredIntent("exactly one final statement must come first")
    if len({s["statement_id"] for s in out}) != len(out):
        raise InvalidMeteredIntent("statement ids must be distinct")
    return out


def evidence_digest(dispatch_ref: str, statement: dict[str, Any]) -> str:
    """Binds one statement to the dispatch it is about."""
    body = {"kind": "metered_evidence", "dispatch_id": dispatch_ref,
            **check_statement(statement)}
    return hashlib.sha256(_canonical(body).encode()).hexdigest()


def answer_digest(answer: Any) -> str:
    """A stable fingerprint of a whole (possibly malformed) answer, used to
    record each distinct ambiguous or conflicting answer once."""
    try:
        text = _canonical(answer)
    except (TypeError, ValueError):
        text = repr(answer)
    return hashlib.sha256(text.encode()).hexdigest()
