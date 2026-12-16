"""The immutable intent of a fixed-price purchase from a trusted internal service.

Shared by Account & Authority and Balance & Transactions so both compute the
same digest from the same normalized fields. Neither side trusts the other's
digest: each normalizes the fields it was given and computes its own.

A purchase is identified by (account_id, request_id): the purchase id is
scoped to the verified paying account. The digest binds it to everything
else:

* authority context: the verified Auth account and execution, and the
  dedicated purchase capability (so a purchase digest can never equal a
  transfer digest, whatever the fields);
* the paying wallet;
* the service and the offer (quote) it is bought under, and the payer's
  opaque request reference (what is being bought from that offer);
* the exact asset and price, and the beneficiary wallet. These three are
  copied from the service-side offer, never taken from the payer.

The fulfillment reference the service uses as its own idempotency key is
derived from the digest (`fulfillment_id`), so it is bound to the whole
intent and stable across retries and restarts.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .config import BALANCE_PURCHASE_CAPABILITY
from .transfer_intent import AMOUNT_MAX, ASSET_RE, ID_RE, REQUEST_ID_RE

INTENT_VERSION = 1

#: Service ids name a service owner (`owner_ref` of its beneficiary wallet).
SERVICE_ID_RE = re.compile(r"^[a-z][a-z0-9_.\-]{0,63}$")

INTENT_FIELDS = (
    "account_id", "execution_id", "request_id", "payer_account_id",
    "service_id", "offer_id", "request_ref",
    "asset_code", "amount", "beneficiary_account_id",
)


class InvalidPurchaseIntent(ValueError):
    """A purchase intent is malformed. Nothing was changed."""


def normalize_purchase_intent(raw: Any) -> dict[str, Any]:
    """Return a validated copy with exactly INTENT_FIELDS, or raise.

    `amount` (the price) must be a plain int of subunits, 1 .. 2**63 - 1.
    """
    if not isinstance(raw, dict):
        raise InvalidPurchaseIntent("intent must be an object")
    if set(raw) != set(INTENT_FIELDS):
        raise InvalidPurchaseIntent("intent must have exactly the purchase fields")
    out: dict[str, Any] = {}
    for key in ("account_id", "execution_id", "payer_account_id", "offer_id",
                "request_ref", "beneficiary_account_id"):
        value = raw[key]
        if not isinstance(value, str) or not ID_RE.fullmatch(value):
            raise InvalidPurchaseIntent(f"{key} is malformed")
        out[key] = value
    request_id = raw["request_id"]
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        raise InvalidPurchaseIntent("request_id is malformed")
    out["request_id"] = request_id
    service_id = raw["service_id"]
    if not isinstance(service_id, str) or not SERVICE_ID_RE.fullmatch(service_id):
        raise InvalidPurchaseIntent("service_id is malformed")
    out["service_id"] = service_id
    asset_code = raw["asset_code"]
    if not isinstance(asset_code, str) or not ASSET_RE.fullmatch(asset_code):
        raise InvalidPurchaseIntent("asset_code is malformed")
    out["asset_code"] = asset_code
    amount = raw["amount"]
    if type(amount) is not int or not 0 < amount <= AMOUNT_MAX:
        raise InvalidPurchaseIntent("amount must be a positive integer number of subunits")
    out["amount"] = amount
    if out["payer_account_id"] == out["beneficiary_account_id"]:
        raise InvalidPurchaseIntent("payer and beneficiary must differ")
    return out


def purchase_digest(intent: dict[str, Any]) -> str:
    """SHA-256 over the normalized intent, its version and the capability."""
    normalized = normalize_purchase_intent(intent)
    body = {
        "v": INTENT_VERSION,
        "kind": "purchase",
        "capability": BALANCE_PURCHASE_CAPABILITY,
        **normalized,
    }
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


def fulfillment_id(intent: dict[str, Any]) -> str:
    """The service-side idempotency key of one purchase intent."""
    return f"ful_{purchase_digest(intent)[:40]}"


#: What the service is asked to fulfill: no payer identity. `fulfillment_id`
#: carries the binding to the whole intent.
ORDER_FIELDS = (
    "fulfillment_id", "service_id", "offer_id", "request_ref",
    "asset_code", "amount", "beneficiary_account_id",
)


def order_digest(order: dict[str, Any]) -> str:
    """SHA-256 over exactly the ORDER_FIELDS of an order.

    The service stores it with each fulfillment and echoes it, with the
    `fulfillment_id`, in every fulfillment and result answer. The
    coordinator recomputes it from its own record and applies an answer only
    if both match, so an answer can never be applied to another purchase.
    (Unchanged encoding: existing service records stay valid.)"""
    if not isinstance(order, dict) or set(order) != set(ORDER_FIELDS):
        raise InvalidPurchaseIntent("order must have exactly the order fields")
    body = {k: order[k] for k in ORDER_FIELDS}
    return hashlib.sha256(
        json.dumps(body, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
