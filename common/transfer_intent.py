"""The immutable intent of an internal account-to-account transfer.

Shared by Account & Authority and Balance & Transactions so both compute the
same digest from the same normalized fields. Neither side trusts the other's
digest: each normalizes the fields it was given and computes its own.

An intent is identified by (account_id, request_id): the request id is scoped
to the verified paying account. The digest binds that id to everything else:

* authority context: the verified Auth account and execution, and the
  dedicated transfer capability;
* payer wallet, recipient wallet, asset code and exact amount in subunits.

A retry with the same id and the same digest is the same transfer. The same
id with any other field changed is a conflict, on both sides. Nothing else (a
fresh token of the same execution, the source IP) is part of the intent.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

from .config import BALANCE_TRANSFER_CAPABILITY

INTENT_VERSION = 1

#: Same alphabet as Balance identifiers.
ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")
#: Shorter, so Balance can derive its own hold/capture/void request ids from
#: it within the 128-character identifier limit.
REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,95}$")
ASSET_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
AMOUNT_MAX = 2**63 - 1

INTENT_FIELDS = (
    "account_id", "execution_id", "request_id",
    "payer_account_id", "payee_account_id", "asset_code", "amount",
)


class InvalidIntent(ValueError):
    """A transfer intent is malformed. Nothing was changed."""


def normalize_intent(raw: Any) -> dict[str, Any]:
    """Return a validated copy with exactly INTENT_FIELDS, or raise.

    `amount` must be a plain int of subunits, 1 .. 2**63 - 1: no float, bool,
    string or Decimal, no zero, no rounding.
    """
    if not isinstance(raw, dict):
        raise InvalidIntent("intent must be an object")
    if set(raw) != set(INTENT_FIELDS):
        raise InvalidIntent("intent must have exactly the transfer fields")
    out: dict[str, Any] = {}
    for key in ("account_id", "execution_id", "payer_account_id", "payee_account_id"):
        value = raw[key]
        if not isinstance(value, str) or not ID_RE.fullmatch(value):
            raise InvalidIntent(f"{key} is malformed")
        out[key] = value
    request_id = raw["request_id"]
    if not isinstance(request_id, str) or not REQUEST_ID_RE.fullmatch(request_id):
        raise InvalidIntent("request_id is malformed")
    out["request_id"] = request_id
    asset_code = raw["asset_code"]
    if not isinstance(asset_code, str) or not ASSET_RE.fullmatch(asset_code):
        raise InvalidIntent("asset_code is malformed")
    out["asset_code"] = asset_code
    amount = raw["amount"]
    if type(amount) is not int or not 0 < amount <= AMOUNT_MAX:
        raise InvalidIntent("amount must be a positive integer number of subunits")
    out["amount"] = amount
    if out["payer_account_id"] == out["payee_account_id"]:
        raise InvalidIntent("payer and recipient must differ")
    return out


def intent_digest(intent: dict[str, Any]) -> str:
    """SHA-256 over the normalized intent, its version and the capability."""
    normalized = normalize_intent(intent)
    body = {
        "v": INTENT_VERSION,
        "capability": BALANCE_TRANSFER_CAPABILITY,
        **normalized,
    }
    text = json.dumps(body, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()
