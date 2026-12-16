"""Trusted Log records of external receipt evidence: exact, strict shapes.

Shared by the Balance store (which writes these events through its
transactional outbox), its delivery (which refuses to send a malformed one)
and the Trusted Log (which refuses to record a malformed one). One definition,
so the three cannot disagree. See balance_service/external_receipts.py.

Two event types, both in the reserved `balance.` namespace (only the Balance
producer may write them, only financial readers may read them):

* `balance.external_observation_recorded`: a trusted channel's observation of
  an external incoming movement was linked to its canonical receipt, and what
  it did to the receipt's status (`status_before` -> `status_after`, with an
  `outcome` code). It never means that funds were issued: an issuance is the
  ordinary `balance.issued` event of the approved credit, whose refs name the
  receipt.
* `balance.external_observation_held`: an observation could not be linked to
  an owner-registered settlement source (unlinked identity) and was held for
  review. It created no receipt.

No raw external data is carried: no native transaction reference, no
external account identifier, no free text. Evidence is represented only by
its SHA-256 digest (`evidence_digest`). Every value is an identifier of a
fixed form, a short code, a currency code, a hex digest or an exact integer
amount of external minor units; no floats.
"""

from __future__ import annotations

import re
from typing import Any

from .transfer_intent import AMOUNT_MAX, ID_RE

EXTERNAL_OBSERVATION_RECORDED = "balance.external_observation_recorded"
EXTERNAL_OBSERVATION_HELD = "balance.external_observation_held"
EXTERNAL_EVENT_TYPES: frozenset[str] = frozenset({
    EXTERNAL_OBSERVATION_RECORDED, EXTERNAL_OBSERVATION_HELD,
})

#: What a trusted channel may report about an external movement.
REPORTED_STATUSES = ("pending", "confirmed", "failed")
#: Status of a canonical receipt. Only `confirmed` (and not under review) can
#: be approved; `credited` is set only together with the ledger issuance.
RECEIPT_STATUSES = ("pending", "confirmed", "failed", "unresolved", "credited")
#: What an observation did to its receipt.
OBSERVATION_OUTCOMES = (
    "registered", "confirmed", "failed", "corroborated", "stale", "conflict", "under_review",
)
#: Why an observation was held instead of being linked to a receipt.
HELD_REASONS = ("unlinked_account",)

#: (receipt status before, reported status) -> (outcome, status after) for
#: an observation whose material facts match the receipt's. The single
#: definition of the receipt state machine: the Balance store records by it
#: (external_schema.next_state) and every boundary validates events by it.
SAME_FACTS_TRANSITIONS: dict[tuple[str, str], tuple[str, str]] = {
    ("pending", "pending"): ("corroborated", "pending"),
    ("pending", "confirmed"): ("confirmed", "confirmed"),
    ("pending", "failed"): ("failed", "failed"),
    ("confirmed", "pending"): ("stale", "confirmed"),
    ("confirmed", "confirmed"): ("corroborated", "confirmed"),
    # Settled, then reported failed before approval: contradictory.
    ("confirmed", "failed"): ("conflict", "unresolved"),
    ("failed", "pending"): ("stale", "failed"),
    ("failed", "failed"): ("corroborated", "failed"),
    # Reported failed, then settled: contradictory.
    ("failed", "confirmed"): ("conflict", "unresolved"),
    ("credited", "pending"): ("stale", "credited"),
    ("credited", "confirmed"): ("corroborated", "credited"),
    # A reversal reported after the credit: flagged, never debited.
    ("credited", "failed"): ("conflict", "credited"),
}


def observation_transition_allowed(reported: Any, outcome: Any, before: Any,
                                   after: Any) -> bool:
    """Whether (reported status, outcome, status before -> after) is a
    transition the receipt state machine can produce, with the observation's
    facts matching the receipt's or not."""
    if reported not in REPORTED_STATUSES:
        return False
    if before is None:
        # Registration: the receipt starts from the reported status.
        return outcome == "registered" and after == reported
    if before == "unresolved":
        return outcome in ("under_review", "conflict") and after == "unresolved"
    if before not in RECEIPT_STATUSES:
        return False
    # Different material facts: never overwritten, held for review (a
    # credited receipt stays credited and is flagged).
    if (outcome, after) == ("conflict", "credited" if before == "credited" else "unresolved"):
        return True
    return SAME_FACTS_TRANSITIONS.get((before, reported)) == (outcome, after)


def _digest_id(prefix: str, digest: str) -> str:
    return f"{prefix}{digest[:32]}"

OBSERVATION_ID_RE = re.compile(r"^xo_[0-9a-f]{32}$")
RECEIPT_ID_RE = re.compile(r"^xr_[0-9a-f]{32}$")
REVIEW_ID_RE = re.compile(r"^xh_[0-9a-f]{32}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
#: External currency code (configuration, e.g. "USD"); not an internal asset.
CURRENCY_RE = re.compile(r"^[A-Z][A-Z0-9]{2,11}$")

_AMOUNT_FIELDS = ("currency", "gross_minor", "fee_minor", "net_minor")
RECORDED_FIELDS = (
    "observation_id", "receipt_id", "source_id", "channel_id", "reported_status",
    "outcome", "status_before", "status_after", *_AMOUNT_FIELDS, "evidence_digest",
)
HELD_FIELDS = (
    "review_id", "channel_id", "reason", "reported_status", *_AMOUNT_FIELDS,
    "evidence_digest",
)


class InvalidExternalEvent(ValueError):
    """An external receipt event does not have exactly its approved shape."""


def external_amounts_problem(currency: Any, gross: Any, fee: Any, net: Any) -> str | None:
    """Why (currency, gross, fee, net) is not an exact, consistent external
    amount in integer minor units, or None. gross > 0, 0 <= fee <= gross,
    net = gross - fee; plain ints only (no bool, float or text)."""
    if not isinstance(currency, str) or not CURRENCY_RE.fullmatch(currency):
        return "currency is malformed"
    for name, value, minimum in (("gross_minor", gross, 1), ("fee_minor", fee, 0),
                                 ("net_minor", net, 0)):
        if type(value) is not int or not minimum <= value <= AMOUNT_MAX:
            return f"{name} must be an exact integer of minor units in range"
    if fee > gross:
        return "fee_minor exceeds gross_minor"
    if net != gross - fee:
        return "net_minor must equal gross_minor - fee_minor exactly"
    return None


def _check_id(payload: dict[str, Any], key: str, pattern: re.Pattern[str]) -> None:
    value = payload[key]
    if not isinstance(value, str) or not pattern.fullmatch(value):
        raise InvalidExternalEvent(f"{key} is malformed")


def check_external_event(event_type: Any, payload: Any) -> None:
    """Raise InvalidExternalEvent unless `payload` is exactly a well-formed
    payload of `event_type` (one of EXTERNAL_EVENT_TYPES)."""
    if event_type not in EXTERNAL_EVENT_TYPES:
        raise InvalidExternalEvent("not an external receipt event type")
    if not isinstance(payload, dict):
        raise InvalidExternalEvent("payload must be an object")
    fields = RECORDED_FIELDS if event_type == EXTERNAL_OBSERVATION_RECORDED else HELD_FIELDS
    if set(payload) != set(fields):
        raise InvalidExternalEvent("payload must have exactly the external event fields")
    _check_id(payload, "channel_id", ID_RE)
    _check_id(payload, "evidence_digest", DIGEST_RE)
    if payload["reported_status"] not in REPORTED_STATUSES:
        raise InvalidExternalEvent("reported_status is unknown")
    problem = external_amounts_problem(
        payload["currency"], payload["gross_minor"], payload["fee_minor"], payload["net_minor"],
    )
    if problem is not None:
        raise InvalidExternalEvent(problem)

    if event_type == EXTERNAL_OBSERVATION_HELD:
        _check_id(payload, "review_id", REVIEW_ID_RE)
        if payload["review_id"] != _digest_id("xh_", payload["evidence_digest"]):
            raise InvalidExternalEvent("review_id is not derived from the evidence digest")
        if payload["reason"] not in HELD_REASONS:
            raise InvalidExternalEvent("reason is unknown")
        return

    _check_id(payload, "observation_id", OBSERVATION_ID_RE)
    if payload["observation_id"] != _digest_id("xo_", payload["evidence_digest"]):
        raise InvalidExternalEvent("observation_id is not derived from the evidence digest")
    _check_id(payload, "receipt_id", RECEIPT_ID_RE)
    _check_id(payload, "source_id", ID_RE)
    if payload["outcome"] not in OBSERVATION_OUTCOMES:
        raise InvalidExternalEvent("outcome is unknown")
    if payload["status_after"] not in RECEIPT_STATUSES:
        raise InvalidExternalEvent("status_after is unknown")
    before = payload["status_before"]
    if payload["outcome"] == "registered":
        if before is not None:
            raise InvalidExternalEvent("a registration has no previous status")
    elif before not in RECEIPT_STATUSES:
        raise InvalidExternalEvent("status_before is unknown")
    if not observation_transition_allowed(payload["reported_status"], payload["outcome"],
                                          before, payload["status_after"]):
        raise InvalidExternalEvent("the outcome and status transition are not possible")
    if (payload["status_after"] == "credited" and payload["outcome"] != "conflict"
            and payload["net_minor"] <= 0):
        # Any non-conflict outcome on a credited receipt means the facts
        # match the receipt's, and a credited receipt has a positive net
        # (external_receipts CHECK). Only a conflict (changed facts) may
        # carry other amounts.
        raise InvalidExternalEvent("a credited receipt's matching facts have a positive net")
