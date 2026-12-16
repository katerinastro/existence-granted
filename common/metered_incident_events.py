"""Trusted Log records of metered settlement incidents: exact, strict shapes.

Shared by the Balance store (which writes these events through its
transactional outbox), its delivery (which refuses to send a malformed one)
and the Trusted Log (which refuses to record a malformed one). One definition,
so the three cannot disagree.

Two event types, both in the reserved `balance.` namespace (only the Balance
producer may write them, only financial readers may read them):

* `balance.metered_incident_opened`: a system-side incident was recorded
  (overrun, conflicting, additional or ambiguous evidence). For an overrun it
  carries the verified cost, the PROPOSED charge (the held maximum) and the
  unfunded difference. It does not say that anything was charged: the
  committed charge is the metered capture event, whose refs name the incident.
* `balance.metered_incident_resolved`: an owner resolved it, with a short
  resolution code.

No raw evidence is carried: no statement id, no service answer, no detail
text, no dispatch reference. Evidence is represented only by its SHA-256
digest (`evidence_digest`), which links the event to the durable incident row
without disclosing it. Every value is an identifier of a fixed form, a short
code, a hex digest or an exact integer; no free text and no floats.
"""

from __future__ import annotations

import re
from typing import Any

from .purchase_intent import SERVICE_ID_RE
from .transfer_intent import AMOUNT_MAX, ASSET_RE, ID_RE, REQUEST_ID_RE

INCIDENT_OPENED = "balance.metered_incident_opened"
INCIDENT_RESOLVED = "balance.metered_incident_resolved"
INCIDENT_EVENT_TYPES: frozenset[str] = frozenset({INCIDENT_OPENED, INCIDENT_RESOLVED})

#: Must equal metered_schema.INCIDENT_KINDS (checked by the tests).
INCIDENT_KINDS = (
    "overrun", "conflicting_evidence", "additional_evidence", "ambiguous_evidence",
)

INCIDENT_ID_RE = re.compile(r"^inc_[0-9a-f]{32}$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
RESOLUTION_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")

_COMMON_FIELDS = (
    "incident_id", "kind", "account_id", "request_id", "service_id", "asset_code",
)
OPENED_FIELDS = _COMMON_FIELDS + (
    "max_amount", "actual_cost", "proposed_charge", "unfunded_amount", "evidence_digest",
)
RESOLVED_FIELDS = _COMMON_FIELDS + ("resolution",)


class InvalidIncidentEvent(ValueError):
    """An incident event does not have exactly its approved shape."""


def _is_int(value: Any, *, minimum: int) -> bool:
    return type(value) is int and minimum <= value <= AMOUNT_MAX


def _check_common(payload: dict[str, Any]) -> None:
    if not isinstance(payload["incident_id"], str) or not INCIDENT_ID_RE.fullmatch(
        payload["incident_id"]
    ):
        raise InvalidIncidentEvent("incident_id is malformed")
    if payload["kind"] not in INCIDENT_KINDS:
        raise InvalidIncidentEvent("kind is unknown")
    if not isinstance(payload["account_id"], str) or not ID_RE.fullmatch(payload["account_id"]):
        raise InvalidIncidentEvent("account_id is malformed")
    if not isinstance(payload["request_id"], str) or not REQUEST_ID_RE.fullmatch(
        payload["request_id"]
    ):
        raise InvalidIncidentEvent("request_id is malformed")
    if not isinstance(payload["service_id"], str) or not SERVICE_ID_RE.fullmatch(
        payload["service_id"]
    ):
        raise InvalidIncidentEvent("service_id is malformed")
    if not isinstance(payload["asset_code"], str) or not ASSET_RE.fullmatch(
        payload["asset_code"]
    ):
        raise InvalidIncidentEvent("asset_code is malformed")


def check_incident_event(event_type: Any, payload: Any) -> None:
    """Raise InvalidIncidentEvent unless `payload` is exactly a well-formed
    payload of `event_type` (one of INCIDENT_EVENT_TYPES)."""
    if event_type not in INCIDENT_EVENT_TYPES:
        raise InvalidIncidentEvent("not a metered incident event type")
    if not isinstance(payload, dict):
        raise InvalidIncidentEvent("payload must be an object")
    fields = OPENED_FIELDS if event_type == INCIDENT_OPENED else RESOLVED_FIELDS
    if set(payload) != set(fields):
        raise InvalidIncidentEvent("payload must have exactly the incident event fields")
    _check_common(payload)
    if event_type == INCIDENT_RESOLVED:
        resolution = payload["resolution"]
        if not isinstance(resolution, str) or not RESOLUTION_RE.fullmatch(resolution):
            raise InvalidIncidentEvent("resolution must be a short lowercase code")
        return

    if not _is_int(payload["max_amount"], minimum=1):
        raise InvalidIncidentEvent("max_amount must be a positive integer of subunits")
    if not isinstance(payload["evidence_digest"], str) or not DIGEST_RE.fullmatch(
        payload["evidence_digest"]
    ):
        raise InvalidIncidentEvent("evidence_digest must be a SHA-256 hex digest")
    actual, proposed, unfunded = (
        payload["actual_cost"], payload["proposed_charge"], payload["unfunded_amount"],
    )
    if actual is not None and not _is_int(actual, minimum=0):
        raise InvalidIncidentEvent("actual_cost must be null or a non-negative integer")
    if payload["kind"] == "overrun":
        # The proposed charge is the held maximum; the rest is unfunded.
        if actual is None or not _is_int(proposed, minimum=1) or not _is_int(unfunded, minimum=1):
            raise InvalidIncidentEvent("an overrun carries its cost, proposed charge and gap")
        if proposed != payload["max_amount"] or actual <= payload["max_amount"]:
            raise InvalidIncidentEvent("an overrun proposes exactly the held maximum")
        if unfunded != actual - payload["max_amount"]:
            raise InvalidIncidentEvent("the unfunded amount must be the full difference")
    elif proposed is not None or unfunded is not None:
        raise InvalidIncidentEvent("only an overrun proposes a charge")
