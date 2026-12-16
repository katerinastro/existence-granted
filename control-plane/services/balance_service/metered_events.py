"""Outbox events of metered settlement incidents (see metered.py).

Each incident row writes `balance.metered_incident_opened` in the SAME
transaction that inserts it, and `balance.metered_incident_resolved` in the
same transaction that resolves it, through the store's existing transactional
outbox (outbox.py). Delivery to the Trusted Log is the existing post-commit,
opt-in relay (delivery.py): at least once, recorded once per event id.

* Stable event ids: derived from the incident id (itself derived from the
  incident's content-bound dedupe key), so a replay, a retry or a restart can
  never produce a second, different event for the same fact.
* Strict shapes: payloads are built from the stored row and checked with
  common.metered_incident_events before they are enqueued; the delivery and
  the Trusted Log check them again.
* No raw evidence: the payload carries the evidence DIGEST only, never the
  statement id, the service answer or the incident detail.

`verify_incident_events` (used by BalanceStore.verify) checks that every
incident has exactly the events its row implies, with exactly the expected
content, and that no incident event exists without its incident.
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from typing import Any

from common.metered_incident_events import (
    INCIDENT_EVENT_TYPES,
    INCIDENT_OPENED,
    INCIDENT_RESOLVED,
    InvalidIncidentEvent,
    check_incident_event,
)

from . import outbox
from .errors import LedgerInvariantError

#: Actor recorded for incidents the coordinator opens on the system side.
METERED_ACTOR = "balance_metered"


def opened_source_id(incident_id: str) -> str:
    return f"metered_incident_opened:{incident_id}"


def resolved_source_id(incident_id: str) -> str:
    return f"metered_incident_resolved:{incident_id}"


def opened_event_id(incident_id: str) -> str:
    return outbox.event_id_for(opened_source_id(incident_id))


def resolved_event_id(incident_id: str) -> str:
    return outbox.event_id_for(resolved_source_id(incident_id))


def _evidence_fingerprint(incident: Mapping[str, Any]) -> str:
    """The content digest of the evidence: the statement's evidence digest,
    or, for an incident about a whole answer, the answer's digest (its
    evidence_ref). Never the evidence itself."""
    return incident["evidence_digest"] or incident["evidence_ref"]


def opened_payload(incident: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "incident_id": incident["incident_id"],
        "kind": incident["kind"],
        "account_id": incident["account_id"],
        "request_id": incident["request_id"],
        "service_id": incident["service_id"],
        "asset_code": incident["asset_code"],
        "max_amount": incident["max_amount"],
        "actual_cost": incident["actual_cost"],
        "proposed_charge": incident["proposed_charge"],
        "unfunded_amount": incident["unfunded_amount"],
        "evidence_digest": _evidence_fingerprint(incident),
    }


def resolved_payload(incident: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "incident_id": incident["incident_id"],
        "kind": incident["kind"],
        "account_id": incident["account_id"],
        "request_id": incident["request_id"],
        "service_id": incident["service_id"],
        "asset_code": incident["asset_code"],
        "resolution": incident["resolution"],
    }


def _enqueue(conn, event_type: str, source_id: str, actor: str,
             payload: dict[str, Any], occurred_at: str) -> str:
    try:
        check_incident_event(event_type, payload)
    except InvalidIncidentEvent as exc:
        # Refuse to write (and roll back the incident with it) rather than
        # record an event the Trusted Log would refuse.
        raise LedgerInvariantError(f"metered incident event is malformed: {exc}") from None
    return outbox.enqueue(conn, event_type, source_id=source_id, actor=actor,
                          payload=payload, occurred_at=occurred_at)


def enqueue_incident_opened(conn, incident: Mapping[str, Any]) -> str:
    """Write the opened event inside the transaction that inserted the row."""
    return _enqueue(conn, INCIDENT_OPENED, opened_source_id(incident["incident_id"]),
                    METERED_ACTOR, opened_payload(incident), incident["created_at"])


def enqueue_incident_resolved(conn, incident: Mapping[str, Any]) -> str:
    """Write the resolved event inside the transaction that resolved the row."""
    if incident["state"] != "resolved":
        raise LedgerInvariantError("only a resolved incident has a resolved event")
    return _enqueue(conn, INCIDENT_RESOLVED, resolved_source_id(incident["incident_id"]),
                    incident["resolved_by"], resolved_payload(incident), incident["resolved_at"])


def verify_incident_events(
    incidents: Mapping[str, Mapping[str, Any]], events: Mapping[str, Mapping[str, Any]],
) -> list[str]:
    """Every incident has its opened event, and a resolved one exactly when
    resolved, with exactly the expected type, actor, time and payload; no
    incident event exists without its incident. Read-only."""
    problems: list[str] = []
    expected: dict[str, tuple[str, str, str, str, dict[str, Any]]] = {}
    for incident_id, inc in incidents.items():
        expected[opened_event_id(incident_id)] = (
            f"incident {incident_id}", INCIDENT_OPENED, METERED_ACTOR, inc["created_at"],
            opened_payload(inc),
        )
        if inc["state"] == "resolved":
            expected[resolved_event_id(incident_id)] = (
                f"incident {incident_id} resolution", INCIDENT_RESOLVED, inc["resolved_by"],
                inc["resolved_at"], resolved_payload(inc),
            )
    for event_id, (label, event_type, actor, occurred_at, payload) in expected.items():
        event = events.get(event_id)
        if event is None:
            problems.append(f"{label}: no event")
            continue
        try:
            stored = json.loads(event["payload"])
        except (TypeError, ValueError):
            stored = None
        if (
            event["event_type"] != event_type
            or event["actor"] != actor
            or event["occurred_at"] != occurred_at
            or not isinstance(stored, dict)
            or set(stored) != set(payload)
            or any(stored[k] != v or type(stored[k]) is not type(v) for k, v in payload.items())
        ):
            problems.append(f"{label}: event does not match")
    for event_id, event in events.items():
        if event["event_type"] in INCIDENT_EVENT_TYPES and event_id not in expected:
            problems.append(f"event {event_id}: no incident record")
    return problems
