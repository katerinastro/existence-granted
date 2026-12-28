"""Correlate the first Auth reply before Balance knows a reservation ID."""
import hashlib
import json


def reservation_reference(flow: str, intent_digest: str, reservation_id: str,
                          outcome: str) -> str:
    """A cross-check for mixed-up replies, not authentication of the sender."""
    fields = ["wallet-reservation-v1", flow, intent_digest, reservation_id, outcome]
    return hashlib.sha256(json.dumps(fields, separators=(",", ":")).encode()).hexdigest()
