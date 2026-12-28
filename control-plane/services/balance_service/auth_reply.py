"""Shared checks at the Balance/Auth boundary. An ambiguous reply stays pending."""
from typing import Any

from common.reservation_reply import reservation_reference


def matches_reply(result: Any, outcomes: frozenset[str], reservation: str | None,
                  extra: dict[str, Any], *, flow: str, intent_digest: str) -> bool:
    if not isinstance(result, dict):
        return False
    outcome = result.get("outcome")
    if type(outcome) is not str or outcome not in outcomes:
        return False
    if outcome in ("cancelled", "denied") and result.get("reason") is not None:
        if not isinstance(result["reason"], str):
            return False
    if reservation is None and outcome not in ("unknown", "conflict"):
        # Applies also to cancellation before the reserve reply arrives.
        rid = result.get("reservation_id")
        if not isinstance(rid, str) or not rid:
            return False
        if result.get("reservation_ref") != reservation_reference(flow, intent_digest, rid, outcome):
            return False
    if reservation is not None and (not reservation or result.get("reservation_id") != reservation):
        return False
    # Only finalization sends an operation ID. Both identifiers must match,
    # even on retry after Auth committed but the original response was lost.
    if "operation_id" in extra:
        operation = extra["operation_id"]
        return (isinstance(reservation, str) and bool(reservation)
                and isinstance(operation, str) and bool(operation)
                and result.get("operation_id") == operation)
    return True
