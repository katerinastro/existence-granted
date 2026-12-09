"""Hash chaining for the trusted log.

The chain does not make the log immutable -- root on the control plane can
rewrite the database file. It makes tampering *detectable*, which is what we
need alongside the WORM export: the export gives us an unalterable copy, and the
chain lets us prove the live database still matches it.

Entries are hashed over a canonical serialisation so that a re-encode with
different key ordering or whitespace does not change the hash.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

GENESIS_HASH = "0" * 64


def canonical_json(payload: Any) -> str:
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)


def entry_hash(
    *,
    prev_hash: str,
    ts: str,
    producer: str,
    event_type: str,
    actor: str,
    payload: Any,
) -> str:
    material = "\x1f".join(
        [prev_hash, ts, producer, event_type, actor, canonical_json(payload)]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def content_hash(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_chain(entries: list[dict[str, Any]]) -> tuple[bool, int | None, str]:
    """Verify a contiguous, ascending run of log entries.

    Returns (ok, first_bad_seq, reason). Entries must be ordered by seq and must
    not have gaps -- a gap is itself a failure, since deletion is the tampering
    we most care about.
    """
    prev = None
    for entry in entries:
        seq = entry["seq"]

        if prev is not None and seq != prev["seq"] + 1:
            return False, seq, f"sequence gap after {prev['seq']}"

        expected_prev = GENESIS_HASH if prev is None else prev["entry_hash"]
        if prev is not None and entry["prev_hash"] != expected_prev:
            return False, seq, "prev_hash does not match preceding entry"

        payload = entry["payload"]
        if isinstance(payload, str):
            payload = json.loads(payload)

        recomputed = entry_hash(
            prev_hash=entry["prev_hash"],
            ts=entry["ts"],
            producer=entry["producer"],
            event_type=entry["event_type"],
            actor=entry["actor"],
            payload=payload,
        )
        if recomputed != entry["entry_hash"]:
            return False, seq, "entry_hash does not match content"

        prev = entry

    return True, None, "ok"
