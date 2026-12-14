"""Hash chaining for the trusted log.

The chain does not make the log immutable -- root on the control plane can
rewrite the database file. It makes a *partial* edit detectable: changing or
removing one entry breaks the links after it. It is unkeyed SHA-256, so anyone
who can rewrite the file can also recompute every later hash, and a rewritten
chain verifies cleanly. Truncating the end leaves no break at all. Both are
caught only by comparing against a copy or head hash held somewhere the
attacker cannot write, and nothing does that comparison automatically yet.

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


def verify_chain(
    entries: list[dict[str, Any]],
    *,
    expected_first_seq: int | None = None,
    expected_prev_hash: str | None = None,
) -> tuple[bool, int | None, str]:
    """Verify a contiguous, ascending run of log entries.

    Returns (ok, first_bad_seq, reason). Entries must be ordered by seq and must
    not have gaps -- a gap is itself a failure, since deletion is the tampering
    we most care about.

    Without the anchors, the first entry of the run is trusted as given: a
    deleted entry at the *start* of the window is invisible. Callers that know
    where the window should start pass `expected_first_seq`, and the hash the
    first entry must link to (GENESIS_HASH for seq 1) as `expected_prev_hash`.
    """
    if entries and expected_first_seq is not None and entries[0]["seq"] != expected_first_seq:
        return (
            False,
            entries[0]["seq"],
            f"sequence gap: expected first seq {expected_first_seq}",
        )

    prev = None
    for entry in entries:
        seq = entry["seq"]

        if prev is not None and seq != prev["seq"] + 1:
            return False, seq, f"sequence gap after {prev['seq']}"

        if prev is None:
            if expected_prev_hash is not None and entry["prev_hash"] != expected_prev_hash:
                return False, seq, "prev_hash does not match chain anchor"
        elif entry["prev_hash"] != prev["entry_hash"]:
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
