"""Balance & Transactions: external receipt evidence for incoming funds (opt-in, internal).

What this is
------------
The smallest provider-neutral workflow for crediting funds that were
received OUTSIDE the ledger (e.g. a synthetic bank or payment movement), on
the evidence of trusted, owner-registered observation channels and an
explicit owner approval. In-process functions only: there is no RPC verb,
no agent-facing interface, no provider SDK, no network and no real funds.
Not a second ledger: the only money movement is the existing `issue`
operation, through its existing transaction plan.

Three separate steps
--------------------
1. **Register / observe** (`record_external_observation`, capability
   `external_observe`). A trusted channel reports one observation of a
   movement into an owner-registered account: the provider's native
   transaction reference, the reported status (`pending`, `confirmed`,
   `failed`) and the exact gross, fee and net amounts in integer external
   minor units. The channel's account reference must be bound to a source by
   the owner (`bind_external_channel`), and only the bound observer may
   report through it. An unbound account is HELD for review (no receipt).
2. **Verify settlement**: a `confirmed` observation moves a pending receipt
   to `confirmed`. Nothing is issued. Failed, contradictory or changed
   evidence makes the receipt `failed` or `unresolved` (never creditable).
3. **Approve issuance** (`approve_external_issuance`, capabilities
   `external_approve` AND `issue`). The approver states exactly what is
   approved (mapping, asset, recipient, amount); it must equal what the
   confirmed receipt and its configured mapping give, and the receipt's
   `confirmed` status must be what its own observation history gives (the
   stored status alone is not trusted). Then, in ONE Balance transaction:
   one balanced issuance posting with its outbox event, and the receipt
   marked `credited` and linked to it. The issuance plan's external mode
   enforces all of this itself, so no in-process caller can post an
   unlinked, unmapped or second (in any asset) credit through it.

Who decides what
----------------
* The owner configures sources, channel bindings and exact asset mappings
  (`setup` capability, held by a principal and actor that own no agent
  wallet). The mapping, never the observation or the approver, decides the
  asset and the one recipient account.
* Observation channels report evidence; they cannot choose an asset, an
  account or an amount to credit.
* The approver decides whether a confirmed receipt is credited, and nothing
  else.
* Agents decide nothing here: no caller that owns an agent account may
  configure, observe, approve or read, and no agent-facing interface exists.

Trust model
-----------
The `TrustedCaller` context and its capabilities are TRUSTED, as everywhere
in the store: they are scoping rules, not external service authentication.
A future service boundary (verified owner identity, authenticated adapters)
must back them before anything here is reachable from outside the process.

Amounts and conversion
----------------------
External amounts are exact integers of minor units (`currency_exponent`
decimal places per major unit, from the mapping). The credit is the CONFIRMED
NET amount (what was actually received), converted exactly:

    subunits = net_minor * units_num * 10**precision / (units_den * 10**exponent)

A remainder refuses (`unsupported_mapping`); there is no float, Decimal or
rounding. "1 internal unit = 1 USD" is just one such configuration
(`units_num = units_den = 1`), not a policy of this module. Gross and fee are
recorded for review; how fees are allocated is not decided here.
"""

from __future__ import annotations

import json
import re
import sqlite3
from typing import Any

from common.dbutil import transaction, utc_now
from common.external_receipt_events import (
    CURRENCY_RE,
    RECEIPT_ID_RE,
    REPORTED_STATUSES,
    external_amounts_problem,
)

from .amounts import SQLITE_INT_MAX, check_amount
from .errors import (
    AmountError,
    ApprovalMismatch,
    IdempotencyConflict,
    InvalidRequest,
    LedgerInvariantError,
    NotAuthorized,
    NotFound,
    ReceiptNotCreditable,
    SetupConflict,
    UnsupportedMapping,
)
from .external_schema import (
    EXTERNAL_INCOME_CATEGORY,
    EXTERNAL_REF_MAPPING,
    EXTERNAL_REF_RECEIPT,
    account_ref_digest,
    ambiguous_own_report,
    binding_is_rebound,
    check_adopted_credit,
    check_receipt_evidence,
    check_unambiguous,
    convert_exact,
    enqueue_held,
    enqueue_recorded,
    evidence_digest,
    facts_of,
    funding_ref_for,
    link_credit,
    native_ref_digest,
    native_ref_fingerprint,
    next_state,
    observation_id_for,
    receipt_for_report,
    request_id_for,
    require_non_agent,
    review_id_for,
)
from .store import (
    CAP_EXTERNAL_APPROVE,
    CAP_EXTERNAL_OBSERVE,
    CAP_ISSUE,
    CAP_SETUP,
    KIND_AGENT,
    KIND_SYSTEM,
    BalanceStore,
    TrustedCaller,
    _check_asset_code,
    _check_id,
    _require,
)

#: Namespace in which a provider's native transaction references are unique.
NAMESPACE_RE = re.compile(r"^[a-z][a-z0-9_]{0,31}$")
#: Largest currency exponent and conversion fraction term accepted.
MAX_CURRENCY_EXPONENT = 18


def _check_namespace(value: object) -> str:
    if not isinstance(value, str) or not NAMESPACE_RE.fullmatch(value):
        raise InvalidRequest("namespace must be a short lowercase name")
    return value


def _check_currency(value: object) -> str:
    if not isinstance(value, str) or not CURRENCY_RE.fullmatch(value):
        raise InvalidRequest("currency is malformed")
    return value


def _check_external_amounts(currency: Any, gross: Any, fee: Any, net: Any) -> None:
    for name, value in (("gross_minor", gross), ("fee_minor", fee), ("net_minor", net)):
        check_amount(value, name=name, allow_zero=name != "gross_minor")
    problem = external_amounts_problem(currency, gross, fee, net)
    if problem is not None:
        raise AmountError(problem)


#: No party that owns an agent wallet may observe, approve or read external
#: funds (shared with the issuance plan's external mode).
_require_non_agent = require_non_agent


# --------------------------------------------------------------------------
# Owner configuration (setup capability). Moves no money; writes no event.
# --------------------------------------------------------------------------


def register_external_source(
    store: BalanceStore, caller: TrustedCaller, source_id: str, *, namespace: str,
) -> dict[str, Any]:
    """Register a settlement source: the account funds are received into,
    under an opaque `source_id` (never a raw account number), and the
    `namespace` in which its provider's native transaction references are
    unique. Idempotent for identical values; immutable afterwards."""
    store._require_writable()
    _require(caller, CAP_SETUP)
    source_id = _check_id(source_id, "source_id")
    namespace = _check_namespace(namespace)
    with transaction(store.db) as conn:
        _require_non_agent(conn, caller.principal, caller.acting)
        row = conn.execute(
            "SELECT * FROM external_sources WHERE source_id = ?", (source_id,)
        ).fetchone()
        if row is not None:
            if row["namespace"] != namespace:
                raise SetupConflict(f"source {source_id} exists with another namespace")
            return {**dict(row), "created": False}
        conn.execute(
            "INSERT INTO external_sources (source_id, namespace, created_at, created_by) "
            "VALUES (?,?,?,?)",
            (source_id, namespace, utc_now(), caller.acting),
        )
        row = conn.execute(
            "SELECT * FROM external_sources WHERE source_id = ?", (source_id,)
        ).fetchone()
        return {**dict(row), "created": True}


def bind_external_channel(
    store: BalanceStore,
    caller: TrustedCaller,
    binding_id: str,
    *,
    channel_id: str,
    observer: str,
    account_ref: str,
    source_id: str,
) -> dict[str, Any]:
    """Link one channel's reference to an account (`account_ref`, stored only
    as a digest) to a registered source, and name the one trusted principal
    that may report through it. A manual channel and an adapter channel
    observing the same account each get their own binding to the same
    source. At most one active binding per (channel, account reference).
    Idempotent for identical values."""
    store._require_writable()
    _require(caller, CAP_SETUP)
    binding_id = _check_id(binding_id, "binding_id")
    channel_id = _check_id(channel_id, "channel_id")
    observer = _check_id(observer, "observer")
    account_ref = _check_id(account_ref, "account_ref")
    source_id = _check_id(source_id, "source_id")
    digest = account_ref_digest(channel_id, account_ref)
    values = (channel_id, observer, digest, source_id)
    with transaction(store.db) as conn:
        _require_non_agent(conn, caller.principal, caller.acting)
        row = conn.execute(
            "SELECT * FROM external_channel_bindings WHERE binding_id = ?", (binding_id,)
        ).fetchone()
        if row is not None:
            if (row["channel_id"], row["observer"], row["account_ref_digest"],
                    row["source_id"]) != values:
                raise SetupConflict(f"binding {binding_id} exists with other values")
            return {**_binding_view(row), "created": False}
        if conn.execute(
            "SELECT 1 FROM external_sources WHERE source_id = ?", (source_id,)
        ).fetchone() is None:
            raise NotFound(f"unknown source {source_id}")
        _require_non_agent(conn, observer)
        try:
            conn.execute(
                "INSERT INTO external_channel_bindings (binding_id, channel_id, observer, "
                "account_ref_digest, source_id, created_at, created_by) VALUES (?,?,?,?,?,?,?)",
                (binding_id, *values, utc_now(), caller.acting),
            )
        except sqlite3.IntegrityError:
            raise SetupConflict(
                "this channel's account reference is already bound; retire that binding first"
            ) from None
        row = conn.execute(
            "SELECT * FROM external_channel_bindings WHERE binding_id = ?", (binding_id,)
        ).fetchone()
        return {**_binding_view(row), "created": True}


def _binding_view(row: sqlite3.Row) -> dict[str, Any]:
    return {k: row[k] for k in (
        "binding_id", "channel_id", "observer", "source_id", "created_at", "created_by",
        "retired_at",
    )}


def retire_external_binding(store: BalanceStore, caller: TrustedCaller, binding_id: str) -> bool:
    """Stop accepting observations through a binding (they are then held as
    unlinked). Final; returns False if it was already retired."""
    return _retire(store, caller, "external_channel_bindings", "binding_id", binding_id)


def define_external_mapping(
    store: BalanceStore,
    caller: TrustedCaller,
    mapping_id: str,
    *,
    source_id: str,
    currency: str,
    currency_exponent: int,
    asset_code: str,
    recipient_account_id: str,
    units_num: int,
    units_den: int,
) -> dict[str, Any]:
    """Configure how a source's receipts in one external currency are
    credited: to which asset, at which exact fraction of whole internal
    units per external major unit, and to which ONE recipient wallet (an
    agent or system wallet of that asset). At most one active mapping per
    (source, currency). Idempotent for identical values; immutable."""
    store._require_writable()
    _require(caller, CAP_SETUP)
    mapping_id = _check_id(mapping_id, "mapping_id")
    source_id = _check_id(source_id, "source_id")
    currency = _check_currency(currency)
    if type(currency_exponent) is not int or not 0 <= currency_exponent <= MAX_CURRENCY_EXPONENT:
        raise InvalidRequest(f"currency_exponent must be an integer from 0 to {MAX_CURRENCY_EXPONENT}")
    asset_code = _check_asset_code(asset_code)
    recipient_account_id = _check_id(recipient_account_id, "recipient_account_id")
    for name, value in (("units_num", units_num), ("units_den", units_den)):
        if type(value) is not int or not 0 < value <= SQLITE_INT_MAX:
            raise InvalidRequest(f"{name} must be a positive integer")
    values = (source_id, currency, currency_exponent, asset_code, recipient_account_id,
              units_num, units_den)
    with transaction(store.db) as conn:
        _require_non_agent(conn, caller.principal, caller.acting)
        row = conn.execute(
            "SELECT * FROM external_asset_mappings WHERE mapping_id = ?", (mapping_id,)
        ).fetchone()
        if row is not None:
            if (row["source_id"], row["currency"], row["currency_exponent"], row["asset_code"],
                    row["recipient_account_id"], row["units_num"], row["units_den"]) != values:
                raise SetupConflict(f"mapping {mapping_id} exists with other values")
            return {**dict(row), "created": False}
        if conn.execute(
            "SELECT 1 FROM external_sources WHERE source_id = ?", (source_id,)
        ).fetchone() is None:
            raise NotFound(f"unknown source {source_id}")
        store._asset(conn, asset_code)
        recipient = store._account(conn, recipient_account_id)
        if recipient["asset_code"] != asset_code or recipient["kind"] not in (KIND_AGENT,
                                                                                KIND_SYSTEM):
            raise InvalidRequest("the recipient must be an agent or system wallet of this asset")
        try:
            conn.execute(
                "INSERT INTO external_asset_mappings (mapping_id, source_id, currency, "
                "currency_exponent, asset_code, recipient_account_id, units_num, units_den, "
                "created_at, created_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                (mapping_id, *values, utc_now(), caller.acting),
            )
        except sqlite3.IntegrityError:
            raise SetupConflict(
                "this source and currency already have an active mapping; retire it first"
            ) from None
        row = conn.execute(
            "SELECT * FROM external_asset_mappings WHERE mapping_id = ?", (mapping_id,)
        ).fetchone()
        return {**dict(row), "created": True}


def retire_external_mapping(store: BalanceStore, caller: TrustedCaller, mapping_id: str) -> bool:
    """Stop crediting new receipts under a mapping. Credits already made keep
    it. Final; returns False if it was already retired."""
    return _retire(store, caller, "external_asset_mappings", "mapping_id", mapping_id)


def _retire(store: BalanceStore, caller: TrustedCaller, table: str, key: str, value: str) -> bool:
    store._require_writable()
    _require(caller, CAP_SETUP)
    value = _check_id(value, key)
    with transaction(store.db) as conn:
        _require_non_agent(conn, caller.principal, caller.acting)
        row = conn.execute(f"SELECT retired_at FROM {table} WHERE {key} = ?", (value,)).fetchone()
        if row is None:
            raise NotFound(f"unknown {key} {value}")
        if row["retired_at"] is not None:
            return False
        conn.execute(f"UPDATE {table} SET retired_at = ? WHERE {key} = ?", (utc_now(), value))
        return True


# --------------------------------------------------------------------------
# Steps 1 and 2: observations
# --------------------------------------------------------------------------

_RECEIPT_VIEW = (
    "receipt_id", "source_id", "status", "currency", "gross_minor", "fee_minor", "net_minor",
    "mapping_id", "asset_code", "recipient_account_id", "credited_amount", "operation_id",
    "created_at", "updated_at", "credited_at",
)


def _ambiguity_hold(conn: sqlite3.Connection, receipt_id: str) -> bool:
    """Whether a report that may be of this receipt's movement holds it
    (the database's definition, external_ambiguous_reports). A credited
    receipt it concerns needs the owner's review even if not flagged."""
    return conn.execute(
        "SELECT 1 FROM external_ambiguous_reports WHERE receipt_id = ? LIMIT 1", (receipt_id,)
    ).fetchone() is not None


def receipt_view(conn: sqlite3.Connection, row: sqlite3.Row) -> dict[str, Any]:
    """Owner/system view of a receipt. No raw external reference, no
    digests of them. `ambiguity_hold`: see _ambiguity_hold."""
    return {**{k: row[k] for k in _RECEIPT_VIEW}, "review_required": bool(row["review_required"]),
            "ambiguity_hold": _ambiguity_hold(conn, row["receipt_id"])}


def _is_reviewer(caller: TrustedCaller) -> bool:
    return isinstance(caller, TrustedCaller) and (
        caller.can(CAP_EXTERNAL_APPROVE) or caller.can(CAP_SETUP)
    )


def _observation_view(conn: sqlite3.Connection, row: sqlite3.Row, receipt: sqlite3.Row, *,
                      replayed: bool, full: bool) -> dict[str, Any]:
    """What an observation call returns. The owner's receipt details (its
    facts as first observed, source, mapping, recipient, credit) only for a
    caller with owner read authority; an observer sees only what its own
    observation did: the receipt id, status and review flag."""
    return {
        "observation_id": row["observation_id"],
        "outcome": row["outcome"],
        "status_before": row["status_before"],
        "status_after": row["status_after"],
        "replayed": replayed,
        "receipt": receipt_view(conn, receipt) if full else {
            "receipt_id": receipt["receipt_id"],
            "status": receipt["status"],
            "review_required": bool(receipt["review_required"]),
        },
    }


def _held_view(row: sqlite3.Row, *, replayed: bool) -> dict[str, Any]:
    return {
        "outcome": "held_unlinked",
        "review_id": row["review_id"],
        "reason": row["reason"],
        "replayed": replayed,
        "receipt": None,
    }


def _receipt(conn: sqlite3.Connection, receipt_id: str) -> sqlite3.Row | None:
    return conn.execute(
        "SELECT * FROM external_receipts WHERE receipt_id = ?", (receipt_id,)
    ).fetchone()


def record_external_observation(
    store: BalanceStore,
    caller: TrustedCaller,
    *,
    channel_id: str,
    account_ref: str,
    native_ref: str,
    status: str,
    currency: str,
    gross_minor: int,
    fee_minor: int,
    net_minor: int,
) -> dict[str, Any]:
    """Record one trusted observation of an incoming external movement.

    Never issues anything. The canonical receipt is identified by the bound
    source's namespace and `native_ref` only, except when a namespace LINKED
    to it by re-bindings (see external_schema.linked_namespaces) already has
    a receipt for the native reference: then a report with no receipt in its
    own namespace, or through an account view ever bound to another
    namespace, is linked to that existing receipt, by whichever channel
    reports it (a conflict, held for review; see
    external_schema.receipt_for_report). Returns the observation's
    `outcome` and the receipt's current durable status:

    * `registered`: first evidence of this transaction (receipt created with
      the reported status and these exact facts);
    * `confirmed` / `failed`: a pending receipt settled / failed;
    * `corroborated` / `stale`: consistent evidence, no change;
    * `conflict`: material facts (source/account, currency, gross, fee, net)
      or the status contradict the receipt. Never overwritten: the receipt
      becomes `unresolved` (or, if already credited, is flagged for review);
    * `under_review`: further evidence for an unresolved receipt;
    * `held_unlinked`: the channel's account reference is not bound to a
      source. Held for review; no receipt is created.

    Identical evidence again, through the same still-active binding, returns
    the original record (`replayed`), also after a restart or a lost reply.
    The binding is checked first: once it is retired the same evidence is
    held, and an observer that is no longer the bound one is refused, so a
    replay never reaches past a revoked binding. Malformed or inconsistent
    amounts are refused and not recorded.

    The receipt in the result carries the owner's details only for a caller
    with owner read authority (`external_approve` or `setup`); an observer
    gets the receipt id, status and review flag.
    """
    store._require_writable()
    _require(caller, CAP_EXTERNAL_OBSERVE)
    channel_id = _check_id(channel_id, "channel_id")
    account_ref = _check_id(account_ref, "account_ref")
    native_ref = _check_id(native_ref, "native_ref")
    if status not in REPORTED_STATUSES:
        raise InvalidRequest(f"status must be one of {REPORTED_STATUSES}")
    currency = _check_currency(currency)
    _check_external_amounts(currency, gross_minor, fee_minor, net_minor)

    evidence = {
        "channel_id": channel_id,
        "observer": caller.principal,
        "account_ref_digest": account_ref_digest(channel_id, account_ref),
        "native_ref_fingerprint": native_ref_fingerprint(native_ref),
        "reported_status": status,
        "currency": currency,
        "gross_minor": gross_minor,
        "fee_minor": fee_minor,
        "net_minor": net_minor,
    }
    full = _is_reviewer(caller)

    with transaction(store.db) as conn:
        _require_non_agent(conn, caller.principal, caller.acting)
        # The active binding first: a replay is only ever answered through
        # the binding the evidence was accepted by, never past a retired one.
        binding = conn.execute(
            "SELECT * FROM external_channel_bindings WHERE channel_id = ? "
            "AND account_ref_digest = ? AND retired_at IS NULL",
            (channel_id, evidence["account_ref_digest"]),
        ).fetchone()
        now = utc_now()
        if binding is None:
            return _hold(conn, caller, evidence, evidence_digest(evidence, linked=False), now)
        if binding["observer"] != caller.principal:
            raise NotAuthorized("caller is not the trusted observer of this channel binding")

        linked = {**evidence, "binding_id": binding["binding_id"],
                  "source_id": binding["source_id"]}
        digest = evidence_digest(linked, linked=True)
        prior = conn.execute(
            "SELECT * FROM external_observations WHERE evidence_digest = ?", (digest,)
        ).fetchone()
        if prior is not None:
            return _observation_view(conn, prior, _receipt(conn, prior["receipt_id"]),
                                     replayed=True, full=full)

        source = conn.execute(
            "SELECT * FROM external_sources WHERE source_id = ?", (binding["source_id"],)
        ).fetchone()
        native_digest = native_ref_digest(source["namespace"], evidence["native_ref_fingerprint"])
        # The source's own receipt of this native reference, new or
        # existing; but if a namespace linked to this one by re-bindings has
        # one, a report that is not unambiguously of its own namespace is
        # linked to that one (a delayed report of that movement cannot be
        # told apart, so it is a conflict for review, never a second
        # creditable receipt, and never settles its own namespace's).
        receipt_id = receipt_for_report(conn, source["namespace"],
                                        evidence["native_ref_fingerprint"],
                                        channel_id=channel_id,
                                        account_ref_digest=evidence["account_ref_digest"])
        observation_id = observation_id_for(digest)
        obs = {
            **linked,
            "observation_id": observation_id,
            "evidence_digest": digest,
            "receipt_id": receipt_id,
            "actor": caller.acting,
            "created_at": now,
        }

        receipt = _receipt(conn, receipt_id)
        if receipt is None:
            outcome, new_status, _flag = next_state(None, True, status)
            conn.execute(
                "INSERT INTO external_receipts (receipt_id, namespace, native_ref_digest, "
                "source_id, currency, gross_minor, fee_minor, net_minor, status, "
                "review_required, first_observation_id, created_at, updated_at) "
                "VALUES (?,?,?,?,?,?,?,?,?,0,?,?,?)",
                (receipt_id, source["namespace"], native_digest, source["source_id"], currency,
                 gross_minor, fee_minor, net_minor, new_status, observation_id, now, now),
            )
            before = None
        else:
            before = receipt["status"]
            # Through a re-bound view, a report may be of the former
            # namespace's movement even though it names this receipt: unless
            # this very binding registered the receipt, it never settles it
            # (a conflict, held for review). Replayed the same way.
            first_binding = conn.execute(
                "SELECT binding_id FROM external_observations WHERE observation_id = ?",
                (receipt["first_observation_id"],),
            ).fetchone()
            ambiguous = first_binding is None or ambiguous_own_report(
                binding["binding_id"], first_binding["binding_id"],
                frozenset({binding["binding_id"]})
                if binding_is_rebound(conn, binding["binding_id"]) else frozenset(),
            )
            outcome, new_status, flag = next_state(
                before, facts_of(obs) == facts_of(receipt) and not ambiguous, status,
            )
            review = 1 if (flag or receipt["review_required"]) else 0
            if (new_status, review) != (before, receipt["review_required"]):
                cursor = conn.execute(
                    "UPDATE external_receipts SET status = ?, review_required = ?, "
                    "updated_at = ? WHERE receipt_id = ? AND status = ?",
                    (new_status, review, now, receipt_id, before),
                )
                if cursor.rowcount != 1:
                    raise LedgerInvariantError("external receipt changed while recording")

        obs.update(outcome=outcome, status_before=before, status_after=new_status)
        conn.execute(
            "INSERT INTO external_observations (observation_id, evidence_digest, receipt_id, "
            "binding_id, source_id, channel_id, observer, actor, account_ref_digest, "
            "native_ref_fingerprint, reported_status, currency, gross_minor, fee_minor, "
            "net_minor, outcome, status_before, status_after, created_at) "
            "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            tuple(obs[k] for k in (
                "observation_id", "evidence_digest", "receipt_id", "binding_id", "source_id",
                "channel_id", "observer", "actor", "account_ref_digest",
                "native_ref_fingerprint", "reported_status", "currency", "gross_minor",
                "fee_minor", "net_minor", "outcome", "status_before", "status_after",
                "created_at",
            )),
        )
        enqueue_recorded(conn, obs)
        stored = conn.execute(
            "SELECT * FROM external_observations WHERE observation_id = ?", (observation_id,)
        ).fetchone()
        return _observation_view(conn, stored, _receipt(conn, receipt_id), replayed=False,
                                 full=full)


def _hold(conn: sqlite3.Connection, caller: TrustedCaller, evidence: dict[str, Any],
          digest: str, now: str) -> dict[str, Any]:
    """An observation whose account is not bound to any source: kept for
    owner review, with its event. It is not a receipt and is never credited.
    Once the owner binds the account, the same evidence can be submitted
    again and is then linked normally."""
    review_id = review_id_for(digest)
    prior = conn.execute(
        "SELECT * FROM external_held_observations WHERE review_id = ?", (review_id,)
    ).fetchone()
    if prior is not None:
        return _held_view(prior, replayed=True)
    row = {**evidence, "review_id": review_id, "evidence_digest": digest,
           "reason": "unlinked_account", "actor": caller.acting, "created_at": now}
    columns = ("review_id", "evidence_digest", "reason", "channel_id", "observer", "actor",
               "account_ref_digest", "native_ref_fingerprint", "reported_status", "currency",
               "gross_minor", "fee_minor", "net_minor", "created_at")
    conn.execute(
        f"INSERT INTO external_held_observations ({', '.join(columns)}) "
        f"VALUES ({','.join('?' for _ in columns)})",
        tuple(row[k] for k in columns),
    )
    enqueue_held(conn, row)
    stored = conn.execute(
        "SELECT * FROM external_held_observations WHERE review_id = ?", (review_id,)
    ).fetchone()
    return _held_view(stored, replayed=False)


# --------------------------------------------------------------------------
# Step 3: explicit approval -> one issuance, atomically linked
# --------------------------------------------------------------------------


def approve_external_issuance(
    store: BalanceStore,
    caller: TrustedCaller,
    receipt_id: str,
    *,
    mapping_id: str,
    asset_code: str,
    to_account_id: str,
    amount: int,
) -> dict[str, Any]:
    """Credit a confirmed external receipt, exactly once.

    Needs the `external_approve` and `issue` capabilities and a caller that
    owns no agent wallet. The stated mapping, asset, recipient and amount (in
    internal subunits) must equal what the receipt's active mapping gives
    for its confirmed net amount; otherwise nothing happens. The issuance
    (one balanced posting and its `balance.issued` event, category
    `external_income`, funding reference `external:<receipt_id>`, refs naming
    the receipt and mapping) and the receipt's `credited` link commit in one
    transaction, or not at all.

    The same approval again (any approver, after a restart or a lost reply)
    returns the original ledger receipt; different terms for a credited
    receipt are refused (IdempotencyConflict). Pending, failed, unresolved
    or flagged receipts are refused (ReceiptNotCreditable), as is a
    receipt that a report of its native reference, linked to another
    namespace's receipt, may concern (external_schema.ambiguous_reports).
    """
    store._require_writable()
    _require(caller, CAP_EXTERNAL_APPROVE)
    _require(caller, CAP_ISSUE)
    if not isinstance(receipt_id, str) or not RECEIPT_ID_RE.fullmatch(receipt_id):
        raise InvalidRequest("receipt_id is malformed")
    mapping_id = _check_id(mapping_id, "mapping_id")
    asset_code = _check_asset_code(asset_code)
    to_account_id = _check_id(to_account_id, "to_account_id")
    amount = check_amount(amount)
    terms = (mapping_id, asset_code, to_account_id, amount)

    with transaction(store.db) as conn:
        _require_non_agent(conn, caller.principal, caller.acting)
        receipt = _receipt(conn, receipt_id)
        if receipt is None:
            raise NotFound(f"unknown receipt {receipt_id}")
        if receipt["status"] == "credited":
            if (receipt["mapping_id"], receipt["asset_code"], receipt["recipient_account_id"],
                    receipt["credited_amount"]) != terms:
                raise IdempotencyConflict("the receipt was already credited under other terms")
            op = conn.execute(
                "SELECT receipt FROM operations WHERE operation_id = ?",
                (receipt["operation_id"],),
            ).fetchone()
            return {"replayed": True, "receipt": receipt_view(conn, receipt),
                    "operation": json.loads(op["receipt"])}
        if receipt["status"] != "confirmed" or receipt["review_required"]:
            raise ReceiptNotCreditable(
                f"receipt is {receipt['status']}"
                + (" and under review" if receipt["review_required"] else "")
            )
        if receipt["net_minor"] == 0:
            raise ReceiptNotCreditable("nothing was received net of fees")

        mapping = conn.execute(
            "SELECT * FROM external_asset_mappings WHERE source_id = ? AND currency = ? "
            "AND retired_at IS NULL",
            (receipt["source_id"], receipt["currency"]),
        ).fetchone()
        if mapping is None:
            raise UnsupportedMapping("no active mapping for this source and currency")
        if (mapping["mapping_id"], mapping["asset_code"],
                mapping["recipient_account_id"]) != terms[:3]:
            raise ApprovalMismatch("the approval does not name the configured mapping")
        asset = store._asset(conn, mapping["asset_code"])
        recipient = store._account(conn, mapping["recipient_account_id"])
        if recipient["asset_code"] != asset["asset_code"] or recipient["kind"] not in (
            KIND_AGENT, KIND_SYSTEM,
        ):
            raise UnsupportedMapping("the mapped recipient is not a wallet of the mapped asset")
        credited = convert_exact(
            receipt["net_minor"], currency_exponent=mapping["currency_exponent"],
            units_num=mapping["units_num"], units_den=mapping["units_den"],
            precision=asset["precision"],
        )
        if credited != amount:
            raise ApprovalMismatch("the approved amount is not the confirmed net amount")
        # The stored status is not trusted on its own: it must be what the
        # receipt's own observation history gives (LedgerInvariantError).
        check_receipt_evidence(conn, receipt)
        # Nor is its own history enough: a report that may be of this
        # movement but was linked to another namespace's receipt (e.g. a
        # failure through a re-bound view) holds it (ReceiptNotCreditable).
        check_unambiguous(conn, receipt)

        # The plan's external mode re-checks all of this, posts the issuance
        # and links the receipt, in this transaction.
        ledger = store._run_in(conn, caller, *store._issue_plan(
            caller, request_id_for(receipt_id), asset_code=asset["asset_code"],
            amount=credited, to_account_id=recipient["account_id"],
            funding_ref=funding_ref_for(receipt_id), category=EXTERNAL_INCOME_CATEGORY,
            refs={EXTERNAL_REF_RECEIPT: receipt_id, EXTERNAL_REF_MAPPING: mapping_id},
            external=True,
        ))
        linked = _receipt(conn, receipt_id)
        if linked["status"] != "credited":
            # This approver's identical issuance already existed without its
            # link (the request replayed): link it now. The credit gate
            # trigger checks it is the receipt's own matching issuance; it
            # must also issue new supply and be the only issuance, in any
            # asset, under the receipt's funding reference (the replay
            # skipped the plan's own cross-asset check).
            check_adopted_credit(conn, receipt_id, ledger["operation_id"],
                                 mapping_id=mapping_id, asset_code=asset["asset_code"],
                                 recipient_account_id=recipient["account_id"], amount=credited)
            link_credit(conn, receipt_id, mapping_id=mapping_id,
                        asset_code=asset["asset_code"],
                        recipient_account_id=recipient["account_id"], amount=credited,
                        operation_id=ledger["operation_id"], approved_by=caller.acting,
                        now=utc_now())
            linked = _receipt(conn, receipt_id)
        if linked["operation_id"] != ledger["operation_id"]:
            raise LedgerInvariantError("external receipt is linked to another operation")
        return {"replayed": False, "receipt": receipt_view(conn, linked), "operation": ledger}


# --------------------------------------------------------------------------
# Owner/system reads (in-process; no agent-facing interface)
# --------------------------------------------------------------------------


def _require_reviewer(conn: sqlite3.Connection, caller: TrustedCaller) -> None:
    """Owner read authority (`external_approve` or `setup`), held by a
    principal and actor that own no agent wallet: a capability alone does
    not make an agent a reviewer."""
    if not _is_reviewer(caller):
        raise NotAuthorized("only the owner may read external receipts")
    _require_non_agent(conn, caller.principal, caller.acting)


def get_external_receipt(store: BalanceStore, caller: TrustedCaller,
                         receipt_id: str) -> dict[str, Any]:
    if not _is_reviewer(caller):
        raise NotAuthorized("only the owner may read external receipts")
    if not isinstance(receipt_id, str) or not RECEIPT_ID_RE.fullmatch(receipt_id):
        raise InvalidRequest("receipt_id is malformed")
    with transaction(store.db, immediate=False) as conn:
        _require_reviewer(conn, caller)
        row = _receipt(conn, receipt_id)
        if row is None:
            raise NotFound(f"unknown receipt {receipt_id}")
        return receipt_view(conn, row)


def list_external_review(store: BalanceStore, caller: TrustedCaller) -> dict[str, Any]:
    """What needs an owner's attention: receipts not yet credited, flagged,
    or held by a report that may be of their movement (also a credited one:
    external_ambiguous_reports), and held (unlinked) observations. Ids,
    statuses and amounts only."""
    if not _is_reviewer(caller):
        raise NotAuthorized("only the owner may read external receipts")
    with transaction(store.db, immediate=False) as conn:
        _require_reviewer(conn, caller)
        receipts = [receipt_view(conn, r) for r in conn.execute(
            "SELECT * FROM external_receipts WHERE status != 'credited' OR review_required = 1 "
            "OR receipt_id IN (SELECT receipt_id FROM external_ambiguous_reports) "
            "ORDER BY created_at, receipt_id")]
        held = [{k: r[k] for k in ("review_id", "reason", "channel_id", "reported_status",
                                   "currency", "gross_minor", "fee_minor", "net_minor",
                                   "created_at")}
                for r in conn.execute(
                    "SELECT * FROM external_held_observations ORDER BY created_at, review_id")]
        return {"receipts": receipts, "held": held}
