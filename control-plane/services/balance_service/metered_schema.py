"""Schema of metered activity settlement in the Balance store (see metered.py).

* `metered_quotes`: the trusted metering service's quote configuration,
  registered by an explicit setup caller (`CAP_SETUP`), never by a payer. A
  quote fixes the service, the asset, the authorized MAXIMUM cost in
  subunits and the beneficiary wallet (a `system` wallet whose owner is that
  service). Quotes are immutable; one can be retired once.
* `metered_requests`: one row per (account_id, request_id): the immutable
  intent, the protocol state, the dispatch reference, the settlement
  evidence (verified actual cost, the amount charged to the agent, the
  action outcome) and links to the existing hold, capture and void
  operations, which remain the only monetary evidence.
* `metered_incidents`: durable system-side reconciliation incidents:
  `overrun` (verified cost above the authorized and held maximum: the
  unfunded difference is recorded here, never charged and never posted),
  `conflicting_evidence`, `additional_evidence` and `ambiguous_evidence`.
  An open incident closes the metered gate of its service until an owner
  resolves it explicitly. Incidents are never deleted and change only once,
  from `open` to `resolved`.
* Recovery and review use per-scope cursors (METERED_TURN_STATEMENTS).

Request states and the only allowed transitions:

    reserving --> reserved --> held --> claimed --> dispatching --> settled
        |   \\          |         |  \\        \\---------------------> settled
        |    \\         |         |   \\                       (not dispatched)
        |     \\        |         |    +--> denied (claim refused; voided)
        |      +--> denied (reservation refused; no hold)
        +----------+----+---------+--> cancelling --> cancelled (voided)
                                            |    \\--> denied
                                            +------> claimed (already authorized)

`settled`, `cancelled` and `denied` are terminal. After `settled`, only
`auth_finalized` may still change (0 -> 1).

Incident guarantees:

* Verified overrun evidence is committed, and the service gate closed,
  BEFORE money moves. The incident therefore separates the PROPOSED charge
  (`proposed_charge`: the held maximum, recorded with the evidence) from the
  COMMITTED charge (`charged_amount` and `charge_operation_id`: set once, in
  the transaction of the capture). An overrun can be resolved only after its
  charge committed.
* Cost evidence is identified by its content: `statement_id` plus
  `evidence_digest` (the statement bound to its dispatch). Identical evidence
  is recorded once per activity (unique index); changed content under an
  existing statement id is a new, separate record. At most one overrun per
  activity (unique index), so it can never be charged twice.
* Every incident has a `balance.metered_incident_opened` event in the
  outbox, and a `balance.metered_incident_resolved` event once resolved
  (metered_events.py).
"""

from __future__ import annotations

import sqlite3

from common.dbutil import utc_now

from .errors import SchemaError
from .external_schema import _no_replace, _rowid_fixed

def _history_guards(table: str, subject: str, change: str = "changed") -> tuple[str, str]:
    """Keep the original SQL, including diagnostic text, for both history guards."""
    return (f"""
    CREATE TRIGGER IF NOT EXISTS {table}_no_update
    BEFORE UPDATE ON {table}
    BEGIN SELECT RAISE(ABORT, '{subject} is never {change}'); END
    """, f"""
    CREATE TRIGGER IF NOT EXISTS {table}_no_delete
    BEFORE DELETE ON {table}
    BEGIN SELECT RAISE(ABORT, '{subject} is never removed'); END
    """)


METERED_STATES = (
    "reserving", "reserved", "held", "claimed", "dispatching", "settled",
    "cancelling", "cancelled", "denied",
)
METERED_TERMINAL_STATES = frozenset({"settled", "cancelled", "denied"})
#: A record recovery still drives: not final, or settled but not yet
#: finalized at Auth. One text, used by the partial indexes below and by
#: every query that must use them (SQLite matches a partial index's WHERE
#: clause by its terms, exactly).
UNRESOLVED_SQL = (
    "(state NOT IN ('settled', 'cancelled', 'denied') "
    "OR (state = 'settled' AND auth_finalized = 0))"
)
#: Records not yet dispatched (no dispatcher can exist yet): BalanceMetered._PRE_DISPATCH.
UNSENT_SQL = "state IN ('reserving', 'reserved', 'held', 'claimed', 'cancelling')"
INCIDENT_KINDS = (
    "overrun", "conflicting_evidence", "additional_evidence", "ambiguous_evidence",
)

METERED_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE metered_quotes (
        quote_id               TEXT PRIMARY KEY,
        service_id             TEXT NOT NULL,
        asset_code             TEXT NOT NULL REFERENCES assets(asset_code),
        max_cost               INTEGER NOT NULL
                               CHECK (typeof(max_cost) = 'integer' AND max_cost > 0),
        beneficiary_account_id TEXT NOT NULL REFERENCES accounts(account_id),
        created_at             TEXT NOT NULL,
        created_by             TEXT NOT NULL,
        retired_at             TEXT
    )
    """,
    """
    CREATE TRIGGER metered_quotes_immutable
    BEFORE UPDATE ON metered_quotes
    WHEN NEW.quote_id IS NOT OLD.quote_id OR NEW.service_id IS NOT OLD.service_id
      OR NEW.asset_code IS NOT OLD.asset_code OR NEW.max_cost IS NOT OLD.max_cost
      OR NEW.beneficiary_account_id IS NOT OLD.beneficiary_account_id
      OR NEW.created_at IS NOT OLD.created_at OR NEW.created_by IS NOT OLD.created_by
      OR OLD.retired_at IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'metered quotes are immutable'); END
    """,
    """
    CREATE TRIGGER metered_quotes_no_delete BEFORE DELETE ON metered_quotes
    BEGIN SELECT RAISE(ABORT, 'metered quotes cannot be deleted'); END
    """,
    """
    CREATE TABLE metered_requests (
        account_id             TEXT NOT NULL,
        request_id             TEXT NOT NULL,
        intent_digest          TEXT NOT NULL,
        execution_id           TEXT NOT NULL,
        token_id               TEXT NOT NULL,
        payer_account_id       TEXT NOT NULL REFERENCES accounts(account_id),
        service_id             TEXT NOT NULL,
        quote_id               TEXT NOT NULL REFERENCES metered_quotes(quote_id),
        request_ref            TEXT NOT NULL,
        asset_code             TEXT NOT NULL REFERENCES assets(asset_code),
        max_amount             INTEGER NOT NULL
                               CHECK (typeof(max_amount) = 'integer' AND max_amount > 0),
        beneficiary_account_id TEXT NOT NULL REFERENCES accounts(account_id),
        dispatch_id            TEXT NOT NULL UNIQUE,
        state                  TEXT NOT NULL CHECK (state IN
                               ('reserving', 'reserved', 'held', 'claimed', 'dispatching',
                                'settled', 'cancelling', 'cancelled', 'denied')),
        reservation_id         TEXT,
        hold_id                TEXT REFERENCES holds(hold_id),
        capture_operation_id   TEXT REFERENCES operations(operation_id),
        void_operation_id      TEXT REFERENCES operations(operation_id),
        settlement_basis       TEXT CHECK (settlement_basis IS NULL
                               OR settlement_basis IN ('not_dispatched', 'usage_evidence')),
        evidence_id            TEXT,
        evidence_digest        TEXT,
        actual_cost            INTEGER CHECK (actual_cost IS NULL
                               OR (typeof(actual_cost) = 'integer' AND actual_cost >= 0)),
        charged_amount         INTEGER CHECK (charged_amount IS NULL
                               OR (typeof(charged_amount) = 'integer'
                                   AND charged_amount >= 0 AND charged_amount <= max_amount
                                   AND charged_amount <= actual_cost)),
        action_outcome         TEXT CHECK (action_outcome IS NULL
                               OR action_outcome IN ('succeeded', 'failed')),
        overrun_incident_id    TEXT,
        reason                 TEXT,
        auth_finalized         INTEGER NOT NULL DEFAULT 0 CHECK (auth_finalized IN (0, 1)),
        created_at             TEXT NOT NULL,
        updated_at             TEXT NOT NULL,
        predispatch_settled INTEGER NOT NULL DEFAULT 0 CHECK (predispatch_settled IN (0, 1)),
        dispatcher_settled INTEGER NOT NULL DEFAULT 0 CHECK (dispatcher_settled IN (0, 1)),
        dispatched_to TEXT,
        admission_key TEXT NOT NULL DEFAULT '?',
        settled_by TEXT,
        PRIMARY KEY (account_id, request_id),
        CHECK (state NOT IN ('held', 'claimed', 'dispatching', 'settled')
               OR hold_id IS NOT NULL),
        CHECK (state NOT IN ('reserving', 'reserved') OR hold_id IS NULL),
        CHECK (capture_operation_id IS NULL OR void_operation_id IS NULL),
        -- Settlement columns exist exactly when settled.
        CHECK ((state = 'settled') = (settlement_basis IS NOT NULL)),
        CHECK (state != 'settled' OR (actual_cost IS NOT NULL AND charged_amount IS NOT NULL)),
        CHECK (state = 'settled' OR (actual_cost IS NULL AND charged_amount IS NULL
               AND evidence_id IS NULL AND evidence_digest IS NULL
               AND action_outcome IS NULL AND overrun_incident_id IS NULL)),
        -- A positive charge is a capture; a zero charge is a void.
        CHECK (state != 'settled' OR charged_amount = 0 OR capture_operation_id IS NOT NULL),
        CHECK (state != 'settled' OR charged_amount > 0 OR void_operation_id IS NOT NULL),
        -- Not dispatched is a definitive zero, with no usage evidence.
        CHECK (settlement_basis IS NOT 'not_dispatched'
               OR (actual_cost = 0 AND evidence_id IS NULL AND action_outcome IS NULL)),
        CHECK (settlement_basis IS NOT 'usage_evidence'
               OR (evidence_id IS NOT NULL AND evidence_digest IS NOT NULL
                   AND action_outcome IS NOT NULL)),
        -- The agent is charged the verified cost, capped at the maximum;
        -- above the maximum the difference is an incident, never a charge.
        CHECK (state != 'settled' OR actual_cost > max_amount OR charged_amount = actual_cost),
        CHECK (state != 'settled' OR actual_cost <= max_amount
               OR (charged_amount = max_amount AND overrun_incident_id IS NOT NULL)),
        CHECK (overrun_incident_id IS NULL OR actual_cost > max_amount)
    )
    """,
    "CREATE INDEX ix_metered_requests_state ON metered_requests(state)",
    """
    CREATE TRIGGER metered_requests_identity_immutable
    BEFORE UPDATE OF account_id, request_id, intent_digest, execution_id, token_id,
                     payer_account_id, service_id, quote_id, request_ref, asset_code,
                     max_amount, beneficiary_account_id, dispatch_id, created_at
    ON metered_requests
    BEGIN SELECT RAISE(ABORT, 'metered intent is immutable'); END
    """,
    """
    CREATE TRIGGER metered_requests_links_set_once BEFORE UPDATE ON metered_requests
    WHEN (OLD.reservation_id IS NOT NULL AND NEW.reservation_id IS NOT OLD.reservation_id)
      OR (OLD.hold_id IS NOT NULL AND NEW.hold_id IS NOT OLD.hold_id)
      OR (OLD.capture_operation_id IS NOT NULL
          AND NEW.capture_operation_id IS NOT OLD.capture_operation_id)
      OR (OLD.void_operation_id IS NOT NULL
          AND NEW.void_operation_id IS NOT OLD.void_operation_id)
      OR (OLD.auth_finalized = 1 AND NEW.auth_finalized != 1)
    BEGIN SELECT RAISE(ABORT, 'metered links are set once'); END
    """,
    """
    CREATE TRIGGER metered_requests_transitions BEFORE UPDATE OF state ON metered_requests
    WHEN NEW.state IS NOT OLD.state AND NOT (
        (OLD.state = 'reserving' AND NEW.state IN ('reserved', 'denied', 'cancelling'))
        OR (OLD.state = 'reserved' AND NEW.state IN ('held', 'cancelling'))
        OR (OLD.state = 'held' AND NEW.state IN ('claimed', 'denied', 'cancelling'))
        OR (OLD.state = 'claimed' AND NEW.state IN ('dispatching', 'settled'))
        OR (OLD.state = 'dispatching' AND NEW.state = 'settled')
        OR (OLD.state = 'cancelling' AND NEW.state IN ('cancelled', 'denied', 'claimed'))
    )
    BEGIN SELECT RAISE(ABORT, 'invalid metered state transition'); END
    """,
    """
    CREATE TRIGGER metered_requests_terminal BEFORE UPDATE ON metered_requests
    WHEN OLD.state IN ('cancelled', 'denied')
      OR (OLD.state = 'settled' AND (NEW.state IS NOT OLD.state
          OR NEW.reason IS NOT OLD.reason OR NEW.hold_id IS NOT OLD.hold_id
          OR NEW.settlement_basis IS NOT OLD.settlement_basis
          OR NEW.evidence_id IS NOT OLD.evidence_id
          OR NEW.evidence_digest IS NOT OLD.evidence_digest
          OR NEW.actual_cost IS NOT OLD.actual_cost
          OR NEW.charged_amount IS NOT OLD.charged_amount
          OR NEW.action_outcome IS NOT OLD.action_outcome
          OR NEW.overrun_incident_id IS NOT OLD.overrun_incident_id
          OR NEW.capture_operation_id IS NOT OLD.capture_operation_id
          OR NEW.void_operation_id IS NOT OLD.void_operation_id))
    BEGIN SELECT RAISE(ABORT, 'metered request is final'); END
    """,
    """
    CREATE TRIGGER metered_requests_no_delete BEFORE DELETE ON metered_requests
    BEGIN SELECT RAISE(ABORT, 'metered requests cannot be deleted'); END
    """,
    """
    CREATE TABLE metered_incidents (
        incident_id         TEXT PRIMARY KEY,
        dedupe_key          TEXT NOT NULL UNIQUE,
        kind                TEXT NOT NULL CHECK (kind IN
                            ('overrun', 'conflicting_evidence', 'additional_evidence',
                             'ambiguous_evidence')),
        account_id          TEXT NOT NULL,
        request_id          TEXT NOT NULL,
        service_id          TEXT NOT NULL,
        asset_code          TEXT NOT NULL REFERENCES assets(asset_code),
        dispatch_id         TEXT NOT NULL,
        evidence_ref        TEXT NOT NULL,
        statement_id        TEXT,
        evidence_digest     TEXT,
        max_amount          INTEGER NOT NULL
                            CHECK (typeof(max_amount) = 'integer' AND max_amount > 0),
        actual_cost         INTEGER CHECK (actual_cost IS NULL
                            OR (typeof(actual_cost) = 'integer' AND actual_cost >= 0)),
        proposed_charge     INTEGER CHECK (proposed_charge IS NULL
                            OR (typeof(proposed_charge) = 'integer' AND proposed_charge > 0)),
        charged_amount      INTEGER CHECK (charged_amount IS NULL
                            OR (typeof(charged_amount) = 'integer' AND charged_amount >= 0)),
        charge_operation_id TEXT REFERENCES operations(operation_id),
        unfunded_amount     INTEGER CHECK (unfunded_amount IS NULL
                            OR (typeof(unfunded_amount) = 'integer' AND unfunded_amount > 0)),
        detail              TEXT NOT NULL,
        state               TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'resolved')),
        created_at          TEXT NOT NULL,
        resolved_at         TEXT,
        resolved_by         TEXT,
        resolution          TEXT,
        FOREIGN KEY (account_id, request_id)
            REFERENCES metered_requests(account_id, request_id),
        -- Statement evidence is identified by its content.
        CHECK ((statement_id IS NULL) = (evidence_digest IS NULL)),
        -- An overrun: the verified cost, the PROPOSED charge (exactly the
        -- held maximum) and the full unfunded difference, from its evidence.
        CHECK (kind != 'overrun' OR (statement_id IS NOT NULL AND actual_cost IS NOT NULL
               AND proposed_charge IS NOT NULL AND unfunded_amount IS NOT NULL
               AND actual_cost > max_amount AND proposed_charge = max_amount
               AND unfunded_amount = actual_cost - max_amount)),
        CHECK (kind = 'overrun' OR (proposed_charge IS NULL AND charged_amount IS NULL
               AND charge_operation_id IS NULL AND unfunded_amount IS NULL)),
        -- The COMMITTED charge exists only with its capture operation, and is
        -- exactly the proposed one.
        CHECK ((charged_amount IS NULL) = (charge_operation_id IS NULL)),
        CHECK (charged_amount IS NULL OR charged_amount = proposed_charge),
        -- An overrun is resolved only after its charge committed.
        CHECK (kind != 'overrun' OR state = 'open' OR charge_operation_id IS NOT NULL),
        CHECK ((state = 'resolved') = (resolved_at IS NOT NULL AND resolved_by IS NOT NULL
               AND resolution IS NOT NULL)),
        CHECK (state = 'resolved' OR (resolved_at IS NULL AND resolved_by IS NULL
               AND resolution IS NULL))
    )
    """,
    "CREATE INDEX ix_metered_incidents_gate ON metered_incidents(service_id, state)",
    "CREATE INDEX ix_metered_incidents_request ON metered_incidents(account_id, request_id)",
    # Identical evidence is one record per activity.
    """
    CREATE UNIQUE INDEX ux_metered_incidents_evidence
    ON metered_incidents(account_id, request_id, evidence_digest)
    WHERE evidence_digest IS NOT NULL
    """,
    # At most one overrun (one proposed, then committed, charge) per activity.
    """
    CREATE UNIQUE INDEX ux_metered_incidents_one_overrun
    ON metered_incidents(account_id, request_id) WHERE kind = 'overrun'
    """,
    """
    CREATE TRIGGER metered_incidents_append_only BEFORE UPDATE ON metered_incidents
    WHEN NEW.incident_id IS NOT OLD.incident_id OR NEW.dedupe_key IS NOT OLD.dedupe_key
      OR NEW.kind IS NOT OLD.kind OR NEW.account_id IS NOT OLD.account_id
      OR NEW.request_id IS NOT OLD.request_id OR NEW.service_id IS NOT OLD.service_id
      OR NEW.asset_code IS NOT OLD.asset_code OR NEW.dispatch_id IS NOT OLD.dispatch_id
      OR NEW.evidence_ref IS NOT OLD.evidence_ref OR NEW.statement_id IS NOT OLD.statement_id
      OR NEW.evidence_digest IS NOT OLD.evidence_digest
      OR NEW.max_amount IS NOT OLD.max_amount OR NEW.actual_cost IS NOT OLD.actual_cost
      OR NEW.proposed_charge IS NOT OLD.proposed_charge
      OR NEW.unfunded_amount IS NOT OLD.unfunded_amount
      OR NEW.detail IS NOT OLD.detail OR NEW.created_at IS NOT OLD.created_at
      OR NOT (
          -- owner resolution: open -> resolved, nothing else
          (OLD.state = 'open' AND NEW.state = 'resolved'
           AND NEW.charged_amount IS OLD.charged_amount
           AND NEW.charge_operation_id IS OLD.charge_operation_id)
          -- the committed charge of an open overrun, recorded once
          OR (OLD.state = 'open' AND NEW.state = 'open'
              AND OLD.charge_operation_id IS NULL AND NEW.charge_operation_id IS NOT NULL)
      )
      OR (NEW.charge_operation_id IS NOT OLD.charge_operation_id AND NOT EXISTS (
          SELECT 1 FROM operations WHERE operation_id = NEW.charge_operation_id
          AND op_type = 'capture' AND amount = NEW.charged_amount))
    BEGIN SELECT RAISE(ABORT,
        'metered incidents record their committed charge once and change only from open to resolved');
    END
    """,
    """
    CREATE TRIGGER metered_incidents_no_delete BEFORE DELETE ON metered_incidents
    BEGIN SELECT RAISE(ABORT, 'metered incidents cannot be deleted'); END
    """,
)


# --------------------------------------------------------------------------
# Recovery, attribution and evidence
# --------------------------------------------------------------------------

#: Which recovery group of a coordinator configuration goes first in its
#: next bounded `reconcile` pass (see BalanceMetered.reconcile), keyed by
#: that configuration's group keys. Recovery scheduling only: no monetary
#: or evidence value. Created on every writable open of the current version
#: (`IF NOT EXISTS`: nothing is written if it exists), additively and
#: without a version change, so earlier builds keep opening the database
#: and simply ignore it.
#:
#: Also here, on the same terms: `metered_service_owners`, the one durable
#: store (a Gateway database, named by the service's `recovery_owner`) that
#: owns the records of a service whose instance binds its dispatches (see
#: BalanceMetered). Claimed once, by the first coordinator that registers
#: such an instance; never changed or removed (a transfer of ownership is an
#: owner decision, not something done on open). No monetary value.
#:
#: And `metered_dispatch_owners`: for each dispatched record, the durable
#: store responsible for its outcome, recorded in the transaction of
#: `claimed -> dispatching` (before the dispatch is sent): the store the
#: instance names (`recovery_owner`; every metering service names one).
#: Only an instance naming that store is ever asked about the dispatch,
#: whichever coordinator asks, before or after a restart or settlement. It
#: is the only thing that establishes which store ran a dispatch. NULL only
#: in rows an earlier build wrote for an instance that named no store;
#: records dispatched by a still earlier build have no row. Either way the
#: dispatcher cannot be established: nothing is asked about the dispatch,
#: its hold and evidence are kept for an owner decision, and an unclaimed
#: service id with such records cannot be claimed (see
#: BalanceMetered._service and _claim_owners). Never changed or removed.
#: No monetary value.
#:
#: Pre-dispatch provenance is `metered_requests.predispatch_settled` (see
#: apply_metered_additions): set to 1 only in the UPDATE that makes the
#: record's `claimed -> settled` transition at zero as not dispatched, with
#: no dispatcher recorded (the only settlement that never passed
#: `dispatching`). The database refuses it on insert, on any other update
#: (before or after the transition) and any change of it afterwards: proof
#: and transition commit or roll back as one row change. Records settled
#: before the column existed have 0 and stay unverifiable (their reason
#: alone proves nothing: a service may answer "not dispatched" with any
#: reason).
#:
#: And `metered_review_blocks`: the durable conflict indicator of settled
#: work whose later evidence has no verifiable review path from the store
#: that owns its service id (see BalanceMetered._registered): one row per
#: (settled record, owning store) where the record's recorded dispatcher is
#: not that store (another store, NULL, or none recorded and no pre-dispatch
#: provenance), or a dispatcher was recorded only after settlement. Written
#: by the database only, in the transaction that creates the condition (a
#: settlement, a claim of the id, a dispatcher record), so it holds across
#: writers, builds and running coordinators; backfilled from existing
#: history on the open that creates the table or installs any changed
#: guard or indicator trigger (see apply_metered_additions), so history
#: written without the current guards is caught once, at that
#: registration. Whether a dispatcher row existed when its record settled
#: is never inferred from timestamps (clocks move backward, and a writer
#: without the guards writes any text): it is shown only by
#: `metered_requests.dispatcher_settled`, written in the very UPDATE that
#: makes the `dispatching -> settled` transition while that row exists, and
#: required there (see METERED_PROOF_STATEMENTS). A dispatcher row of a
#: settled record without it (recorded after settlement while the guard
#: below was absent, or settled by a build that did not record it) counts
#: as unverifiable, before and after the id is claimed. Read by an indexed,
#: bounded lookup. Never changed or removed (an owner decision, not something done
#: here). No monetary value. So that no settlement escapes those triggers,
#: the database creates a record only in `reserving` (never already
#: settled), and records a dispatcher only for a record that is
#: `dispatching` under its own dispatch id (never after settlement, before
#: or after the id is claimed, so a late attribution can never establish
#: review authority).
#:
#: And the history-conflict indicator of a service id, for a store's claim
#: of it (BalanceMetered._unclaimed_conflict_in, applied at the Auth
#: finalization boundary to dispatched settlements of an id no store has
#: claimed yet): `metered_history_marks`, append-only, one row per (service
#: id, store a record of it was dispatched to: its dispatcher row's owner,
#: or UNVERIFIABLE_MARK for NULL) and one UNVERIFIABLE_MARK row per id with
#: history no claimant can verify (a settled record without a dispatcher
#: row and without pre-dispatch provenance, or one with a dispatcher row
#: but pre-dispatch provenance or no dispatcher provenance); and
#: `metered_unattributed_dispatches`, exactly the records currently
#: `dispatching` without a dispatcher row. Both are written by the
#: database in the transaction that creates the condition, and backfilled
#: like `metered_review_blocks`. So whether the history refuses a claim by
#: one store is a few indexed lookups, never a scan of the id's history.
#: No monetary value.
#:
#: `metered_reconcile_turn` stores separate turns for recovery groups
#: and evidence review. Each participating pair has a durable turn.
METERED_TURN_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS metered_reconcile_turn (
        groups     TEXT PRIMARY KEY,
        turn       TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS metered_service_owners (
        service_id TEXT PRIMARY KEY,
        owner_id   TEXT NOT NULL,
        created_at TEXT NOT NULL
    )
    """,
    *_history_guards("metered_service_owners", "a service owner", "reassigned"),
    """
    CREATE TABLE IF NOT EXISTS metered_dispatch_owners (
        account_id  TEXT NOT NULL,
        request_id  TEXT NOT NULL,
        dispatch_id TEXT NOT NULL UNIQUE,
        owner_id    TEXT,
        created_at  TEXT NOT NULL,
        PRIMARY KEY (account_id, request_id)
    )
    """,
    *_history_guards("metered_dispatch_owners", "a dispatch owner", "reassigned"),
    # Progress and upper bound in one write per recovery group (a
    # metered_requests rowid: its last eligible record when the rotation
    # began; see BalanceMetered._reconcile_ranges). Records added after the
    # rotation began wait for the next one, so sustained arrivals can never
    # keep an earlier record from being revisited. Scheduling only.
    """
    CREATE TABLE IF NOT EXISTS metered_recovery_progress (
        owner_id     TEXT PRIMARY KEY,
        revision     INTEGER NOT NULL CHECK (typeof(revision) = 'integer' AND revision > 0),
        position     INTEGER NOT NULL CHECK (typeof(position) = 'integer'
                       AND position > 0 AND position <= end_position),
        end_position INTEGER NOT NULL
                     CHECK (typeof(end_position) = 'integer' AND end_position >= 0),
        updated_at   TEXT NOT NULL
    )
    """,
    # Bounded recovery selection: each index holds only the records it
    # selects (the unresolved ones, or those awaiting only Auth
    # finalization), in the order recovery reads them, so a pass seeks
    # exactly the records it takes and never walks settled history. The
    # WHERE clauses are written exactly as the queries that use them
    # (`metered._UNRESOLVED`, `metered._FINALIZING`).
    f"""
    CREATE INDEX IF NOT EXISTS ix_metered_requests_unresolved_service
    ON metered_requests(service_id) WHERE {UNRESOLVED_SQL}
    """,
    # BalanceMetered._prepare_shared_range installs the partial index
    # for the configured exclusions in the registration transaction.
    """
    CREATE INDEX IF NOT EXISTS ix_metered_requests_finalizing
    ON metered_requests(auth_finalized) WHERE state = 'settled' AND auth_finalized = 0
    """,
)


def dispatch_matches(r: str, d: str) -> str:
    """Compare the immutable dispatch reference and any recorded destination."""
    return (f"({d}.dispatch_id = {r}.dispatch_id AND "
            f"({r}.dispatched_to IS NULL OR {r}.dispatched_to IS {d}.owner_id))")


def settled_before_dispatch(record: str) -> str:
    """SQL for an unsent zero receipt. Callers also require no dispatcher row."""
    return (f"({record}.state IS 'settled' AND {record}.predispatch_settled IS 1 "
            f"AND {record}.dispatched_to IS NULL AND {record}.dispatcher_settled IS 0 "
            f"AND {record}.settlement_basis IS 'not_dispatched' AND {record}.charged_amount IS 0)")


def _unattributable(record: str, owner: str) -> str:
    """SQL: the settled `record` has no verifiable review path from the
    store `owner` (the definition BalanceMetered relies on). Verifiable are
    only: a record dispatched to `owner` whose dispatcher row is shown, by
    the provenance written in its own `dispatching -> settled` UPDATE
    (`dispatcher_settled`), to have existed at its settlement, with no
    pre-dispatch provenance; or a record settled before any dispatch
    (provenance recorded with its transition) with no dispatcher row at
    all. Order is never inferred from timestamps: a dispatcher row without
    that provenance (recorded after the settlement, or settled by a build
    that did not record it) and provenance of a pre-dispatch settlement
    together with a dispatcher row are never verifiable."""
    return (
        f"NOT (({record}.predispatch_settled = 0 AND {record}.dispatcher_settled = 1 "
        f"AND EXISTS (SELECT 1 FROM metered_dispatch_owners o "
        f"WHERE o.account_id = {record}.account_id AND o.request_id = {record}.request_id "
        f"AND o.owner_id = {owner} AND {dispatch_matches(record, 'o')})) "
        f"OR ({settled_before_dispatch(record)} AND NOT {_has_dispatcher(record)}))"
    )


_BLOCK_COLUMNS = "(account_id, request_id, service_id, owner_id, created_at)"

#: The mark of `metered_history_marks` for history that no store's claim of
#: its id could verify. Never a store id (store ids start with a letter or
#: digit, store.ID_RE), so it differs from every claimant.
UNVERIFIABLE_MARK = "!"


def _unverifiable_dispatched(record: str) -> str:
    """SQL: the record `record`, which HAS a dispatcher row, may have run
    but cannot be verified as its dispatcher's, whoever claims its id:
    pre-dispatch provenance together with a dispatcher row, or settled
    without the provenance that its dispatcher row existed at settlement
    (BalanceMetered._unclaimed_conflict_in, the same rules)."""
    return (f"(EXISTS (SELECT 1 FROM metered_dispatch_owners d WHERE "
            f"d.account_id = {record}.account_id AND d.request_id = {record}.request_id "
            f"AND NOT {dispatch_matches(record, 'd')}) OR "
            f"{record}.predispatch_settled = 1 OR ({record}.state = 'settled' "
            f"AND {record}.dispatcher_settled IS NOT 1))")


def _unverifiable_undispatched(record: str) -> str:
    """SQL: the SETTLED record `record`, which has NO dispatcher row, may
    have run somewhere: anything but a settlement at zero before any
    dispatch with the provenance recorded in that very transition."""
    return f"({record}.state = 'settled' AND NOT {settled_before_dispatch(record)})"


def _has_dispatcher(record: str) -> str:
    return (f"EXISTS (SELECT 1 FROM metered_dispatch_owners o "
            f"WHERE o.account_id = {record}.account_id AND o.request_id = {record}.request_id)")


_MARK_COLUMNS = "(service_id, mark, created_at)"
_UNATTRIBUTED_COLUMNS = "(account_id, request_id, service_id, created_at)"

#: Added by apply_metered_additions, after `predispatch_settled` and
#: `dispatcher_settled` exist.
METERED_PROOF_STATEMENTS: tuple[str, ...] = (
    # '?' denotes an old row whose compatibility was never established.
    # A running pre-upgrade writer omits the column and cannot admit work.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_admission_required
    BEFORE INSERT ON metered_requests
    WHEN NEW.admission_key = '?' OR NEW.settled_by IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'missing admission check or premature settlement'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_admission_immutable
    BEFORE UPDATE OF admission_key ON metered_requests
    WHEN NEW.admission_key IS NOT OLD.admission_key
    BEGIN SELECT RAISE(ABORT, 'immutable admission key'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_settling_store
    BEFORE UPDATE OF state, settled_by ON metered_requests
    WHEN CASE WHEN OLD.state = 'dispatching' AND NEW.state = 'settled'
         THEN EXISTS (SELECT 1 FROM metered_service_owners s
                      WHERE s.service_id = OLD.service_id AND s.owner_id IS NOT NEW.settled_by)
         ELSE NEW.settled_by IS NOT OLD.settled_by END
    BEGIN SELECT RAISE(ABORT, 'settlement needs the registered store'); END
    """,
    # Never on insert: a new record has not made any transition.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_predispatch_not_inserted
    BEFORE INSERT ON metered_requests
    WHEN NEW.predispatch_settled IS NOT 0
    BEGIN SELECT RAISE(ABORT,
        'pre-dispatch provenance is recorded only by a claimed -> settled transition');
    END
    """,
    # Only in the UPDATE that makes the transition itself, never before
    # (a record still `claimed`) or after (a settled record, whatever its
    # basis, charge or dispatcher record), and never changed afterwards.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_predispatch_only_in_transition
    BEFORE UPDATE OF predispatch_settled ON metered_requests
    WHEN NEW.predispatch_settled IS NOT OLD.predispatch_settled AND NOT (
        OLD.predispatch_settled IS 0 AND NEW.predispatch_settled IS 1
        AND OLD.state = 'claimed' AND NEW.state = 'settled'
        AND NEW.settlement_basis IS 'not_dispatched' AND NEW.charged_amount IS 0
        AND NOT EXISTS (SELECT 1 FROM metered_dispatch_owners o
            WHERE o.account_id = OLD.account_id AND o.request_id = OLD.request_id))
    BEGIN SELECT RAISE(ABORT,
        'pre-dispatch provenance is recorded only by a claimed -> settled transition');
    END
    """,
    # Settlement provenance of a dispatch (`dispatcher_settled`): its
    # dispatcher row existed when the record settled. Durable order, not
    # wall-clock order: written only in the UPDATE that makes the
    # `dispatching -> settled` transition, while that row exists (it is
    # immutable and unique per record, so it is the row that existed then);
    # never on insert, before or after the transition, and never changed.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_dispatcher_settled_not_inserted
    BEFORE INSERT ON metered_requests
    WHEN NEW.dispatcher_settled IS NOT 0
    BEGIN SELECT RAISE(ABORT,
        'dispatcher provenance is recorded only by a dispatching -> settled transition');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_dispatcher_settled_only_in_transition
    BEFORE UPDATE OF dispatcher_settled ON metered_requests
    WHEN NEW.dispatcher_settled IS NOT OLD.dispatcher_settled AND NOT (
        OLD.dispatcher_settled IS 0 AND NEW.dispatcher_settled IS 1
        AND OLD.state = 'dispatching' AND NEW.state = 'settled'
        AND EXISTS (SELECT 1 FROM metered_dispatch_owners o
            WHERE o.account_id = OLD.account_id AND o.request_id = OLD.request_id))
    BEGIN SELECT RAISE(ABORT,
        'dispatcher provenance is recorded only by a dispatching -> settled transition');
    END
    """,
    # ... and always with it: a writer that does not record it (an earlier
    # build) cannot settle a dispatch whose dispatcher is recorded; its
    # whole transaction (capture or void included) rolls back, and the
    # record stays `dispatching` for recovery.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_dispatcher_settled_required
    BEFORE UPDATE OF state ON metered_requests
    WHEN OLD.state = 'dispatching' AND NEW.state = 'settled'
      AND NEW.dispatcher_settled IS NOT 1
      AND EXISTS (SELECT 1 FROM metered_dispatch_owners o
          WHERE o.account_id = OLD.account_id AND o.request_id = OLD.request_id)
    BEGIN SELECT RAISE(ABORT,
        'a dispatch with a recorded dispatcher settles only with its dispatcher provenance');
    END
    """,
    # The same for a settlement before any dispatch: `claimed -> settled`
    # (a closed gate, nothing was sent) carries its pre-dispatch provenance
    # in that very UPDATE, by every writer. A writer that does not record it
    # (an earlier build) would otherwise commit a settlement at zero that
    # no registration can tell from work some store answered "not
    # dispatched", blocking the service's review and restart for good; its
    # whole transaction (the void included) rolls back instead, and the
    # record stays `claimed` for a current writer.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_predispatch_required
    BEFORE UPDATE OF state ON metered_requests
    WHEN OLD.state = 'claimed' AND NEW.state = 'settled'
      AND NEW.predispatch_settled IS NOT 1
    BEGIN SELECT RAISE(ABORT,
        'a settlement before any dispatch is recorded only with its pre-dispatch provenance');
    END
    """,
    # A record is created only at the start of the protocol: never already
    # settled (or in any later state), so every settlement is an UPDATE
    # that the review-block trigger below sees, by any writer.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_created_reserving
    BEFORE INSERT ON metered_requests
    WHEN NEW.state IS NOT 'reserving'
    BEGIN SELECT RAISE(ABORT, 'a metered record is created only in reserving'); END
    """,
    # The dispatcher is part of the dispatch itself, for every writer: the
    # UPDATE that makes `claimed -> dispatching` names the store the
    # dispatch is sent to (`metered_requests.dispatched_to`, accepted only
    # in that UPDATE, never on insert and never changed), and the database
    # records it (`metered_dispatch_owners`) in that same statement. A
    # writer that does not name it (an earlier build) is refused: its whole
    # transaction rolls back and the record stays `claimed`, so no new
    # dispatch can be left without a dispatcher.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_dispatched_to_not_inserted
    BEFORE INSERT ON metered_requests
    WHEN NEW.dispatched_to IS NOT NULL
    BEGIN SELECT RAISE(ABORT,
        'a dispatcher is recorded only with the claimed -> dispatching transition');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_dispatched_to_only_in_transition
    BEFORE UPDATE OF dispatched_to ON metered_requests
    WHEN NEW.dispatched_to IS NOT OLD.dispatched_to AND NOT (
        OLD.dispatched_to IS NULL AND OLD.state = 'claimed' AND NEW.state = 'dispatching'
        AND typeof(NEW.dispatched_to) = 'text' AND length(NEW.dispatched_to) > 0)
    BEGIN SELECT RAISE(ABORT,
        'a dispatcher is recorded only with the claimed -> dispatching transition');
    END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_dispatch_names_its_store
    BEFORE UPDATE OF state ON metered_requests
    WHEN OLD.state = 'claimed' AND NEW.state = 'dispatching'
      AND (typeof(NEW.dispatched_to) IS NOT 'text' OR length(NEW.dispatched_to) = 0)
    BEGIN SELECT RAISE(ABORT,
        'a dispatch names the store it is sent to, in its claimed -> dispatching transition');
    END
    """,
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_requests_dispatcher_recorded
    AFTER UPDATE OF state ON metered_requests
    WHEN OLD.state = 'claimed' AND NEW.state = 'dispatching'
      AND NEW.dispatched_to IS NOT NULL
    BEGIN
        INSERT INTO metered_dispatch_owners (account_id, request_id, dispatch_id, owner_id,
                                             created_at)
        VALUES (NEW.account_id, NEW.request_id, NEW.dispatch_id, NEW.dispatched_to,
                NEW.updated_at);
    END
    """,
    # So a dispatcher row exists only as that transition wrote it: for a
    # record that is `dispatching` under its own dispatch id, naming the
    # store its transition named (never NULL). Never before the dispatch (a
    # record still `claimed` may yet settle before any dispatch), never
    # after settlement, and never for a record that was dispatched without
    # one (an earlier build's): a late attribution verifies nothing and must
    # not establish review authority or reassign pending work, whether or
    # not the id is claimed yet. (The trigger's name is an earlier build's.)
    """
    CREATE TRIGGER IF NOT EXISTS metered_dispatch_owners_only_while_dispatching
    BEFORE INSERT ON metered_dispatch_owners
    WHEN NEW.owner_id IS NULL OR NOT EXISTS (SELECT 1 FROM metered_requests r
        WHERE r.account_id = NEW.account_id AND r.request_id = NEW.request_id
          AND r.dispatch_id = NEW.dispatch_id AND r.state = 'dispatching'
          AND r.dispatched_to = NEW.owner_id)
    BEGIN SELECT RAISE(ABORT,
        'a dispatcher is recorded only with the claimed -> dispatching transition');
    END
    """,
    # A dispatch whose dispatcher is absent (an earlier build recorded
    # none) or unknown (NULL) is never settled, by any writer: nothing
    # establishes who ran it, so neither a negative answer (a void) nor
    # usage (a capture) is attributable. Its hold and evidence stay for an
    # owner decision; the transaction that tries rolls back whole.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_settles_attributed_dispatch
    BEFORE UPDATE OF state ON metered_requests
    WHEN OLD.state = 'dispatching' AND NEW.state = 'settled' AND NOT EXISTS (
        SELECT 1 FROM metered_dispatch_owners o WHERE o.account_id = OLD.account_id
          AND o.request_id = OLD.request_id AND o.owner_id IS NOT NULL)
    BEGIN SELECT RAISE(ABORT,
        'a dispatch without a recorded dispatcher is kept for an owner decision');
    END
    """,
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_requests_settles_claimed_dispatch
    BEFORE UPDATE OF state ON metered_requests
    WHEN OLD.state = 'dispatching' AND NEW.state = 'settled'
      AND EXISTS (SELECT 1 FROM metered_service_owners s
          JOIN metered_dispatch_owners d ON d.account_id = OLD.account_id
              AND d.request_id = OLD.request_id
          WHERE s.service_id = OLD.service_id AND
             (s.owner_id != d.owner_id OR NOT {dispatch_matches('OLD','d')}))
    BEGIN SELECT RAISE(ABORT, 'dispatcher differs from claimed service owner');
    END
    """,
    """
    CREATE TABLE IF NOT EXISTS metered_review_blocks (
        account_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        service_id TEXT NOT NULL,
        owner_id   TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (account_id, request_id, owner_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS ix_metered_review_blocks_service
    ON metered_review_blocks(service_id, owner_id)
    """,
    *_history_guards("metered_review_blocks", "a review block"),
    # A settlement of an id's work its owning store cannot review.
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_requests_review_block_on_settle
    AFTER UPDATE OF state ON metered_requests
    WHEN NEW.state = 'settled' AND OLD.state IS NOT 'settled'
    BEGIN
        INSERT OR IGNORE INTO metered_review_blocks {_BLOCK_COLUMNS}
        SELECT NEW.account_id, NEW.request_id, NEW.service_id, s.owner_id, NEW.updated_at
        FROM metered_service_owners s
        WHERE s.service_id = NEW.service_id AND {_unattributable('NEW', 's.owner_id')};
    END
    """,
    # A claim of an id (by any build) over settled work it cannot review.
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_service_owners_review_blocks
    AFTER INSERT ON metered_service_owners
    BEGIN
        INSERT OR IGNORE INTO metered_review_blocks {_BLOCK_COLUMNS}
        SELECT r.account_id, r.request_id, r.service_id, NEW.owner_id, NEW.created_at
        FROM metered_requests r
        WHERE r.service_id = NEW.service_id AND r.state = 'settled'
          AND {_unattributable('r', 'NEW.owner_id')};
    END
    """,
    # A dispatcher recorded only after settlement verifies nothing. Refused
    # above on this build; kept so any such row (e.g. written while the
    # guard was absent) still blocks the owning store. While the id is not
    # claimed, the conflict stays on the record itself (no
    # `dispatcher_settled`): the claim check and the claim trigger refuse
    # or block it, whatever the row's timestamp.
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_dispatch_owners_review_blocks
    AFTER INSERT ON metered_dispatch_owners
    BEGIN
        INSERT OR IGNORE INTO metered_review_blocks {_BLOCK_COLUMNS}
        SELECT r.account_id, r.request_id, r.service_id, s.owner_id, NEW.created_at
        FROM metered_requests r JOIN metered_service_owners s ON s.service_id = r.service_id
        WHERE r.account_id = NEW.account_id AND r.request_id = NEW.request_id
          AND r.state = 'settled';
    END
    """,
    # Indexed reads of one service by state for registration.
    """
    CREATE INDEX IF NOT EXISTS ix_metered_requests_service_settled
    ON metered_requests(service_id, state, predispatch_settled,
                        created_at, account_id, request_id)
    """,
    # The conflict indicator of an id's whole history for a claim by any
    # one store (BalanceMetered._unclaimed_conflict_in): one row per
    # (service id, store a record of it was dispatched to), and one
    # UNVERIFIABLE_MARK row per service id with history no claimant can
    # verify. Append-only, written by the database in the transaction that
    # creates the condition.
    """
    CREATE TABLE IF NOT EXISTS metered_history_marks (
        service_id TEXT NOT NULL,
        mark       TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (service_id, mark)
    ) WITHOUT ROWID
    """,
    *_history_guards("metered_history_marks", "a history mark"),
    # Exactly the records that are `dispatching` with no dispatcher row
    # (yet): entered by the transition, left when a dispatcher is recorded
    # (this build: in the same transaction) or when the record settles
    # (whose own mark then says whether it stays a conflict).
    """
    CREATE TABLE IF NOT EXISTS metered_unattributed_dispatches (
        account_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        service_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        PRIMARY KEY (account_id, request_id)
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS ix_metered_unattributed_dispatches_service
    ON metered_unattributed_dispatches(service_id)
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_unattributed_dispatches_no_update
    BEFORE UPDATE ON metered_unattributed_dispatches
    BEGIN SELECT RAISE(ABORT, 'an unattributed dispatch is never changed'); END
    """,
    # Removed only once its record no longer is one (the record settled, or
    # its dispatcher was recorded, as the triggers below do it): a direct
    # DELETE would otherwise make the id's history look compatible.
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_unattributed_dispatches_no_delete
    BEFORE DELETE ON metered_unattributed_dispatches
    WHEN EXISTS (SELECT 1 FROM metered_requests r
        WHERE r.account_id = OLD.account_id AND r.request_id = OLD.request_id
          AND r.state = 'dispatching' AND NOT {_has_dispatcher('r')})
    BEGIN SELECT RAISE(ABORT, 'an unattributed dispatch is kept while it is unattributed');
    END
    """,
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_requests_unattributed_on_dispatch
    AFTER UPDATE OF state ON metered_requests
    WHEN NEW.state = 'dispatching' AND OLD.state IS NOT 'dispatching'
      AND NOT {_has_dispatcher('NEW')}
    BEGIN
        INSERT OR IGNORE INTO metered_unattributed_dispatches {_UNATTRIBUTED_COLUMNS}
        VALUES (NEW.account_id, NEW.request_id, NEW.service_id, NEW.updated_at);
    END
    """,
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_requests_history_on_settle
    AFTER UPDATE OF state ON metered_requests
    WHEN NEW.state = 'settled' AND OLD.state IS NOT 'settled'
    BEGIN
        INSERT OR IGNORE INTO metered_history_marks {_MARK_COLUMNS}
        SELECT NEW.service_id, '{UNVERIFIABLE_MARK}', NEW.updated_at
        WHERE ({_has_dispatcher('NEW')} AND {_unverifiable_dispatched('NEW')})
           OR (NOT {_has_dispatcher('NEW')} AND {_unverifiable_undispatched('NEW')});
        DELETE FROM metered_unattributed_dispatches
        WHERE account_id = NEW.account_id AND request_id = NEW.request_id;
    END
    """,
    f"""
    CREATE TRIGGER IF NOT EXISTS metered_dispatch_owners_history
    AFTER INSERT ON metered_dispatch_owners
    BEGIN
        INSERT OR IGNORE INTO metered_history_marks {_MARK_COLUMNS}
        SELECT r.service_id, COALESCE(NEW.owner_id, '{UNVERIFIABLE_MARK}'), NEW.created_at
        FROM metered_requests r
        WHERE r.account_id = NEW.account_id AND r.request_id = NEW.request_id
          AND r.state NOT IN ('cancelled', 'denied');
        INSERT OR IGNORE INTO metered_history_marks {_MARK_COLUMNS}
        SELECT r.service_id, '{UNVERIFIABLE_MARK}', NEW.created_at
        FROM metered_requests r
        WHERE r.account_id = NEW.account_id AND r.request_id = NEW.request_id
          AND r.state NOT IN ('cancelled', 'denied') AND {_unverifiable_dispatched('r')};
        DELETE FROM metered_unattributed_dispatches
        WHERE account_id = NEW.account_id AND request_id = NEW.request_id;
    END
    """,
    # No settlement without the registered store. Even a writer that
    # supplies the old dispatcher proof must now name the settling store.
    """
    CREATE TRIGGER IF NOT EXISTS metered_requests_settles_reviewable_unclaimed
    BEFORE UPDATE OF state ON metered_requests
    WHEN OLD.state = 'dispatching' AND NEW.state = 'settled'
      AND NOT EXISTS (SELECT 1 FROM metered_service_owners s
          WHERE s.service_id = OLD.service_id)
    BEGIN SELECT RAISE(ABORT, 'no settlement for an unclaimed service'); END
    """,

)

#: Rebuild of the history-conflict indicator from the history as it is
#: (see apply_metered_additions): marks only added, never removed; the
#: unattributed dispatches made exact.
_HISTORY_BACKFILL: tuple[str, ...] = (
    f"""
    INSERT OR IGNORE INTO metered_history_marks {_MARK_COLUMNS}
    SELECT DISTINCT r.service_id, COALESCE(o.owner_id, '{UNVERIFIABLE_MARK}'), :now
    FROM metered_requests r JOIN metered_dispatch_owners o
    ON o.account_id = r.account_id AND o.request_id = r.request_id
    WHERE r.state NOT IN ('cancelled', 'denied')
    """,
    f"""
    INSERT OR IGNORE INTO metered_history_marks {_MARK_COLUMNS}
    SELECT DISTINCT r.service_id, '{UNVERIFIABLE_MARK}', :now
    FROM metered_requests r
    WHERE r.state NOT IN ('cancelled', 'denied')
      AND (({_has_dispatcher('r')} AND {_unverifiable_dispatched('r')})
        OR (NOT {_has_dispatcher('r')} AND {_unverifiable_undispatched('r')}))
    """,
    f"""
    DELETE FROM metered_unattributed_dispatches WHERE NOT EXISTS (
        SELECT 1 FROM metered_requests r
        WHERE r.account_id = metered_unattributed_dispatches.account_id
          AND r.request_id = metered_unattributed_dispatches.request_id
          AND r.state = 'dispatching' AND NOT {_has_dispatcher('r')})
    """,
    f"""
    INSERT OR IGNORE INTO metered_unattributed_dispatches {_UNATTRIBUTED_COLUMNS}
    SELECT r.account_id, r.request_id, r.service_id, :now FROM metered_requests r
    WHERE r.state = 'dispatching' AND NOT {_has_dispatcher('r')}
    """,
)


def _rowid_from_1(table: str) -> str:
    """No row of a metered table is stored below rowid 1 (the rule of
    external_schema's `*_rowid_positive`), under a metered name: the
    `*_rowid_positive` triggers are the external guards that
    refresh_external_guards installs and a refused open must leave absent."""
    return f"""
        CREATE TRIGGER IF NOT EXISTS {table}_rowid_from_1 AFTER INSERT ON {table}
        WHEN NEW.rowid < 1
        BEGIN SELECT RAISE(ABORT, '{table} rowids start from 1'); END
        """


def _metered_no_replace(table: str, conflict: str) -> tuple[str, str]:
    """external_schema's `_no_replace` for a metered table: its replacement
    guard, and its rowid guard under the metered name (`_rowid_from_1`)."""
    return _no_replace(table, conflict)[0], _rowid_from_1(table)


def _replacement_ignored(table: str, conflict: str, *, rowid: bool = True) -> tuple[str, ...]:
    """For an indicator table the database itself maintains with `INSERT OR
    IGNORE` (its triggers and backfill): an insert that conflicts with an
    existing row (`conflict`, or its rowid) has no effect, so a REPLACE
    conflict resolution can never delete or change the row (it would do so
    without firing the delete guard). The same rule as external_schema's
    `_no_replace`, except that the conflicting row is ignored rather than
    refused, as those writers expect; rows below rowid 1 (which every
    ordinary insert's NEW.rowid, -1, would collide with) are refused."""
    collision = f"rowid = NEW.rowid OR {conflict}" if rowid else conflict
    statements = [f"""
        CREATE TRIGGER IF NOT EXISTS {table}_no_replace BEFORE INSERT ON {table}
        WHEN EXISTS (SELECT 1 FROM {table} WHERE {collision})
        BEGIN SELECT RAISE(IGNORE); END
        """]
    if rowid:
        statements.append(_rowid_from_1(table))
    return tuple(statements)


#: Immutable ownership and history records refuse a conflicting insert,
#: including one that reuses an existing row's rowid: SQLite's REPLACE
#: conflict resolution deletes the existing row without firing its delete
#: guard (recursive triggers are off on every connection, dbutil.connect),
#: so a claim, a dispatcher or a record could otherwise be reassigned or
#: reset. The rule of external_schema (`_no_replace`, `_rowid_fixed`).
METERED_REPLACE_GUARDS: tuple[str, ...] = (
    *_metered_no_replace("metered_incidents",
                         "incident_id = NEW.incident_id OR dedupe_key = NEW.dedupe_key "
                         "OR (account_id = NEW.account_id AND request_id = NEW.request_id "
                         "AND (evidence_digest = NEW.evidence_digest "
                         "OR (kind = 'overrun' AND NEW.kind = 'overrun')))"),
    _rowid_fixed("metered_incidents"),
    *_metered_no_replace("metered_service_owners", "service_id = NEW.service_id"),
    *_metered_no_replace("metered_dispatch_owners",
                         "(account_id = NEW.account_id AND request_id = NEW.request_id) "
                         "OR dispatch_id = NEW.dispatch_id"),
    *_metered_no_replace("metered_requests",
                         "(account_id = NEW.account_id AND request_id = NEW.request_id) "
                         "OR dispatch_id = NEW.dispatch_id"),
    _rowid_fixed("metered_requests"),
    *_replacement_ignored("metered_review_blocks",
                          "account_id = NEW.account_id AND request_id = NEW.request_id "
                          "AND owner_id = NEW.owner_id"),
    *_replacement_ignored("metered_history_marks",
                          "service_id = NEW.service_id AND mark = NEW.mark", rowid=False),
    *_replacement_ignored("metered_unattributed_dispatches",
                          "account_id = NEW.account_id AND request_id = NEW.request_id"),
)


#: Triggers of other tables that read `metered_requests` columns added by
#: apply_metered_additions (`predispatch_settled`, `dispatcher_settled`).
_REVIEW_BLOCK_TRIGGERS = (
    "metered_service_owners_review_blocks", "metered_dispatch_owners_review_blocks",
    "metered_dispatch_owners_history", "metered_dispatch_owners_only_while_dispatching",
)


#: Every trigger METERED_PROOF_STATEMENTS creates: the guards that keep
#: `metered_review_blocks` complete, and the triggers that maintain it.
_PROOF_TRIGGERS = (
    "metered_requests_admission_required",
    "metered_requests_admission_immutable",
    "metered_requests_settling_store",
    "metered_requests_predispatch_not_inserted",
    "metered_requests_predispatch_only_in_transition",
    "metered_requests_dispatcher_settled_not_inserted",
    "metered_requests_dispatcher_settled_only_in_transition",
    "metered_requests_dispatcher_settled_required",
    "metered_requests_predispatch_required",
    "metered_requests_created_reserving",
    "metered_requests_dispatched_to_not_inserted",
    "metered_requests_dispatched_to_only_in_transition",
    "metered_requests_dispatch_names_its_store", "metered_requests_dispatcher_recorded",
    "metered_requests_settles_attributed_dispatch",
    "metered_requests_settles_claimed_dispatch",
    "metered_review_blocks_no_update", "metered_review_blocks_no_delete",
    "metered_requests_review_block_on_settle",
    "metered_history_marks_no_update", "metered_history_marks_no_delete",
    "metered_unattributed_dispatches_no_update", "metered_unattributed_dispatches_no_delete",
    "metered_requests_unattributed_on_dispatch", "metered_requests_history_on_settle",
    "metered_requests_settles_reviewable_unclaimed",
    *_REVIEW_BLOCK_TRIGGERS,
)

#: The indicator tables whose absence (or changed definition) means
#: history was written without the triggers that maintain them.
_INDICATOR_TABLES = (
    "metered_review_blocks", "metered_history_marks", "metered_unattributed_dispatches",
)


def _proof_definitions(conn: sqlite3.Connection) -> dict[str, str]:
    """The stored definitions of the indicator tables (`metered_review_blocks`,
    `metered_history_marks`, `metered_unattributed_dispatches`) and of every
    trigger in _PROOF_TRIGGERS that exists (name -> SQL)."""
    names = (*_INDICATOR_TABLES, *_PROOF_TRIGGERS)
    return {r[0]: r[1] for r in conn.execute(
        "SELECT name, sql FROM sqlite_master WHERE type IN ('table', 'trigger')")
        if r[0] in names}


def _refresh_review_block_triggers(conn: sqlite3.Connection) -> None:
    """The guard and review-block triggers carry the current definitions
    (e.g. of unverifiable history, `_unattributable`), but `IF NOT EXISTS`
    never replaces one an earlier candidate created. Inside the caller's
    schema transaction: drop and create them all again; if every definition
    was already current, that is undone (nothing is written). No row
    changes."""
    before = _proof_definitions(conn)
    conn.execute("SAVEPOINT metered_review_block_triggers")
    try:
        for name in _PROOF_TRIGGERS:
            conn.execute(f"DROP TRIGGER IF EXISTS {name}")
        for statement in METERED_PROOF_STATEMENTS:      # `IF NOT EXISTS`: only those
            conn.execute(statement)
        unchanged = _proof_definitions(conn) == before
    except BaseException:
        conn.execute("ROLLBACK TO metered_review_block_triggers")
        conn.execute("RELEASE metered_review_block_triggers")
        raise
    if unchanged:
        conn.execute("ROLLBACK TO metered_review_block_triggers")
    conn.execute("RELEASE metered_review_block_triggers")


def metered_tables_below_rowid_1(conn: sqlite3.Connection) -> list[str]:
    """The metered tables guarded by `*_rowid_from_1` that already store a
    row below rowid 1 (one rowid range seek per table). An earlier schema
    accepted an explicit nonpositive rowid. Such a row collides with the
    rowid (-1) every ordinary insert sees in its replacement guard (each
    insert refused, or, in an indicator table, silently ignored), and
    recovery, which seeks rowids from 1, never reaches it. It cannot be
    moved without changing immutable records and their order: an owner
    decision, as for external records (external_schema.refresh_external_guards)."""
    tables = [r[0] for r in conn.execute(
        "SELECT tbl_name FROM sqlite_master WHERE type = 'trigger' "
        "AND name = tbl_name || '_rowid_from_1' ORDER BY tbl_name")]
    return [table for table in tables
            if conn.execute(f"SELECT 1 FROM {table} WHERE rowid < 1 LIMIT 1").fetchone()]


def require_metered_format(conn: sqlite3.Connection) -> None:
    """The version number alone does not identify a compatible development store."""
    required = {"predispatch_settled", "dispatcher_settled", "dispatched_to", "admission_key", "settled_by"}
    if not required <= {r[1] for r in conn.execute("PRAGMA table_info(metered_requests)")}:
        raise SchemaError("unsupported metered request format")
    evidence = {"statement_id", "evidence_digest", "proposed_charge", "charge_operation_id"}
    if not evidence <= {r[1] for r in conn.execute("PRAGMA table_info(metered_incidents)")}:
        raise SchemaError("unsupported metered incident format")


def apply_metered_additions(conn: sqlite3.Connection) -> None:
    """The additive metered objects of the current build, on every writable
    open, inside the caller's schema transaction (all or nothing): nothing
    is written if they exist, and no existing row changes, except the
    backfill of `metered_review_blocks` from existing history.

    That backfill runs whenever the indicator or any trigger that keeps it
    complete was absent or had another definition before this open (a
    store of a build without the indicator, or of an earlier candidate whose
    triggers missed some history: e.g. it accepted a record inserted already
    settled, or a dispatcher recorded after settlement, which no trigger
    then reported). History written without the current guards is checked
    once, at that registration; afterwards every writer is held to them in
    its own transaction, so no later open scans settled history. Only
    missing rows are added (`INSERT OR IGNORE`); none changes."""
    # Do not silently discard a restriction or dispatch a request with ambiguous history.
    # No new ledger creates either table. Fence old writers if an empty table is present.
    for table in ("metered_service_recovery", "metered_predispatch_settlements"):
        if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
                        (table,)).fetchone():
            if conn.execute(f"SELECT 1 FROM {table} LIMIT 1").fetchone():
                raise SchemaError(f"retired Balance history in {table} needs owner review")
            conn.execute(f"CREATE TRIGGER IF NOT EXISTS {table}_closed BEFORE INSERT ON {table} "
                         "BEGIN SELECT RAISE(ABORT, 'retired Balance table'); END")
    # Retain all protections if an older Balance has this history-only table.
    if conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND "
                    "name='metered_ownership_baseline'").fetchone():
        for sql in (*_history_guards("metered_ownership_baseline", "the ownership baseline"),
                    *_metered_no_replace("metered_ownership_baseline", "singleton = NEW.singleton")):
            conn.execute(sql)
    for statement in METERED_TURN_STATEMENTS:
        conn.execute(statement)
    conn.execute("CREATE INDEX IF NOT EXISTS ix_metered_unsent_terms "
                 "ON metered_requests(service_id, admission_key) "
                 f"WHERE {UNSENT_SQL} AND admission_key <> ''")
    before = _proof_definitions(conn)
    for statement in METERED_PROOF_STATEMENTS:
        conn.execute(statement)
    _refresh_review_block_triggers(conn)
    for statement in METERED_REPLACE_GUARDS:
        conn.execute(statement)
    low = metered_tables_below_rowid_1(conn)
    if low:
        # Before any backfill, as refresh_external_guards: the caller's
        # schema transaction rolls back, so nothing is written.
        raise SchemaError(
            f"metered records stored below rowid 1 ({', '.join(low)}) need owner review")
    if _proof_definitions(conn) != before:
        now = utc_now()
        conn.execute(
            f"INSERT OR IGNORE INTO metered_review_blocks {_BLOCK_COLUMNS} "
            "SELECT r.account_id, r.request_id, r.service_id, s.owner_id, ? "
            "FROM metered_requests r JOIN metered_service_owners s "
            "ON s.service_id = r.service_id "
            f"WHERE r.state = 'settled' AND {_unattributable('r', 's.owner_id')}",
            (now,))
        for statement in _HISTORY_BACKFILL:
            conn.execute(statement, {"now": now} if ":now" in statement else {})
