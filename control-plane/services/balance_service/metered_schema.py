"""Schema of metered activity settlement in the Balance store (see metered.py).

Added by Balance schema version 5, additively (no existing row changes).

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
* `metered_reconcile_cursor`: where the last bounded pass of each kind
  (`drive`, `evidence`) stopped.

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

Balance schema version 6 rebuilds `metered_incidents` (review fixes; see
`migrate_incidents_v6`). No other table changes and no row is lost:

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
  (metered_events.py). The migration writes them for existing incidents.
"""

from __future__ import annotations

import json
import sqlite3

from common.metered_intent import check_statement, evidence_digest

from .errors import SchemaError
from .metered_events import enqueue_incident_opened, enqueue_incident_resolved

METERED_STATES = (
    "reserving", "reserved", "held", "claimed", "dispatching", "settled",
    "cancelling", "cancelled", "denied",
)
METERED_TERMINAL_STATES = frozenset({"settled", "cancelled", "denied"})
INCIDENT_KINDS = (
    "overrun", "conflicting_evidence", "additional_evidence", "ambiguous_evidence",
)

#: Every table this version adds, children first (tests drop them in this
#: order to rebuild an older database).
METERED_TABLES = (
    "metered_reconcile_cursor", "metered_incidents", "metered_requests", "metered_quotes",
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
        incident_id     TEXT PRIMARY KEY,
        dedupe_key      TEXT NOT NULL UNIQUE,
        kind            TEXT NOT NULL CHECK (kind IN
                        ('overrun', 'conflicting_evidence', 'additional_evidence',
                         'ambiguous_evidence')),
        account_id      TEXT NOT NULL,
        request_id      TEXT NOT NULL,
        service_id      TEXT NOT NULL,
        asset_code      TEXT NOT NULL REFERENCES assets(asset_code),
        dispatch_id     TEXT NOT NULL,
        evidence_ref    TEXT NOT NULL,
        max_amount      INTEGER NOT NULL
                        CHECK (typeof(max_amount) = 'integer' AND max_amount > 0),
        actual_cost     INTEGER CHECK (actual_cost IS NULL
                        OR (typeof(actual_cost) = 'integer' AND actual_cost >= 0)),
        charged_amount  INTEGER CHECK (charged_amount IS NULL
                        OR (typeof(charged_amount) = 'integer' AND charged_amount >= 0)),
        unfunded_amount INTEGER CHECK (unfunded_amount IS NULL
                        OR (typeof(unfunded_amount) = 'integer' AND unfunded_amount > 0)),
        detail          TEXT NOT NULL,
        state           TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'resolved')),
        created_at      TEXT NOT NULL,
        resolved_at     TEXT,
        resolved_by     TEXT,
        resolution      TEXT,
        FOREIGN KEY (account_id, request_id)
            REFERENCES metered_requests(account_id, request_id),
        CHECK (kind != 'overrun' OR (actual_cost IS NOT NULL AND charged_amount IS NOT NULL
               AND unfunded_amount IS NOT NULL AND actual_cost > max_amount
               AND charged_amount = max_amount)),
        CHECK ((state = 'resolved') = (resolved_at IS NOT NULL AND resolved_by IS NOT NULL
               AND resolution IS NOT NULL)),
        CHECK (state = 'resolved' OR (resolved_at IS NULL AND resolved_by IS NULL
               AND resolution IS NULL))
    )
    """,
    "CREATE INDEX ix_metered_incidents_gate ON metered_incidents(service_id, state)",
    "CREATE INDEX ix_metered_incidents_request ON metered_incidents(account_id, request_id)",
    """
    CREATE TRIGGER metered_incidents_append_only BEFORE UPDATE ON metered_incidents
    WHEN OLD.state != 'open' OR NEW.state != 'resolved'
      OR NEW.incident_id IS NOT OLD.incident_id OR NEW.dedupe_key IS NOT OLD.dedupe_key
      OR NEW.kind IS NOT OLD.kind OR NEW.account_id IS NOT OLD.account_id
      OR NEW.request_id IS NOT OLD.request_id OR NEW.service_id IS NOT OLD.service_id
      OR NEW.asset_code IS NOT OLD.asset_code OR NEW.dispatch_id IS NOT OLD.dispatch_id
      OR NEW.evidence_ref IS NOT OLD.evidence_ref OR NEW.max_amount IS NOT OLD.max_amount
      OR NEW.actual_cost IS NOT OLD.actual_cost
      OR NEW.charged_amount IS NOT OLD.charged_amount
      OR NEW.unfunded_amount IS NOT OLD.unfunded_amount
      OR NEW.detail IS NOT OLD.detail OR NEW.created_at IS NOT OLD.created_at
    BEGIN SELECT RAISE(ABORT, 'metered incidents only change from open to resolved'); END
    """,
    """
    CREATE TRIGGER metered_incidents_no_delete BEFORE DELETE ON metered_incidents
    BEGIN SELECT RAISE(ABORT, 'metered incidents cannot be deleted'); END
    """,
    """
    CREATE TABLE metered_reconcile_cursor (
        pass       TEXT PRIMARY KEY CHECK (pass IN ('drive', 'evidence')),
        created_at TEXT NOT NULL,
        account_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
)


# --------------------------------------------------------------------------
# Version 6: incidents persisted before settlement, content-bound evidence,
# outbox events
# --------------------------------------------------------------------------

#: Kinds whose evidence is one cost statement (statement_id, evidence_digest).
STATEMENT_INCIDENT_KINDS = frozenset({"overrun", "additional_evidence"})

_INCIDENTS_V6_TABLE = """
    CREATE TABLE metered_incidents_v6 (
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
"""

_INCIDENTS_V6_COLUMNS = (
    "incident_id", "dedupe_key", "kind", "account_id", "request_id", "service_id",
    "asset_code", "dispatch_id", "evidence_ref", "statement_id", "evidence_digest",
    "max_amount", "actual_cost", "proposed_charge", "charged_amount", "charge_operation_id",
    "unfunded_amount", "detail", "state", "created_at", "resolved_at", "resolved_by",
    "resolution",
)

INCIDENTS_V6_FINISH: tuple[str, ...] = (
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


def _legacy_statement(row: sqlite3.Row) -> tuple[str, str]:
    """(statement_id, evidence_digest) of a version-5 statement incident,
    recomputed from its stored detail. Fails closed."""
    try:
        statement = check_statement(json.loads(row["detail"]))
    except (TypeError, ValueError):
        raise SchemaError(
            f"metered incident {row['incident_id']}: evidence detail is unreadable"
        ) from None
    if statement["statement_id"] != row["evidence_ref"]:
        raise SchemaError(f"metered incident {row['incident_id']}: evidence does not match")
    return statement["statement_id"], evidence_digest(row["dispatch_id"], statement)


def migrate_incidents_v6(conn: sqlite3.Connection) -> None:
    """Rebuild `metered_incidents` in the version-6 layout, inside the
    caller's schema transaction (all or nothing with the version change).

    Every existing row is kept with its id, dedupe key, evidence, detail,
    state and resolution. Version 5 committed an overrun only together with
    its capture, so an existing overrun's proposed charge is its recorded
    charge and its committed charge is that capture. Statement evidence gets
    its content digest. Then each incident gets its outbox event(s), with
    its own creation (and resolution) time, for delivery to the Trusted Log.
    """
    if not conn.in_transaction:
        raise SchemaError("the incident migration must run inside the schema transaction")
    legacy = conn.execute(
        "SELECT * FROM metered_incidents ORDER BY created_at, incident_id"
    ).fetchall()
    conn.execute(_INCIDENTS_V6_TABLE)
    marks = ",".join("?" for _ in _INCIDENTS_V6_COLUMNS)
    for row in legacy:
        values = {k: row[k] for k in row.keys() if k in _INCIDENTS_V6_COLUMNS}
        values.update(statement_id=None, evidence_digest=None, proposed_charge=None,
                      charged_amount=None, charge_operation_id=None)
        if row["kind"] in STATEMENT_INCIDENT_KINDS:
            values["statement_id"], values["evidence_digest"] = _legacy_statement(row)
        if row["kind"] == "overrun":
            request = conn.execute(
                "SELECT capture_operation_id FROM metered_requests WHERE account_id = ? "
                "AND request_id = ? AND state = 'settled' AND overrun_incident_id = ?",
                (row["account_id"], row["request_id"], row["incident_id"]),
            ).fetchone()
            if request is None or request["capture_operation_id"] is None:
                raise SchemaError(
                    f"metered incident {row['incident_id']}: overrun without its capture"
                )
            values.update(proposed_charge=row["charged_amount"],
                          charged_amount=row["charged_amount"],
                          charge_operation_id=request["capture_operation_id"])
        conn.execute(
            f"INSERT INTO metered_incidents_v6 ({', '.join(_INCIDENTS_V6_COLUMNS)}) "
            f"VALUES ({marks})",
            tuple(values[k] for k in _INCIDENTS_V6_COLUMNS),
        )
    # Triggers first, so dropping the table can never be mistaken for a
    # deletion of incidents; its indexes go with it.
    conn.execute("DROP TRIGGER metered_incidents_append_only")
    conn.execute("DROP TRIGGER metered_incidents_no_delete")
    conn.execute("DROP TABLE metered_incidents")
    conn.execute("ALTER TABLE metered_incidents_v6 RENAME TO metered_incidents")
    for statement in INCIDENTS_V6_FINISH:
        conn.execute(statement)
    if conn.execute("SELECT COUNT(*) FROM metered_incidents").fetchone()[0] != len(legacy):
        raise SchemaError("metered incident migration lost rows")
    for incident in conn.execute(
        "SELECT * FROM metered_incidents ORDER BY created_at, incident_id"
    ).fetchall():
        enqueue_incident_opened(conn, incident)
        if incident["state"] == "resolved":
            enqueue_incident_resolved(conn, incident)
