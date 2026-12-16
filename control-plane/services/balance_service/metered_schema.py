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
"""

from __future__ import annotations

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
