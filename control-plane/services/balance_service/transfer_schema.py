"""Schema of Balance's durable transfer requests (see transfers.py).

One row per (account_id, request_id): the immutable intent, the protocol
state, and links to the existing hold, capture and void operations, which
remain the only monetary evidence. Added by schema version 2; version 3
adds the reconciliation cursor (RECONCILE_SCHEMA_STATEMENTS).

States and the only allowed transitions:

    reserving --> reserved --> held --> claimed --> completed
        |   \\          |         |  \\
        |    \\         |         |   +--> denied     (claim refused; hold voided)
        |     +--> denied (reservation refused; no hold)
        +----------+----+---------+--> cancelling --> cancelled (hold voided)
                                             |    \\--> denied   (hold voided)
                                             +------> claimed  (already authorized)

`completed`, `cancelled` and `denied` are terminal. `auth_finalized` only
records that Auth was told about the capture; it can go from 0 to 1, never
back. Identity columns and set links never change; rows are never deleted.
"""

from __future__ import annotations

TRANSFER_STATES = (
    "reserving", "reserved", "held", "claimed", "completed",
    "cancelling", "cancelled", "denied",
)
TERMINAL_STATES = frozenset({"completed", "cancelled", "denied"})

TRANSFER_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE transfer_requests (
        account_id           TEXT NOT NULL,
        request_id           TEXT NOT NULL,
        intent_digest        TEXT NOT NULL,
        execution_id         TEXT NOT NULL,
        token_id             TEXT NOT NULL,
        payer_account_id     TEXT NOT NULL REFERENCES accounts(account_id),
        payee_account_id     TEXT NOT NULL REFERENCES accounts(account_id),
        asset_code           TEXT NOT NULL REFERENCES assets(asset_code),
        amount               INTEGER NOT NULL
                             CHECK (typeof(amount) = 'integer' AND amount > 0),
        state                TEXT NOT NULL CHECK (state IN
                             ('reserving', 'reserved', 'held', 'claimed', 'completed',
                              'cancelling', 'cancelled', 'denied')),
        reservation_id       TEXT,
        hold_id              TEXT REFERENCES holds(hold_id),
        capture_operation_id TEXT REFERENCES operations(operation_id),
        void_operation_id    TEXT REFERENCES operations(operation_id),
        reason               TEXT,
        auth_finalized       INTEGER NOT NULL DEFAULT 0 CHECK (auth_finalized IN (0, 1)),
        created_at           TEXT NOT NULL,
        updated_at           TEXT NOT NULL,
        PRIMARY KEY (account_id, request_id),
        CHECK (state != 'completed' OR capture_operation_id IS NOT NULL),
        CHECK (state NOT IN ('held', 'claimed', 'completed') OR hold_id IS NOT NULL),
        CHECK (state NOT IN ('reserving', 'reserved') OR hold_id IS NULL)
    )
    """,
    "CREATE INDEX ix_transfer_requests_state ON transfer_requests(state)",
    """
    CREATE TRIGGER transfer_requests_identity_immutable
    BEFORE UPDATE OF account_id, request_id, intent_digest, execution_id, token_id,
                     payer_account_id, payee_account_id, asset_code, amount, created_at
    ON transfer_requests
    BEGIN SELECT RAISE(ABORT, 'transfer intent is immutable'); END
    """,
    """
    CREATE TRIGGER transfer_requests_links_set_once BEFORE UPDATE ON transfer_requests
    WHEN (OLD.reservation_id IS NOT NULL AND NEW.reservation_id IS NOT OLD.reservation_id)
      OR (OLD.hold_id IS NOT NULL AND NEW.hold_id IS NOT OLD.hold_id)
      OR (OLD.capture_operation_id IS NOT NULL
          AND NEW.capture_operation_id IS NOT OLD.capture_operation_id)
      OR (OLD.void_operation_id IS NOT NULL
          AND NEW.void_operation_id IS NOT OLD.void_operation_id)
      OR (OLD.auth_finalized = 1 AND NEW.auth_finalized != 1)
    BEGIN SELECT RAISE(ABORT, 'transfer links are set once'); END
    """,
    """
    CREATE TRIGGER transfer_requests_transitions BEFORE UPDATE OF state ON transfer_requests
    WHEN NEW.state IS NOT OLD.state AND NOT (
        (OLD.state = 'reserving' AND NEW.state IN ('reserved', 'denied', 'cancelling'))
        OR (OLD.state = 'reserved' AND NEW.state IN ('held', 'cancelling'))
        OR (OLD.state = 'held' AND NEW.state IN ('claimed', 'denied', 'cancelling'))
        OR (OLD.state = 'claimed' AND NEW.state = 'completed')
        OR (OLD.state = 'cancelling' AND NEW.state IN ('cancelled', 'denied', 'claimed'))
    )
    BEGIN SELECT RAISE(ABORT, 'invalid transfer state transition'); END
    """,
    """
    CREATE TRIGGER transfer_requests_terminal BEFORE UPDATE ON transfer_requests
    WHEN OLD.state IN ('cancelled', 'denied')
      OR (OLD.state = 'completed' AND (NEW.state IS NOT OLD.state
          OR NEW.reason IS NOT OLD.reason OR NEW.hold_id IS NOT OLD.hold_id
          OR NEW.void_operation_id IS NOT OLD.void_operation_id))
    BEGIN SELECT RAISE(ABORT, 'transfer request is final'); END
    """,
    """
    CREATE TRIGGER transfer_requests_no_delete BEFORE DELETE ON transfer_requests
    BEGIN SELECT RAISE(ABORT, 'transfer requests cannot be deleted'); END
    """,
)

#: Schema version 3: where the last bounded reconciliation pass stopped.
#: One row at most. It holds the position and the last request rowid
#: admitted to this round, no amount or state, and decides
#: nothing about money: it only makes successive passes rotate through all
#: unresolved requests instead of re-reading the oldest ones (transfers.py,
#: `reconcile`).
RECONCILE_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE transfer_reconcile_cursor (
        singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
        created_at TEXT NOT NULL,
        account_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        round_end  INTEGER NOT NULL DEFAULT 0 CHECK (round_end >= 0)
    )
    """,
)
