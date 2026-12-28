"""Schema of fixed-price purchases in the Balance store (see purchases.py).

Added by Balance schema version 4, additively (no existing row changes).

* `purchase_offers`: the service-side offer configuration. Written only by
  an explicit setup caller (`CAP_SETUP`), never by a payer. An offer fixes
  the service, the asset, the exact price in subunits and the beneficiary
  wallet (a `system` wallet whose owner is that service). Offers are
  immutable; one can be retired once, which stops new purchases under it.
  A new price is a new offer id.
* `purchase_requests`: one row per (account_id, request_id): the immutable
  purchase intent, the protocol state, the fulfillment reference and links
  to the existing hold, capture and void operations, which remain the only
  monetary evidence.
* `purchase_reconcile_cursor`: where the last bounded reconciliation pass
  stopped (ordering key and round boundary, as for transfers).

States and the only allowed transitions:

    reserving --> reserved --> held --> claimed --> completed (captured)
        |   \\          |         |  \\        \\--> failed   (confirmed not
        |    \\         |         |   \\                       fulfilled; voided)
        |     \\        |         |    +--> denied (claim refused; voided)
        |      +--> denied (reservation refused; no hold)
        +----------+----+---------+--> cancelling --> cancelled (voided)
                                            |    \\--> denied
                                            +------> claimed (already authorized)

`completed`, `failed`, `cancelled` and `denied` are terminal. After
`completed` or `failed`, only `auth_finalized` may still change (0 -> 1:
Auth was told about the capture or the release).
"""

from __future__ import annotations

PURCHASE_STATES = (
    "reserving", "reserved", "held", "claimed", "completed", "failed",
    "cancelling", "cancelled", "denied",
)
PURCHASE_TERMINAL_STATES = frozenset({"completed", "failed", "cancelled", "denied"})

PURCHASE_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE purchase_offers (
        offer_id               TEXT PRIMARY KEY,
        service_id             TEXT NOT NULL,
        asset_code             TEXT NOT NULL REFERENCES assets(asset_code),
        price                  INTEGER NOT NULL
                               CHECK (typeof(price) = 'integer' AND price > 0),
        beneficiary_account_id TEXT NOT NULL REFERENCES accounts(account_id),
        created_at             TEXT NOT NULL,
        created_by             TEXT NOT NULL,
        retired_at             TEXT
    )
    """,
    """
    CREATE TRIGGER purchase_offers_immutable
    BEFORE UPDATE ON purchase_offers
    WHEN NEW.offer_id IS NOT OLD.offer_id OR NEW.service_id IS NOT OLD.service_id
      OR NEW.asset_code IS NOT OLD.asset_code OR NEW.price IS NOT OLD.price
      OR NEW.beneficiary_account_id IS NOT OLD.beneficiary_account_id
      OR NEW.created_at IS NOT OLD.created_at OR NEW.created_by IS NOT OLD.created_by
      OR OLD.retired_at IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'purchase offers are immutable'); END
    """,
    """
    CREATE TRIGGER purchase_offers_no_delete BEFORE DELETE ON purchase_offers
    BEGIN SELECT RAISE(ABORT, 'purchase offers cannot be deleted'); END
    """,
    """
    CREATE TABLE purchase_requests (
        account_id             TEXT NOT NULL,
        request_id             TEXT NOT NULL,
        intent_digest          TEXT NOT NULL,
        execution_id           TEXT NOT NULL,
        token_id               TEXT NOT NULL,
        payer_account_id       TEXT NOT NULL REFERENCES accounts(account_id),
        service_id             TEXT NOT NULL,
        offer_id               TEXT NOT NULL REFERENCES purchase_offers(offer_id),
        request_ref            TEXT NOT NULL,
        asset_code             TEXT NOT NULL REFERENCES assets(asset_code),
        amount                 INTEGER NOT NULL
                               CHECK (typeof(amount) = 'integer' AND amount > 0),
        beneficiary_account_id TEXT NOT NULL REFERENCES accounts(account_id),
        fulfillment_id         TEXT NOT NULL UNIQUE,
        state                  TEXT NOT NULL CHECK (state IN
                               ('reserving', 'reserved', 'held', 'claimed', 'completed',
                                'failed', 'cancelling', 'cancelled', 'denied')),
        reservation_id         TEXT,
        hold_id                TEXT REFERENCES holds(hold_id),
        capture_operation_id   TEXT REFERENCES operations(operation_id),
        void_operation_id      TEXT REFERENCES operations(operation_id),
        result_ref             TEXT,
        reason                 TEXT,
        auth_finalized         INTEGER NOT NULL DEFAULT 0 CHECK (auth_finalized IN (0, 1)),
        created_at             TEXT NOT NULL,
        updated_at             TEXT NOT NULL,
        PRIMARY KEY (account_id, request_id),
        CHECK (state != 'completed'
               OR (capture_operation_id IS NOT NULL AND result_ref IS NOT NULL)),
        CHECK (state != 'failed' OR void_operation_id IS NOT NULL),
        CHECK (state NOT IN ('held', 'claimed', 'completed', 'failed') OR hold_id IS NOT NULL),
        CHECK (state NOT IN ('reserving', 'reserved') OR hold_id IS NULL),
        CHECK (result_ref IS NULL OR state = 'completed'),
        CHECK (capture_operation_id IS NULL OR void_operation_id IS NULL)
    )
    """,
    "CREATE INDEX ix_purchase_requests_state ON purchase_requests(state)",
    """
    CREATE TRIGGER purchase_requests_identity_immutable
    BEFORE UPDATE OF account_id, request_id, intent_digest, execution_id, token_id,
                     payer_account_id, service_id, offer_id, request_ref, asset_code,
                     amount, beneficiary_account_id, fulfillment_id, created_at
    ON purchase_requests
    BEGIN SELECT RAISE(ABORT, 'purchase intent is immutable'); END
    """,
    """
    CREATE TRIGGER purchase_requests_links_set_once BEFORE UPDATE ON purchase_requests
    WHEN (OLD.reservation_id IS NOT NULL AND NEW.reservation_id IS NOT OLD.reservation_id)
      OR (OLD.hold_id IS NOT NULL AND NEW.hold_id IS NOT OLD.hold_id)
      OR (OLD.capture_operation_id IS NOT NULL
          AND NEW.capture_operation_id IS NOT OLD.capture_operation_id)
      OR (OLD.void_operation_id IS NOT NULL
          AND NEW.void_operation_id IS NOT OLD.void_operation_id)
      OR (OLD.result_ref IS NOT NULL AND NEW.result_ref IS NOT OLD.result_ref)
      OR (OLD.auth_finalized = 1 AND NEW.auth_finalized != 1)
    BEGIN SELECT RAISE(ABORT, 'purchase links are set once'); END
    """,
    """
    CREATE TRIGGER purchase_requests_transitions BEFORE UPDATE OF state ON purchase_requests
    WHEN NEW.state IS NOT OLD.state AND NOT (
        (OLD.state = 'reserving' AND NEW.state IN ('reserved', 'denied', 'cancelling'))
        OR (OLD.state = 'reserved' AND NEW.state IN ('held', 'cancelling'))
        OR (OLD.state = 'held' AND NEW.state IN ('claimed', 'denied', 'cancelling'))
        OR (OLD.state = 'claimed' AND NEW.state IN ('completed', 'failed'))
        OR (OLD.state = 'cancelling' AND NEW.state IN ('cancelled', 'denied', 'claimed'))
    )
    BEGIN SELECT RAISE(ABORT, 'invalid purchase state transition'); END
    """,
    """
    CREATE TRIGGER purchase_requests_terminal BEFORE UPDATE ON purchase_requests
    WHEN OLD.state IN ('cancelled', 'denied')
      OR (OLD.state IN ('completed', 'failed') AND (NEW.state IS NOT OLD.state
          OR NEW.reason IS NOT OLD.reason OR NEW.hold_id IS NOT OLD.hold_id
          OR NEW.result_ref IS NOT OLD.result_ref
          OR NEW.capture_operation_id IS NOT OLD.capture_operation_id
          OR NEW.void_operation_id IS NOT OLD.void_operation_id))
    BEGIN SELECT RAISE(ABORT, 'purchase request is final'); END
    """,
    """
    CREATE TRIGGER purchase_requests_no_delete BEFORE DELETE ON purchase_requests
    BEGIN SELECT RAISE(ABORT, 'purchase requests cannot be deleted'); END
    """,
    """
    CREATE TABLE purchase_reconcile_cursor (
        singleton  INTEGER PRIMARY KEY CHECK (singleton = 1),
        created_at TEXT NOT NULL,
        account_id TEXT NOT NULL,
        request_id TEXT NOT NULL,
        updated_at TEXT NOT NULL,
        round_end  INTEGER NOT NULL DEFAULT 0 CHECK (round_end >= 0)
    )
    """,
)
