"""Account & Authority: durable authorization of fixed-price purchases (opt-in).

Auth decides identity, permission and invocation limits; Balance alone controls funds.
This module holds Auth's half of the purchase protocol (see
docs/balance-and-transactions.md, "Fixed-price purchases"). It is separate
from transfers in its authorization state: its own capability (`balance_purchase`),
grants, authorization table, request-id namespace and audit
event types. A transfer grant never authorizes a purchase and vice versa.

* `wallet_permissions` binds a grant to its account, capability, asset
  and applicable service. Balance alone controls the funds.
* `purchase_authorizations`: one row per (account_id, request_id), bound to
  the purchase intent digest (common/purchase_intent.py). States:

      reserved --claim--> claimed --complete--> completed  (charged)
          |                   \\--release--> released       (not charged)
          +--cancel--> cancelled
          +--claim refused--> denied

  `cancelled` may be written directly as a tombstone; `denied` may be
  written directly when the initial reservation is refused. Both are the
  final answer for that intent, as for transfers.

The CLAIM is the authorization ordering point, before any fulfillment may
begin: single-use, and it re-checks freeze, the reserving token and its
binding, and the grant. A claimed purchase is never denied afterwards. It
ends either `completed` (Balance captured the price after the service
durably confirmed fulfillment) or `released` (the service durably confirmed
it did not fulfill; Balance voided the hold). Unlike a transfer claim, which
always completes, a purchase claim has this second, defined release path.

A reservation consumes one invocation even if the operation is later
released. Balance records the charge and releases any unused funds.

Rows are never deleted; identity columns never change; triggers allow only
the transitions above. Nothing expires on a timer.
"""

from __future__ import annotations

import sqlite3

PURCHASE_AUTH_STATES = (
    "reserved", "claimed", "completed", "released", "cancelled", "denied",
)

PURCHASE_AUTH_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS purchase_authorizations (
        reservation_id         TEXT PRIMARY KEY,
        account_id             TEXT NOT NULL,
        request_id             TEXT NOT NULL,
        intent_digest          TEXT NOT NULL,
        execution_id           TEXT NOT NULL,
        payer_account_id       TEXT NOT NULL,
        service_id             TEXT NOT NULL,
        offer_id               TEXT NOT NULL,
        beneficiary_account_id TEXT NOT NULL,
        asset_code             TEXT NOT NULL,
        amount                 INTEGER NOT NULL
                               CHECK (typeof(amount) = 'integer' AND amount > 0),
        token_id               TEXT,
        grant_id               TEXT REFERENCES grants(grant_id),
        state                  TEXT NOT NULL CHECK (state IN
                               ('reserved', 'claimed', 'completed', 'released',
                                'cancelled', 'denied')),
        reason                 TEXT,
        operation_id           TEXT,
        created_at             TEXT NOT NULL,
        claimed_at             TEXT,
        closed_at              TEXT,
        UNIQUE (account_id, request_id),
        CONSTRAINT purchase_auth_token_required
            CHECK (state = 'cancelled' OR token_id IS NOT NULL),
        CONSTRAINT purchase_auth_grant_required
            CHECK (state IN ('cancelled', 'denied') OR grant_id IS NOT NULL),
        CONSTRAINT purchase_auth_completed_has_operation
            CHECK (state != 'completed' OR operation_id IS NOT NULL)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_purchase_auth_grant ON purchase_authorizations(grant_id, state)",
    """
    CREATE TRIGGER IF NOT EXISTS purchase_auth_identity_immutable
    BEFORE UPDATE OF reservation_id, account_id, request_id, intent_digest, execution_id,
                     payer_account_id, service_id, offer_id, beneficiary_account_id,
                     asset_code, amount, token_id, grant_id, created_at
    ON purchase_authorizations
    BEGIN SELECT RAISE(ABORT, 'purchase authorization identity is immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS purchase_auth_transitions
    BEFORE UPDATE ON purchase_authorizations
    WHEN NOT (
        (OLD.state = 'reserved' AND NEW.state IN ('claimed', 'cancelled', 'denied'))
        OR (OLD.state = 'claimed' AND NEW.state IN ('completed', 'released'))
    )
    BEGIN SELECT RAISE(ABORT, 'invalid purchase authorization transition'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS purchase_auth_no_delete
    BEFORE DELETE ON purchase_authorizations
    BEGIN SELECT RAISE(ABORT, 'purchase authorizations cannot be deleted'); END
    """,
)


def ensure_purchase_schema(conn: sqlite3.Connection) -> None:
    """Create the purchase tables if absent. Additive and idempotent; must
    run inside an open write transaction."""
    if not conn.in_transaction:
        raise RuntimeError("purchase schema changes need an open transaction")
    for statement in PURCHASE_AUTH_SCHEMA_STATEMENTS:
        conn.execute(statement)
