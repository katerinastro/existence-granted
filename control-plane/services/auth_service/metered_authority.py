"""Account & Authority: durable authorization of metered activity (opt-in).

Auth decides identity, permission and limits; Balance alone controls funds.
This module holds Auth's half of the metered activity protocol (see
docs/balance-and-transactions.md, "Metered activity settlement"). It is
separate from transfers and purchases in every respect: its own capability
(`balance_metered`), grants, limit table, authorization table, request-id
namespace and audit event types. A transfer or purchase grant never
authorizes metered work, and a metered grant authorizes nothing else.

* `metered_grant_limits`: the exact lifetime monetary limit of a
  `balance_metered` grant, in integer subunits of ONE asset, for ONE
  service. Legacy USD ceilings are never read as monetary limits.
* `metered_authorizations`: one row per (account_id, request_id), bound to
  the metered intent digest (common/metered_intent.py). States:

      reserved --claim--> claimed --settle--> settled (charged_amount, 0..max)
          |
          +--cancel--> cancelled
          +--claim refused--> denied

  `cancelled` may be written directly as a tombstone; `denied` may be
  written directly when the initial reservation is refused. Both are the
  final answer for that intent.

The CLAIM is the authorization ordering point, before any dispatch: single
use, it re-checks freeze, the reserving token and its binding, and the
grant. A claimed activity is never denied afterwards: work may already be
running, and its verified cost must be reconciled without a fresh token.
It ends `settled` with the exact amount Balance charged (zero when nothing
was dispatched or the verified cost was zero).

Monetary limit: `reserved` and `claimed` count their full authorized
maximum; `settled` counts only the amount actually charged (the unused
remainder is released); `cancelled` and `denied` count nothing. A verified
cost above the maximum is never charged here: only the maximum is, and the
unfunded difference is a system-side incident in Balance, not authority.
Invocation limit: one invocation is consumed per reservation and never
returned, so it bounds authorized attempts, not charges.

Rows are never deleted; identity columns never change; triggers allow only
the transitions above. Nothing expires on a timer.
"""

from __future__ import annotations

import sqlite3

METERED_AUTH_STATES = ("reserved", "claimed", "settled", "cancelled", "denied")
#: States whose full maximum counts against the grant.
METERED_OPEN_STATES = ("reserved", "claimed")

METERED_AUTH_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS metered_grant_limits (
        grant_id           TEXT PRIMARY KEY REFERENCES grants(grant_id),
        asset_code         TEXT NOT NULL,
        service_id         TEXT NOT NULL,
        max_total_subunits INTEGER NOT NULL
                           CHECK (typeof(max_total_subunits) = 'integer'
                                  AND max_total_subunits > 0),
        created_at         TEXT NOT NULL
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_grant_limits_no_update
    BEFORE UPDATE ON metered_grant_limits
    BEGIN SELECT RAISE(ABORT, 'metered grant limits are immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_grant_limits_no_delete
    BEFORE DELETE ON metered_grant_limits
    BEGIN SELECT RAISE(ABORT, 'metered grant limits cannot be deleted'); END
    """,
    """
    CREATE TABLE IF NOT EXISTS metered_authorizations (
        reservation_id         TEXT PRIMARY KEY,
        account_id             TEXT NOT NULL,
        request_id             TEXT NOT NULL,
        intent_digest          TEXT NOT NULL,
        execution_id           TEXT NOT NULL,
        payer_account_id       TEXT NOT NULL,
        service_id             TEXT NOT NULL,
        quote_id               TEXT NOT NULL,
        beneficiary_account_id TEXT NOT NULL,
        asset_code             TEXT NOT NULL,
        max_amount             INTEGER NOT NULL
                               CHECK (typeof(max_amount) = 'integer' AND max_amount > 0),
        charged_amount         INTEGER
                               CHECK (charged_amount IS NULL
                                      OR (typeof(charged_amount) = 'integer'
                                          AND charged_amount >= 0
                                          AND charged_amount <= max_amount)),
        token_id               TEXT,
        grant_id               TEXT REFERENCES grants(grant_id),
        state                  TEXT NOT NULL CHECK (state IN
                               ('reserved', 'claimed', 'settled', 'cancelled', 'denied')),
        reason                 TEXT,
        operation_id           TEXT,
        created_at             TEXT NOT NULL,
        claimed_at             TEXT,
        closed_at              TEXT,
        UNIQUE (account_id, request_id),
        CONSTRAINT metered_auth_token_required
            CHECK (state = 'cancelled' OR token_id IS NOT NULL),
        CONSTRAINT metered_auth_grant_required
            CHECK (state IN ('cancelled', 'denied') OR grant_id IS NOT NULL),
        CONSTRAINT metered_auth_settled_has_evidence
            CHECK (state != 'settled'
                   OR (operation_id IS NOT NULL AND charged_amount IS NOT NULL)),
        CONSTRAINT metered_auth_charge_only_when_settled
            CHECK (state = 'settled' OR charged_amount IS NULL)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_metered_auth_grant ON metered_authorizations(grant_id, state)",
    """
    CREATE TRIGGER IF NOT EXISTS metered_auth_identity_immutable
    BEFORE UPDATE OF reservation_id, account_id, request_id, intent_digest, execution_id,
                     payer_account_id, service_id, quote_id, beneficiary_account_id,
                     asset_code, max_amount, token_id, grant_id, created_at
    ON metered_authorizations
    BEGIN SELECT RAISE(ABORT, 'metered authorization identity is immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_auth_transitions
    BEFORE UPDATE ON metered_authorizations
    WHEN NOT (
        (OLD.state = 'reserved' AND NEW.state IN ('claimed', 'cancelled', 'denied'))
        OR (OLD.state = 'claimed' AND NEW.state = 'settled')
    )
    BEGIN SELECT RAISE(ABORT, 'invalid metered authorization transition'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS metered_auth_no_delete
    BEFORE DELETE ON metered_authorizations
    BEGIN SELECT RAISE(ABORT, 'metered authorizations cannot be deleted'); END
    """,
)


def ensure_metered_schema(conn: sqlite3.Connection) -> None:
    """Create the metered tables if absent. Additive and idempotent; must
    run inside an open write transaction (all statements commit together)."""
    if not conn.in_transaction:
        raise RuntimeError("metered schema changes need an open transaction")
    for statement in METERED_AUTH_SCHEMA_STATEMENTS:
        conn.execute(statement)
