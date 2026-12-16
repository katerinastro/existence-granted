"""Account & Authority: durable authorization of internal transfers (opt-in).

Auth stays authoritative for identity, permission and limits; Balance is the
only authority for funds. This module holds Auth's half of the transfer
protocol (see docs/balance-and-transactions.md, "Internal transfers"):

* `transfer_grant_limits`: the exact monetary limit of a `balance_transfer`
  grant, in integer subunits of ONE asset. Legacy USD ceilings
  (`grants.max_spend_usd`, REAL) are never read as monetary limits: a
  transfer grant must have none.
* `transfer_authorizations`: one row per (account_id, request_id), bound to
  the intent digest (common/transfer_intent.py). States:

      reserved --claim--> claimed --complete--> completed
          |                    (terminal for authority; completed only
          |                     records Balance's capture operation id)
          +--cancel--> cancelled
          +--claim refused--> denied

  `cancelled` may also be written directly, as a tombstone, for a request
  Auth has never seen, so a late reservation can never revive it.
  `denied` may also be written directly, when the initial reservation is
  refused (frozen, invalid credential, no supported grant with room). That
  refusal is the durable, final answer for exactly this intent: a later or
  concurrent `transfer_reserve` of the same intent returns it, so it can
  never become a reservation after Balance has released the request (which
  would leave an orphaned reservation counting against the grant). Such a
  row has no grant, consumes no invocation and counts against nothing.

The CLAIM is the authorization ordering point. It is single-use and
re-checks, in one write transaction: system not frozen, the reserving token
still valid and bound to a current, unblocked execution, the grant still
active and of a supported form. A freeze, revocation or expiry committed
before the claim denies it, durably. A claim already made is never undone:
once claimed, the transfer may (and must) complete. A claim is for one
intent only.

Rows are never deleted; identity columns never change; triggers allow only
the transitions above. Nothing here expires on a timer: an unresolved
reservation keeps counting against its grant until it is resolved.
"""

from __future__ import annotations

import sqlite3

TRANSFER_STATES = ("reserved", "claimed", "completed", "cancelled", "denied")
#: States whose amount counts against the grant's limit.
COMMITTED_STATES = ("reserved", "claimed", "completed")

TRANSFER_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS transfer_grant_limits (
        grant_id           TEXT PRIMARY KEY REFERENCES grants(grant_id),
        asset_code         TEXT NOT NULL,
        max_total_subunits INTEGER NOT NULL
                           CHECK (typeof(max_total_subunits) = 'integer'
                                  AND max_total_subunits > 0),
        created_at         TEXT NOT NULL
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS transfer_grant_limits_no_update
    BEFORE UPDATE ON transfer_grant_limits
    BEGIN SELECT RAISE(ABORT, 'transfer grant limits are immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS transfer_grant_limits_no_delete
    BEFORE DELETE ON transfer_grant_limits
    BEGIN SELECT RAISE(ABORT, 'transfer grant limits cannot be deleted'); END
    """,
    """
    CREATE TABLE IF NOT EXISTS transfer_authorizations (
        reservation_id   TEXT PRIMARY KEY,
        account_id       TEXT NOT NULL,
        request_id       TEXT NOT NULL,
        intent_digest    TEXT NOT NULL,
        execution_id     TEXT NOT NULL,
        payer_account_id TEXT NOT NULL,
        payee_account_id TEXT NOT NULL,
        asset_code       TEXT NOT NULL,
        amount           INTEGER NOT NULL
                         CHECK (typeof(amount) = 'integer' AND amount > 0),
        token_id         TEXT,
        grant_id         TEXT REFERENCES grants(grant_id),
        state            TEXT NOT NULL CHECK (state IN
                         ('reserved', 'claimed', 'completed', 'cancelled', 'denied')),
        reason           TEXT,
        operation_id     TEXT,
        created_at       TEXT NOT NULL,
        claimed_at       TEXT,
        closed_at        TEXT,
        UNIQUE (account_id, request_id),
        -- Only a tombstone has no reserving token; only a tombstone or a
        -- denial (possibly of the initial reservation) has no grant.
        CONSTRAINT transfer_auth_token_required
            CHECK (state = 'cancelled' OR token_id IS NOT NULL),
        CONSTRAINT transfer_auth_grant_required
            CHECK (state IN ('cancelled', 'denied') OR grant_id IS NOT NULL)
    )
    """,
    "CREATE INDEX IF NOT EXISTS ix_transfer_auth_grant ON transfer_authorizations(grant_id, state)",
    """
    CREATE TRIGGER IF NOT EXISTS transfer_auth_identity_immutable
    BEFORE UPDATE OF reservation_id, account_id, request_id, intent_digest, execution_id,
                     payer_account_id, payee_account_id, asset_code, amount, token_id,
                     grant_id, created_at
    ON transfer_authorizations
    BEGIN SELECT RAISE(ABORT, 'transfer authorization identity is immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS transfer_auth_transitions
    BEFORE UPDATE ON transfer_authorizations
    WHEN NOT (
        (OLD.state = 'reserved' AND NEW.state IN ('claimed', 'cancelled', 'denied'))
        OR (OLD.state = 'claimed' AND NEW.state = 'completed')
    )
    BEGIN SELECT RAISE(ABORT, 'invalid transfer authorization transition'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS transfer_auth_no_delete
    BEFORE DELETE ON transfer_authorizations
    BEGIN SELECT RAISE(ABORT, 'transfer authorizations cannot be deleted'); END
    """,
)

#: Present in the table definition since initial reservation denials are
#: recorded. A table without it was created by earlier code, whose CHECK
#: required a grant on every non-tombstone row.
_SCHEMA_MARKER = "transfer_auth_grant_required"
_GUARDS = (
    "transfer_auth_identity_immutable", "transfer_auth_transitions", "transfer_auth_no_delete",
)
_COLUMNS = (
    "reservation_id", "account_id", "request_id", "intent_digest", "execution_id",
    "payer_account_id", "payee_account_id", "asset_code", "amount", "token_id",
    "grant_id", "state", "reason", "operation_id", "created_at", "claimed_at", "closed_at",
)


def ensure_transfer_schema(conn: sqlite3.Connection) -> None:
    """Create the transfer tables, or bring an earlier table up to date.

    Must run inside an open write transaction. The only change from earlier
    code is a relaxed CHECK (a `denied` row may have no grant); SQLite
    cannot alter a CHECK, so the table is rebuilt: every row is copied
    unchanged, in order, and the guards are recreated. All or nothing: any
    failure rolls the whole rebuild back with the caller's transaction.
    """
    if not conn.in_transaction:
        raise RuntimeError("transfer schema changes need an open transaction")
    row = conn.execute(
        "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'transfer_authorizations'"
    ).fetchone()
    if row is None or _SCHEMA_MARKER in row[0]:
        for statement in TRANSFER_SCHEMA_STATEMENTS:
            conn.execute(statement)
        return

    before = conn.execute("SELECT COUNT(*) FROM transfer_authorizations").fetchone()[0]
    for guard in _GUARDS:
        conn.execute(f"DROP TRIGGER IF EXISTS {guard}")
    conn.execute("DROP INDEX IF EXISTS ix_transfer_auth_grant")
    conn.execute("ALTER TABLE transfer_authorizations RENAME TO transfer_authorizations_v1")
    for statement in TRANSFER_SCHEMA_STATEMENTS:
        conn.execute(statement)
    columns = ", ".join(_COLUMNS)
    conn.execute(
        f"INSERT INTO transfer_authorizations ({columns}) "
        f"SELECT {columns} FROM transfer_authorizations_v1 ORDER BY rowid"
    )
    after = conn.execute("SELECT COUNT(*) FROM transfer_authorizations").fetchone()[0]
    if after != before:
        raise RuntimeError("transfer authorization rebuild lost rows")
    conn.execute("DROP TABLE transfer_authorizations_v1")
