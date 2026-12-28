"""Account registry and execution environment records."""

from __future__ import annotations

import sqlite3
from uuid import uuid4

from common.dbutil import utc_now


SCHEMA_STATEMENTS = (
    """
    CREATE TABLE IF NOT EXISTS accounts (
        account_id TEXT PRIMARY KEY,
        display_name TEXT,
        created_at TEXT NOT NULL,
        created_by TEXT NOT NULL,
        parent_account_id TEXT REFERENCES accounts(account_id)
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS execution_environments (
        execution_id TEXT PRIMARY KEY,
        account_id TEXT NOT NULL REFERENCES accounts(account_id),
        resource_id TEXT NOT NULL,
        created_at TEXT NOT NULL,
        status TEXT NOT NULL,
        last_seen_at TEXT,
        credentials_blocked INTEGER NOT NULL DEFAULT 0 CHECK (credentials_blocked IN (0, 1))
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS ix_executions_account
    ON execution_environments(account_id)
    """,
)


def create_account(
    conn: sqlite3.Connection,
    *,
    created_by: str,
    display_name: str | None = None,
    parent_account_id: str | None = None,
) -> str:
    account_id = str(uuid4())

    conn.execute(
        """
        INSERT INTO accounts (
            account_id, display_name, created_at,
            created_by, parent_account_id
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (
            account_id, display_name, utc_now(),
            created_by, parent_account_id,
        ),
    )

    return account_id


def get_account(
    conn: sqlite3.Connection,
    account_id: str,
) -> dict | None:
    row = conn.execute(
        "SELECT * FROM accounts WHERE account_id = ?",
        (account_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def rename_account(
    conn: sqlite3.Connection,
    account_id: str,
    display_name: str,
) -> bool:
    return conn.execute(
        "UPDATE accounts SET display_name = ? WHERE account_id = ?",
        (display_name, account_id),
    ).rowcount == 1


def create_execution(
    conn: sqlite3.Connection,
    *,
    account_id: str,
    resource_id: str,
) -> str:
    execution_id = str(uuid4())

    conn.execute(
        """
        INSERT INTO execution_environments (
            execution_id, account_id, resource_id,
            created_at, status
        ) VALUES (?, ?, ?, ?, ?)
        """,
        (
            execution_id, account_id, resource_id,
            utc_now(), "PENDING",
        ),
    )

    return execution_id


def get_execution(
    conn: sqlite3.Connection,
    execution_id: str,
) -> dict | None:
    row = conn.execute(
        "SELECT * FROM execution_environments WHERE execution_id = ?",
        (execution_id,),
    ).fetchone()
    return dict(row) if row is not None else None


def require_execution_owner(
    conn: sqlite3.Connection,
    *,
    account_id: str,
    execution_id: str,
) -> None:
    row = conn.execute(
        """
        SELECT 1 FROM execution_environments
        WHERE execution_id = ? AND account_id = ?
        AND credentials_blocked = 0
        """,
        (execution_id, account_id),
    ).fetchone()

    if row is None:
        raise ValueError("Invalid account-execution association")


def validate_credential_binding(
    conn: sqlite3.Connection,
    *,
    account_id: str | None,
    execution_id: str | None,
) -> None:
    if account_id is None or execution_id is None:
        raise ValueError(
            "Both account_id and execution_id are required"
        )

    require_execution_owner(
        conn,
        account_id=account_id,
        execution_id=execution_id,
    )
