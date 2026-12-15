"""SQLite helpers.

Each control-plane service owns its database file exclusively; no database is
shared between two service uids. Cross-service reads go over the RPC sockets so
that access is mediated by a process that can apply policy, rather than by
filesystem permissions on a database file.
"""

from __future__ import annotations

import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path


def utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def connect(path: str | Path, *, mode: int = 0o600) -> sqlite3.Connection:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    existed = path.exists()

    conn = sqlite3.connect(str(path), isolation_level=None, timeout=30.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    conn.execute("PRAGMA foreign_keys=ON")
    conn.execute("PRAGMA busy_timeout=30000")

    if not existed:
        os.chmod(path, mode)
    return conn


def _rollback_if_open(conn: sqlite3.Connection) -> None:
    """Roll back if a transaction is still open.

    SQLite may already have rolled the transaction back by itself (disk full,
    I/O error, ...). A second ROLLBACK would then raise and hide the error
    that actually happened, so it is only issued when something is open. A
    failing ROLLBACK is not allowed to replace the original error either.
    """
    if conn.in_transaction:
        try:
            conn.execute("ROLLBACK")
        except sqlite3.Error:
            pass


@contextmanager
def transaction(conn: sqlite3.Connection, *, immediate: bool = True) -> Iterator[sqlite3.Connection]:
    """Explicit transaction.

    `immediate` takes the write lock up front. Budget reservation depends on
    this: a deferred transaction would let two concurrent readers both see
    sufficient budget before either writes.

    If COMMIT itself fails, the transaction is rolled back and the error is
    raised. Leaving it open would let a later statement on the same
    connection commit half of this one, and the caller would already have
    been told it failed.

    This also holds for BaseException (KeyboardInterrupt, SystemExit, ...)
    raised by the body or during COMMIT: otherwise the connection would be
    left inside the transaction, exposing uncommitted writes to later reads
    on it and refusing the next BEGIN. The original exception is always
    re-raised. If COMMIT already succeeded, no transaction is open and
    nothing is rolled back.
    """
    conn.execute("BEGIN IMMEDIATE" if immediate else "BEGIN")
    try:
        yield conn
    except BaseException:
        _rollback_if_open(conn)
        raise
    else:
        try:
            conn.execute("COMMIT")
        except BaseException:
            _rollback_if_open(conn)
            raise
