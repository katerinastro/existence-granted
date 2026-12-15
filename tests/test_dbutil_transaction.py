"""common.dbutil.transaction(): rollback on any exception, including
BaseException (KeyboardInterrupt, SystemExit). Synthetic table, temp file."""

from __future__ import annotations

import sqlite3

import pytest

from common.dbutil import connect, transaction


@pytest.fixture
def conn(tmp_path):
    c = connect(tmp_path / "t.db")
    c.execute("CREATE TABLE t (v INTEGER NOT NULL)")
    yield c
    c.close()


def rows(conn) -> list[int]:
    return [r[0] for r in conn.execute("SELECT v FROM t ORDER BY v")]


@pytest.mark.parametrize("exc", [ValueError, KeyboardInterrupt, SystemExit])
def test_failure_in_body_rolls_back_and_propagates(conn, exc):
    with pytest.raises(exc, match="synthetic"):
        with transaction(conn) as c:
            c.execute("INSERT INTO t VALUES (1)")
            raise exc("synthetic")
    assert not conn.in_transaction
    assert rows(conn) == []
    with transaction(conn) as c:  # usable again
        c.execute("INSERT INTO t VALUES (2)")
    assert rows(conn) == [2]


class CommitInterrupt:
    def __init__(self, real, exc, *, after_commit=False):
        self._real, self._exc, self._after = real, exc, after_commit

    def execute(self, sql, *params):
        if sql.strip().upper() == "COMMIT":
            if self._after:
                self._real.execute(sql, *params)
            raise self._exc("synthetic")
        return self._real.execute(sql, *params)

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit, sqlite3.OperationalError])
def test_failure_before_commit_rolls_back_and_propagates(conn, exc):
    with pytest.raises(exc, match="synthetic"):
        with transaction(CommitInterrupt(conn, exc)) as c:
            c.execute("INSERT INTO t VALUES (1)")
    assert not conn.in_transaction
    assert rows(conn) == []


@pytest.mark.parametrize("exc", [KeyboardInterrupt, ConnectionError])
def test_failure_after_commit_keeps_the_commit(conn, exc):
    with pytest.raises(exc, match="synthetic"):
        with transaction(CommitInterrupt(conn, exc, after_commit=True)) as c:
            c.execute("INSERT INTO t VALUES (1)")
    assert not conn.in_transaction
    assert rows(conn) == [1]
