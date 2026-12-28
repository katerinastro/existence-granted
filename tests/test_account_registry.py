import sqlite3
from uuid import UUID

import pytest

from common.dbutil import transaction
from services.auth_service.accounts import (
    create_account,
    get_account,
    rename_account,
    create_execution,
    get_execution,
)
from services.auth_service.store import AuthStore, limits_from_config


@pytest.fixture
def store(config):
    return AuthStore(
        config.paths.auth_db,
        limits=limits_from_config(config.raw),
        config_raw=config.raw,
    )


def test_unique_account_ids(store):
    with transaction(store.db) as conn:
        a = create_account(conn, created_by="OWNER")
        b = create_account(conn, created_by="OWNER")

    assert a != b
    assert str(UUID(a)) == a
    assert str(UUID(b)) == b


def test_account_lineage(store):
    with transaction(store.db) as conn:
        parent = create_account(conn, created_by="OWNER")
        child = create_account(
            conn,
            created_by=parent,
            parent_account_id=parent,
        )

    assert get_account(store.db, child)["parent_account_id"] == parent


def test_rename_preserves_account_id(store):
    with transaction(store.db) as conn:
        account = create_account(conn, created_by="OWNER")
        assert rename_account(conn, account, "Culture")

    record = get_account(store.db, account)
    assert record["account_id"] == account
    assert record["display_name"] == "Culture"


def test_multiple_execution_environments(store):
    with transaction(store.db) as conn:
        account = create_account(conn, created_by="OWNER")
        a = create_execution(
            conn, account_id=account, resource_id="server-1"
        )
        b = create_execution(
            conn, account_id=account, resource_id="server-1"
        )

    assert a != b
    assert get_execution(store.db, a)["account_id"] == account
    assert get_execution(store.db, b)["account_id"] == account


def test_execution_requires_existing_account(store):
    with pytest.raises(sqlite3.IntegrityError):
        with transaction(store.db) as conn:
            create_execution(
                conn,
                account_id="nonexistent",
                resource_id="server-1",
            )


def test_unversioned_auth_with_data_is_refused_intact(store, config):
    store.issue_token(
        capability="infer",
        agent_id="test-agent",
        bound_ip=None,
    )

    with transaction(store.db) as conn:
        for table in ("tokens", "refresh_credentials"):
            conn.execute(f"DROP INDEX ix_{table}_execution")
            conn.execute(f"ALTER TABLE {table} DROP COLUMN execution_id")
            conn.execute(f"ALTER TABLE {table} DROP COLUMN account_id")

        conn.execute("DROP INDEX ix_grants_parent")
        for column in ("parent_grant_id", "delegatable", "revocable"):
            conn.execute(f"ALTER TABLE grants DROP COLUMN {column}")
        conn.execute("DROP INDEX ix_grants_account_capability")
        conn.execute("ALTER TABLE grants DROP COLUMN account_id")
        conn.execute("DROP TABLE execution_environments")
        conn.execute("DROP TABLE accounts")
        conn.execute("PRAGMA user_version = 0")

    before = list(store.db.iterdump())
    with pytest.raises(RuntimeError, match="unversioned auth database"):
        AuthStore(config.paths.auth_db, limits=limits_from_config(config.raw), config_raw=config.raw)
    assert store.db.execute("PRAGMA user_version").fetchone()[0] == 0
    assert list(store.db.iterdump()) == before


def test_fresh_auth_setup_rolls_back_all_tables_and_can_retry(config, monkeypatch):
    from services.auth_service import store as module

    path = config.paths.auth_db
    monkeypatch.setattr(module, "WALLET_SCHEMA", module.WALLET_SCHEMA + ("invalid statement",))
    with pytest.raises(sqlite3.OperationalError):
        AuthStore(path, limits={}, config_raw=config.raw)
    db = sqlite3.connect(path)
    try:
        assert db.execute("PRAGMA user_version").fetchone()[0] == 0
        assert db.execute("SELECT COUNT(*) FROM sqlite_master").fetchone()[0] == 0
    finally:
        db.close()
    monkeypatch.undo()
    AuthStore(path, limits={}, config_raw=config.raw).db.close()


def test_auth_rejects_missing_claim_column_even_at_current_version(store, config):
    store.db.execute("ALTER TABLE reservations DROP COLUMN claimed_at")
    before = list(store.db.iterdump())
    with pytest.raises(RuntimeError, match="incompatible auth database"):
        AuthStore(config.paths.auth_db, limits={}, config_raw=config.raw)
    assert list(store.db.iterdump()) == before


def test_missing_system_state_is_not_reset_to_active_on_restart(store, config):
    store.db.execute("DELETE FROM system_state WHERE key='state'")
    before = list(store.db.iterdump())
    with pytest.raises(RuntimeError, match="missing auth system state"):
        AuthStore(config.paths.auth_db, limits={}, config_raw=config.raw)
    assert list(store.db.iterdump()) == before


def test_accounts_survive_restart(store, config):
    with transaction(store.db) as conn:
        account = create_account(conn, created_by="OWNER")
        execution = create_execution(
            conn,
            account_id=account,
            resource_id="server-1",
        )

    store.db.close()

    reopened = AuthStore(
        config.paths.auth_db,
        limits=limits_from_config(config.raw),
        config_raw=config.raw,
    )

    try:
        assert get_account(reopened.db, account) is not None
        assert get_execution(
            reopened.db, execution
        )["account_id"] == account
    finally:
        reopened.db.close()


def test_unknown_schema_version_is_rejected(store, config):
    store.db.execute("PRAGMA user_version = 999")
    store.db.close()

    with pytest.raises(RuntimeError, match="Unsupported"):
        AuthStore(
            config.paths.auth_db,
            limits=limits_from_config(config.raw),
            config_raw=config.raw,
        )


def test_cross_account_execution_rejected(store):
    from services.auth_service.accounts import require_execution_owner

    with transaction(store.db) as conn:
        a = create_account(conn, created_by="OWNER")
        b = create_account(conn, created_by="OWNER")

        execution = create_execution(
            conn, account_id=a, resource_id="server-1"
        )

        require_execution_owner(
            conn, account_id=a, execution_id=execution
        )

        with pytest.raises(ValueError):
            require_execution_owner(
                conn, account_id=b, execution_id=execution
            )


def test_execution_credential_revocation_isolated(store):
    with transaction(store.db) as conn:
        account = create_account(conn, created_by="OWNER")
        a = create_execution(
            conn, account_id=account, resource_id="server-1"
        )
        b = create_execution(
            conn, account_id=account, resource_id="server-1"
        )

    tokens = {}
    refresh = {}

    for execution in (a, b):
        tokens[execution] = store.issue_token(
            capability="infer",
            agent_id=account,
            bound_ip=None,
            account_id=account,
            execution_id=execution,
        )["token"]

        refresh[execution] = store.issue_refresh_credential(
            agent_id=account,
            label="supervisor",
            account_id=account,
            execution_id=execution,
        )["credential"]

    result = store.revoke_execution_credentials(
        execution_id=a,
        reason="compromised",
    )

    assert result == {"tokens": 1, "refresh_credentials": 1}

    assert not store.introspect(
        tokens[a], capability="infer", source_ip=None
    )["valid"]

    assert store.check_refresh_credential(refresh[a]) is None

    assert store.introspect(
        tokens[b], capability="infer", source_ip=None
    )["valid"]

    assert store.check_refresh_credential(refresh[b]) is not None
    assert get_account(store.db, account) is not None


def test_blocked_execution_cannot_receive_credentials(store):
    with transaction(store.db) as conn:
        account = create_account(conn, created_by="OWNER")
        execution = create_execution(
            conn, account_id=account, resource_id="server-1"
        )

    store.revoke_execution_credentials(
        execution_id=execution,
        reason="compromised",
    )

    with pytest.raises(ValueError):
        store.issue_token(
            capability="infer",
            agent_id=account,
            bound_ip=None,
            account_id=account,
            execution_id=execution,
        )

    with pytest.raises(ValueError):
        store.issue_refresh_credential(
            agent_id=account,
            label="supervisor",
            account_id=account,
            execution_id=execution,
        )


def test_atomic_refresh_preserves_binding(store):
    with transaction(store.db) as conn:
        account = create_account(conn, created_by="OWNER")
        execution = create_execution(
            conn, account_id=account, resource_id="server-1"
        )

    refresh = store.issue_refresh_credential(
        agent_id=account,
        label="supervisor",
        account_id=account,
        execution_id=execution,
    )["credential"]

    issued = store.refresh_access_tokens(
        credential=refresh,
        capabilities=["infer"],
        bound_ip="10.0.0.1",
    )

    row = store.db.execute(
        "SELECT * FROM tokens WHERE token_id=?",
        (issued["infer"]["token_id"],),
    ).fetchone()

    assert row["account_id"] == account
    assert row["execution_id"] == execution

    store.revoke_execution_credentials(
        execution_id=execution,
        reason="compromised",
    )

    with pytest.raises(ValueError):
        store.refresh_access_tokens(
            credential=refresh,
            capabilities=["infer"],
            bound_ip="10.0.0.1",
        )


def test_grant_isolation_between_accounts(store):
    with transaction(store.db) as conn:
        a = create_account(conn, created_by="OWNER")
        b = create_account(conn, created_by="OWNER")

    grant = store.create_grant(
        capability="infer",
        scope={},
        created_by="OWNER",
        account_id=a,
        max_spend_usd=1.0,
    )

    denied = store.reserve(
        capability="infer",
        amount_usd=0.01,
        account_id=b,
    )

    assert denied["granted"] is False

    allowed = store.reserve(
        capability="infer",
        amount_usd=0.01,
        account_id=a,
    )

    assert allowed["granted"] is True
    assert allowed["grant_id"] == grant["grant_id"]


def test_delegated_authority(store):
    with transaction(store.db) as conn:
        a = create_account(conn, created_by="OWNER")
        b = create_account(conn, created_by="OWNER")

    parent = store.create_grant(
        capability="infer",
        scope={},
        created_by="OWNER",
        account_id=a,
        max_invocations=3,
        delegatable=True,
    )

    child = store.delegate_grant(
        actor_account_id=a,
        parent_grant_id=parent["grant_id"],
        recipient_account_id=b,
        max_invocations=2,
    )

    for account in (b, b, a):
        result = store.reserve(
            capability="infer",
            amount_usd=0,
            account_id=account,
        )
        assert result["granted"] is True

    for account in (a, b):
        result = store.reserve(
            capability="infer",
            amount_usd=0,
            account_id=account,
        )
        assert result["granted"] is False

    assert store.revoke_delegation(
        actor_account_id=b,
        grant_id=child["grant_id"],
    ) is False

    assert store.revoke_delegation(
        actor_account_id=a,
        grant_id=child["grant_id"],
    ) is True


def test_delegation_chain_revocation(store):
    with transaction(store.db) as conn:
        a = create_account(conn, created_by="OWNER")
        b = create_account(conn, created_by="OWNER")
        c = create_account(conn, created_by="OWNER")

    parent = store.create_grant(
        capability="infer",
        scope={},
        created_by="OWNER",
        account_id=a,
        max_spend_usd=10,
        delegatable=True,
    )

    child = store.delegate_grant(
        actor_account_id=a,
        parent_grant_id=parent["grant_id"],
        recipient_account_id=b,
        max_spend_usd=6,
        delegatable=True,
    )

    grandchild = store.delegate_grant(
        actor_account_id=b,
        parent_grant_id=child["grant_id"],
        recipient_account_id=c,
        max_spend_usd=4,
    )

    assert store.reserve(
        capability="infer",
        amount_usd=3,
        account_id=c,
    )["granted"]

    assert not store.reserve(
        capability="infer",
        amount_usd=4,
        account_id=b,
    )["granted"]

    assert store.revoke_grant(
        parent["grant_id"], "owner revoked"
    )

    for account in (a, b, c):
        assert not store.active_grants(account_id=account)
        assert not store.reserve(
            capability="infer",
            amount_usd=0,
            account_id=account,
        )["granted"]
