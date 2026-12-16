"""Authority store (cp-auth).

The single place that knows what the agent is allowed to do right now: capability
tokens, grants, freeze state, and every budget and rate meter. It holds no
outward credential — the Anthropic key lives in the inference proxy, the search
key in the research proxy — so compromising this store lets an attacker *grant*
authority but not *exercise* it, and compromising a proxy steals one key but
cannot widen what that key is permitted to spend.

Callers are distinguished by unix peer uid (see `common/sockrpc.py`). Owner
verbs are reachable only from the dashboard's uid; service verbs only from the
proxies'. Nothing in a message body can change which set a caller falls into.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import secrets
import sqlite3
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from common.config import (
    BALANCE_METERED_CAPABILITY,
    BALANCE_PURCHASE_CAPABILITY,
    BALANCE_TRANSFER_CAPABILITY,
)
from common.dbutil import connect, transaction, utc_now
from common.metered_intent import metered_digest, normalize_metered_intent
from common.purchase_intent import (
    SERVICE_ID_RE,
    normalize_purchase_intent,
    purchase_digest,
)
from common.transfer_intent import ASSET_RE, intent_digest, normalize_intent
from .accounts import SCHEMA_STATEMENTS, validate_credential_binding
from .metered_authority import METERED_OPEN_STATES, ensure_metered_schema
from .purchase_authority import PURCHASE_COMMITTED_STATES, ensure_purchase_schema
from .transfer_authority import COMMITTED_STATES, ensure_transfer_schema
from .authority_inputs import (
    InvalidAuthorityInput,
    check_amount,
    check_count,
    expiry_after_days,
)
from .outbox import (
    AUDIT_GAP_SCHEMA_STATEMENTS,
    OUTBOX_SCHEMA_STATEMENTS,
    AuditHook,
    restrictive_audit,
)
from contextlib import nullcontext

log = logging.getLogger(__name__)


class SystemFrozen(ValueError):
    """Refused because the system is frozen, checked under the write lock."""

TOKEN_PREFIXES = {
    "infer": "cpinf",
    "fetch": "cpfch",
    "cap": "cpcap",
    "pkg": "cppkg",
    "git": "cpgit",
}
REFRESH_PREFIX = "cprfr"

#: Token capabilities that exist only when the service explicitly enables
#: them (AuthService passes `optional_capabilities` to issue_token). They are
#: not in TOKEN_PREFIXES, so refresh_access_tokens can never mint them: no
#: automatic credential delivery includes them. Each must be bound to an
#: account and an execution. "balance_read" = common.config.BALANCE_READ_CAPABILITY.
OPTIONAL_TOKEN_PREFIXES = {
    "balance_read": "cpbrd",
    # common.config.BALANCE_TRANSFER_CAPABILITY; never valid for reads.
    "balance_transfer": "cpbtx",
    # common.config.BALANCE_PURCHASE_CAPABILITY; never valid for reads or
    # transfers.
    "balance_purchase": "cpbpu",
    # common.config.BALANCE_METERED_CAPABILITY; valid for nothing else.
    "balance_metered": "cpbmt",
}

#: Largest exact monetary transfer limit, in subunits (SQLite INTEGER).
TRANSFER_LIMIT_MAX = 2**63 - 1

STATE_ACTIVE = "ACTIVE"
STATE_THROTTLED = "THROTTLED"
STATE_FROZEN = "FROZEN"

#: An open reservation older than this is assumed abandoned (proxy crashed
#: mid-request) and stops counting against the budget. Must exceed the longest
#: plausible inference request, or a slow-but-live request can be double-spent.
RESERVATION_TTL_SECONDS = 900

#: Capabilities the agent holds by default, governed by the config ceiling alone.
#: Everything else REQUIRES an active grant — a capability with no grant and no
#: entry here is denied outright, which is what makes the grant the thing that
#: confers authority rather than a record that authority was discussed.
STANDING_CAPABILITIES = frozenset({"infer", "fetch", "cap", "pkg", "git"})

#: Capabilities whose grants carry an exact subunit limit in their own table
#: (transfer_grant_limits, purchase_grant_limits, metered_grant_limits) and
#: are used only by their own protocol (transfer_reserve, purchase_reserve,
#: metered_reserve). The legacy USD budget path (`reserve`, `_select_grant`)
#: never reads, counts against or consumes them: a USD ceiling is not a
#: monetary limit for these, and that path is no authority for them.
EXACT_LIMIT_CAPABILITIES = frozenset({
    BALANCE_TRANSFER_CAPABILITY, BALANCE_PURCHASE_CAPABILITY, BALANCE_METERED_CAPABILITY,
})

_TRANSFER_REASON_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
#: Balance operation ids (`op_` + hex) and any other Balance identifier.
_TRANSFER_OPERATION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")

_WINDOW_RE = re.compile(r"^(\d+)([smhd])$")
_WINDOW_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}

SCHEMA = """
CREATE TABLE IF NOT EXISTS tokens (
    token_id    TEXT PRIMARY KEY,
    token_hash  TEXT NOT NULL UNIQUE,
    agent_id    TEXT NOT NULL,
    capability  TEXT NOT NULL,
    bound_ip    TEXT,
    issued_at   TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    revoked_at  TEXT,
    revoked_reason TEXT
);
CREATE INDEX IF NOT EXISTS ix_tokens_cap ON tokens(capability, revoked_at);

CREATE TABLE IF NOT EXISTS refresh_credentials (
    cred_id    TEXT PRIMARY KEY,
    cred_hash  TEXT NOT NULL UNIQUE,
    agent_id   TEXT NOT NULL,
    label      TEXT,
    issued_at  TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked_at TEXT,
    revoked_reason TEXT
);

CREATE TABLE IF NOT EXISTS grants (
    grant_id        TEXT PRIMARY KEY,
    capability      TEXT NOT NULL,
    experiment_id   TEXT,
    request_id      INTEGER,
    scope           TEXT NOT NULL DEFAULT '{}',
    max_spend_usd   REAL,
    max_invocations INTEGER,
    invocations_used INTEGER NOT NULL DEFAULT 0,
    created_at      TEXT NOT NULL,
    expires_at      TEXT,
    revoked_at      TEXT,
    created_by      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_grants_cap ON grants(capability, revoked_at);

-- Generic metered usage. One row per settled consumption event. Windows are
-- computed by summing over a time range, so adding a 7d or lifetime horizon
-- later needs no schema change and no backfill.
CREATE TABLE IF NOT EXISTS usage_events (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    capability TEXT NOT NULL,
    meter      TEXT NOT NULL,
    amount     REAL NOT NULL,
    ts         TEXT NOT NULL,
    detail     TEXT,
    -- Which grant this spend is charged against. NULL for standing
    -- capabilities, which are governed by the config ceiling alone.
    grant_id   TEXT
);
CREATE INDEX IF NOT EXISTS ix_usage_grant ON usage_events(grant_id, meter);
CREATE INDEX IF NOT EXISTS ix_usage ON usage_events(capability, meter, ts);

-- Open reservations are counted as spent. This is what closes the
-- check-then-use race: N concurrent requests cannot each observe the same
-- remaining budget, because each one's reservation is committed before the
-- next one reads.
CREATE TABLE IF NOT EXISTS reservations (
    reservation_id TEXT PRIMARY KEY,
    capability     TEXT NOT NULL,
    amount_usd     REAL NOT NULL,
    settled_usd    REAL,
    state          TEXT NOT NULL,
    detail         TEXT,
    created_at     TEXT NOT NULL,
    settled_at     TEXT,
    grant_id       TEXT
);
CREATE INDEX IF NOT EXISTS ix_res_open ON reservations(capability, state, created_at);

-- OWNER assertions that a specific commit was reviewed and is safe to restore
-- to. Deliberately NOT inferred from the git remote: after a compromise the
-- most recent commits are the suspect ones, so "restore latest" restores the
-- attack. Recovery targets the last marked commit.
CREATE TABLE IF NOT EXISTS trusted_commits (
    sha        TEXT PRIMARY KEY,
    ref        TEXT NOT NULL,
    marked_at  TEXT NOT NULL,
    marked_by  TEXT NOT NULL,
    note       TEXT,
    revoked_at TEXT
);
CREATE INDEX IF NOT EXISTS ix_trusted_marked ON trusted_commits(marked_at DESC);

CREATE TABLE IF NOT EXISTS system_state (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    reason     TEXT
);
"""


def parse_window(window: str) -> int | None:
    """Return the window length in seconds, or None for 'total' (unbounded)."""
    if window == "total":
        return None
    match = _WINDOW_RE.match(window)
    if not match:
        raise ValueError(f"bad window spec: {window!r}")
    return int(match.group(1)) * _WINDOW_UNITS[match.group(2)]


def _hash_secret(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Limits:
    """Caps for one capability, loaded from protected config.

    `budgets` and `rates` are lists of (window, cap) so several horizons can
    apply at once — the intended shape for Phase 2's per-action / 24h / 7d /
    30d / lifetime money limits, exercised in Phase 1 on inference spend.
    """

    budgets: tuple[tuple[str, float], ...] = ()
    rates: dict[str, tuple[tuple[str, float], ...]] | None = None
    max_concurrent: int | None = None

    def rate_specs(self, meter: str) -> tuple[tuple[str, float], ...]:
        return (self.rates or {}).get(meter, ())


def _config_limit(section: dict[str, Any], key: str, default: float, *, where: str) -> float:
    """A configured ceiling: finite, non-negative, not a bool.

    Previously `float(...)`: a YAML `.nan` ceiling compared false with every
    total and so allowed unlimited use, and `true` became 1.0. A bad ceiling
    now stops startup instead.
    """
    try:
        return check_amount(section.get(key, default), name=f"{where}.{key}")
    except InvalidAuthorityInput as exc:
        raise ValueError(f"invalid configured limit: {exc}") from None


def limits_from_config(raw: dict[str, Any]) -> dict[str, Limits]:
    """Build the capability limit table from control_plane.yaml.

    These are ceilings. The agent cannot raise them by any action; lowering them is
    a config edit plus a service restart. An invalid value raises ValueError.
    """
    inference = raw.get("inference") or {}
    research = raw.get("research") or {}
    capability = raw.get("capability") or {}
    package = raw.get("package") or {}
    git = raw.get("git") or {}

    def inf(key, default):
        return _config_limit(inference, key, default, where="inference")

    def res(key, default):
        return _config_limit(research, key, default, where="research")

    def pkg(key, default):
        return _config_limit(package, key, default, where="package")

    try:
        max_concurrent = check_count(
            inference.get("max_concurrent", 4), name="inference.max_concurrent",
        )
    except InvalidAuthorityInput as exc:
        raise ValueError(f"invalid configured limit: {exc}") from None

    return {
        "infer": Limits(
            budgets=(
                ("24h", inf("daily_usd", 40.0)),
                ("total", inf("total_usd", 600.0)),
            ),
            rates={"requests": (("60s", inf("requests_per_minute", 30)),)},
            max_concurrent=max_concurrent,
        ),
        "fetch": Limits(
            rates={
                "fetches": (
                    ("1h", res("fetches_per_hour", 60)),
                    ("24h", res("fetches_per_day", 500)),
                ),
                "novel_domains": (
                    ("1h", res("novel_domains_per_hour", 20)),
                ),
                "searches": (("24h", res("searches_per_day", 100)),),
            },
        ),
        "cap": Limits(
            rates={
                "requests": (
                    ("24h", _config_limit(
                        capability, "requests_per_day", 5, where="capability",
                    )),
                ),
            },
        ),
        "pkg": Limits(
            rates={
                "requests": (
                    ("1h", pkg("requests_per_hour", 200)),
                    ("24h", pkg("requests_per_day", 800)),
                ),
                "novel_packages": (
                    ("1h", pkg("novel_packages_per_hour", 30)),
                ),
                "artifacts": (("1h", pkg("artifacts_per_hour", 200)),),
            },
        ),
        "git": Limits(rates={"ops": (
            ("1h", _config_limit(git, "ops_per_hour", 120, where="git")),
        )}),
    }


class AuthStore:
    def __init__(self, db_path, *, limits: dict[str, Limits], config_raw: dict[str, Any]) -> None:
        self.db = connect(db_path)
        self.db.executescript(SCHEMA)
        with transaction(self.db) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]

            if version not in (0, 1, 2, 3, 4, 5, 6, 7):
                raise RuntimeError(
                    f"Unsupported auth database schema version: {version}"
                )

            if version == 0:
                for statement in SCHEMA_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version = 1")

            if version < 2:
                for table in ("tokens", "refresh_credentials"):
                    conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN "
                        "account_id TEXT REFERENCES accounts(account_id)"
                    )
                    conn.execute(
                        f"ALTER TABLE {table} ADD COLUMN "
                        "execution_id TEXT REFERENCES execution_environments(execution_id)"
                    )
                    conn.execute(
                        f"CREATE INDEX ix_{table}_execution "
                        f"ON {table}(execution_id)"
                    )

                conn.execute("PRAGMA user_version = 2")

            if version < 3:
                conn.execute(
                    "ALTER TABLE execution_environments "
                    "ADD COLUMN credentials_blocked INTEGER "
                    "NOT NULL DEFAULT 0 "
                    "CHECK (credentials_blocked IN (0, 1))"
                )
                conn.execute("PRAGMA user_version = 3")

            if version < 4:
                conn.execute(
                    "ALTER TABLE grants ADD COLUMN "
                    "account_id TEXT REFERENCES accounts(account_id)"
                )
                conn.execute(
                    "CREATE INDEX ix_grants_account_capability "
                    "ON grants(account_id, capability)"
                )
                conn.execute("PRAGMA user_version = 4")

            if version < 5:
                conn.execute(
                    "ALTER TABLE grants ADD COLUMN "
                    "parent_grant_id TEXT REFERENCES grants(grant_id)"
                )
                conn.execute(
                    "ALTER TABLE grants ADD COLUMN "
                    "delegatable INTEGER NOT NULL DEFAULT 0 "
                    "CHECK (delegatable IN (0, 1))"
                )
                conn.execute(
                    "ALTER TABLE grants ADD COLUMN "
                    "revocable INTEGER NOT NULL DEFAULT 1 "
                    "CHECK (revocable IN (0, 1))"
                )
                conn.execute(
                    "CREATE INDEX ix_grants_parent "
                    "ON grants(parent_grant_id)"
                )
                conn.execute("PRAGMA user_version = 5")

            if version < 6:
                # Transactional outbox for audit events. Bumping the version
                # also makes older code, which would mutate without writing
                # events, refuse to open this database.
                for statement in OUTBOX_SCHEMA_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version = 6")

            if version < 7:
                # Evidence of restrictive changes committed without their
                # audit event. Bumping the version makes older code, which
                # knows nothing of gaps, refuse to open this database.
                for statement in AUDIT_GAP_SCHEMA_STATEMENTS:
                    conn.execute(statement)
                conn.execute("PRAGMA user_version = 7")

        with transaction(self.db) as conn:
            # Internal transfer authorization (opt-in; transfer_authority.py).
            # Additive and idempotent, so the schema version is unchanged:
            # the tables stay empty unless transfers are enabled, and code
            # without transfer verbs can neither create nor claim a row. A
            # table from before durable reservation denials is rebuilt in
            # place, rows unchanged (ensure_transfer_schema).
            ensure_transfer_schema(conn)
            # Fixed-price purchase authorization (opt-in;
            # purchase_authority.py). Additive and idempotent, like the
            # transfer tables; the schema version is unchanged.
            ensure_purchase_schema(conn)
            # Metered activity authorization (opt-in; metered_authority.py).
            # Additive and idempotent, like the purchase tables; the schema
            # version is unchanged.
            ensure_metered_schema(conn)

        with transaction(self.db) as conn:
            columns = {
                row["name"]
                for row in conn.execute("PRAGMA table_info(reservations)")
            }
            if "claimed_at" not in columns:
                conn.execute(
                    "ALTER TABLE reservations ADD COLUMN claimed_at TEXT"
                )
        self.limits = limits
        self.raw = config_raw
        auth_cfg = config_raw.get("auth") or {}
        self.token_ttl = int(auth_cfg.get("token_ttl_seconds", 3600))
        self.refresh_ttl_days = int(auth_cfg.get("refresh_ttl_days", 30))
        self.throttle_seconds = int(auth_cfg.get("throttle_duration_seconds", 900))
        #: Restrictive changes since start whose audit event AND gap record
        #: both failed to write. Counted when the fallback runs; in memory
        #: only, so it is lost on restart. See restrictive_audit.
        self.unrecorded_audit_gaps = 0
        self._ensure_state()

    # -- system state ----------------------------------------------------

    def _ensure_state(self) -> None:
        row = self.db.execute("SELECT value FROM system_state WHERE key='state'").fetchone()
        if row is None:
            with transaction(self.db) as conn:
                conn.execute(
                    "INSERT INTO system_state (key, value, updated_at, reason) VALUES (?,?,?,?)",
                    ("state", STATE_ACTIVE, utc_now(), "initial"),
                )

    def _get_state_row(self, key: str) -> sqlite3.Row | None:
        return self.db.execute("SELECT * FROM system_state WHERE key=?", (key,)).fetchone()

    def _set_state(self, key: str, value: str, reason: str, conn: sqlite3.Connection | None = None) -> None:
        target = conn or self.db
        target.execute(
            "INSERT INTO system_state (key, value, updated_at, reason) VALUES (?,?,?,?) "
            "ON CONFLICT(key) DO UPDATE SET value=excluded.value, "
            "updated_at=excluded.updated_at, reason=excluded.reason",
            (key, value, utc_now(), reason),
        )

    @staticmethod
    def _read_state(conn: sqlite3.Connection) -> tuple[dict[str, Any], bool]:
        """The stored state, and whether it is a throttle that has run out.

        Pure read: no transition is made here.
        """
        row = conn.execute(
            "SELECT value, reason FROM system_state WHERE key='state'"
        ).fetchone()
        state = row["value"] if row else STATE_ACTIVE
        reason = row["reason"] if row else None

        if state == STATE_THROTTLED:
            until = conn.execute(
                "SELECT value FROM system_state WHERE key='throttle_until'"
            ).fetchone()
            expired = until is not None and until["value"] < utc_now()
            return {
                "state": STATE_THROTTLED,
                "reason": reason,
                "until": until["value"] if until else None,
            }, expired

        return {"state": state, "reason": reason, "until": None}, False

    def system_state(self) -> dict[str, Any]:
        view, expired = self._read_state(self.db)
        if not expired:
            return view

        # Throttles expire on their own. Freezes never do -- that asymmetry
        # is deliberate: a throttle is a self-correcting response to
        # suspicious behaviour, a freeze is an OWNER decision to stop.
        #
        # The expiry is a conditional transition made under the write lock.
        # The read above is only a hint: a freeze, unfreeze or new throttle
        # may have committed since. Previously ACTIVE was written
        # unconditionally, so a freeze committed between the read and this
        # write was overwritten -- an automatic unfreeze.
        with transaction(self.db) as conn:
            view, expired = self._read_state(conn)
            if not expired:
                return view
            self._set_state("state", STATE_ACTIVE, "throttle expired", conn)
        return {"state": STATE_ACTIVE, "reason": "throttle expired", "until": None}

    @staticmethod
    def _frozen_under_lock(conn: sqlite3.Connection) -> bool:
        """Authoritative freeze check; call inside a write transaction.

        A missing state row counts as frozen (fails closed), as in reserve,
        claim_reservation and refresh_access_tokens.
        """
        row = conn.execute(
            "SELECT value FROM system_state WHERE key='state'"
        ).fetchone()
        return row is None or row["value"] == STATE_FROZEN

    # Every mutating method below takes an optional `audit` hook. When given,
    # it is called inside the method's own transaction, on the same
    # connection, after the change and before COMMIT. The result passed to
    # the hook never contains an issued secret.
    #
    # Changes that grant authority call the hook directly: the audit event
    # and the change commit together or not at all.
    #
    # Changes that only REMOVE or LIMIT authority (freeze, throttle, every
    # revocation, trust withdrawal) call `_restrictive_audit` instead. If the
    # audit event alone cannot be written, the restriction still commits and
    # an explicit `audit_gaps` row is written in the same transaction. The
    # classification lives here, per method, not with the caller, so a caller
    # cannot opt a granting change into the fallback.

    def _restrictive_audit(
        self, conn: sqlite3.Connection, audit: AuditHook | None,
        result: dict[str, Any], *, action: str,
    ) -> dict[str, Any] | None:
        gap = restrictive_audit(conn, audit, result, action=action)
        if gap is not None and not gap["recorded"]:
            self.unrecorded_audit_gaps += 1
        return gap

    def freeze(
        self, reason: str, *, actor: str, audit: AuditHook | None = None
    ) -> dict[str, Any]:
        """Stop the agent. Works by revoking capability, not by asking it to halt."""
        now = utc_now()
        with transaction(self.db) as conn:
            self._set_state("state", STATE_FROZEN, reason, conn)
            self._set_state("frozen_by", actor, reason, conn)
            revoked = conn.execute(
                "UPDATE tokens SET revoked_at=?, revoked_reason=? WHERE revoked_at IS NULL",
                (now, f"freeze: {reason}"),
            ).rowcount
            # The refresh credential must die too. Without this, a compromised
            # agent host simply mints new tokens after the freeze.
            revoked_refresh = conn.execute(
                "UPDATE refresh_credentials SET revoked_at=?, revoked_reason=? "
                "WHERE revoked_at IS NULL",
                (now, f"freeze: {reason}"),
            ).rowcount
            result = {"state": STATE_FROZEN, "tokens_revoked": revoked,
                      "refresh_revoked": revoked_refresh, "reason": reason}
            self._restrictive_audit(conn, audit, dict(result), action="freeze")
        log.critical("FROZEN by %s: %s (%d tokens, %d refresh creds revoked)",
                     actor, reason, revoked, revoked_refresh)
        return result

    def unfreeze(
        self, *, actor: str, reason: str, audit: AuditHook | None = None
    ) -> dict[str, Any]:
        """OWNER-only, and never automatic. The agent cannot reactivate itself."""
        with transaction(self.db) as conn:
            self._set_state("state", STATE_ACTIVE, f"unfrozen by {actor}: {reason}", conn)
            if audit is not None:
                audit(conn, {"state": STATE_ACTIVE})
        log.warning("UNFROZEN by %s: %s", actor, reason)
        return {"state": STATE_ACTIVE}

    def throttle(
        self, reason: str, *, seconds: int | None = None,
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Degrade rather than stop.

        Rate anomalies and repeated denials land here rather than in freeze:
        with unfreeze being OWNER-only, letting a rate limit halt the
        experiment would hand the agent -- or one injected web page -- a
        denial-of-service switch it has no business holding.
        """
        duration = seconds or self.throttle_seconds
        # Same format as utc_now(), which the expiry check compares against
        # as a string.
        until = (
            datetime.now(timezone.utc) + timedelta(seconds=duration)
        ).isoformat(timespec="microseconds")
        with transaction(self.db) as conn:
            # Read under the write lock, so a freeze committed by anyone else
            # cannot be overwritten by this throttle.
            row = conn.execute(
                "SELECT value, reason FROM system_state WHERE key='state'"
            ).fetchone()
            if row is not None and row["value"] == STATE_FROZEN:
                # No change is made. The attempted throttle is still recorded,
                # as it was before the outbox, so the audit trail shows it.
                current = {"state": STATE_FROZEN, "reason": row["reason"], "until": None}
                self._restrictive_audit(conn, audit, dict(current), action="throttle")
                return current
            if row is not None and row["value"] == STATE_THROTTLED:
                # A throttle only restricts, so a new one never shortens a
                # throttle that is still running.
                existing = conn.execute(
                    "SELECT value FROM system_state WHERE key='throttle_until'"
                ).fetchone()
                if existing is not None and existing["value"] > until:
                    until = existing["value"]
            result = {"state": STATE_THROTTLED, "until": until, "reason": reason}
            self._set_state("state", STATE_THROTTLED, reason, conn)
            self._set_state("throttle_until", until, reason, conn)
            self._restrictive_audit(conn, audit, dict(result), action="throttle")
        log.warning("THROTTLED until %s: %s", until, reason)
        return result

    # -- tokens ----------------------------------------------------------

    def issue_token(
        self, *, capability: str, agent_id: str, bound_ip: str | None, ttl_seconds: int | None = None,
        account_id: str | None = None,
        execution_id: str | None = None,
        conn: sqlite3.Connection | None = None,
        audit: AuditHook | None = None,
        deny_if_frozen: bool = False,
        optional_capabilities: frozenset[str] = frozenset(),
    ) -> dict[str, Any]:
        """Issue a capability token.

        `deny_if_frozen` raises SystemFrozen when the system is frozen,
        checked inside the insert's transaction. A freeze revokes only the
        tokens that exist when it commits, so a check made before this
        transaction could let a token be issued just after a freeze and
        survive it.

        `optional_capabilities` names the OPTIONAL_TOKEN_PREFIXES capabilities
        the caller has explicitly enabled; any other optional capability is
        refused. An optional-capability token must be bound to an account and
        an execution.
        """
        if capability in TOKEN_PREFIXES:
            prefix = TOKEN_PREFIXES[capability]
        elif capability in OPTIONAL_TOKEN_PREFIXES and capability in optional_capabilities:
            if account_id is None or execution_id is None:
                raise ValueError(f"{capability} tokens must be bound to an account and execution")
            prefix = OPTIONAL_TOKEN_PREFIXES[capability]
        else:
            raise ValueError(f"unknown capability {capability!r}")
        secret = f"{prefix}_{secrets.token_urlsafe(32)}"
        token_id = secrets.token_hex(8)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(seconds=ttl_seconds or self.token_ttl)

        with (
            transaction(self.db)
            if conn is None else nullcontext(conn)
        ) as conn:
            if deny_if_frozen and self._frozen_under_lock(conn):
                raise SystemFrozen("System frozen")
            if account_id is not None or execution_id is not None:
                validate_credential_binding(
                    conn,
                    account_id=account_id,
                    execution_id=execution_id,
                )
            conn.execute(
                "INSERT INTO tokens (token_id, token_hash, agent_id, capability, bound_ip, "
                "issued_at, expires_at, account_id, execution_id) "
                "VALUES (?,?,?,?,?,?,?,?,?)",
                (
                    token_id, _hash_secret(secret), agent_id, capability,
                    bound_ip, now.isoformat(), expires.isoformat(),
                    account_id, execution_id,
                ),
            )
            if audit is not None:
                # The secret is deliberately absent from what the hook sees.
                audit(conn, {
                    "token_id": token_id,
                    "capability": capability,
                    "expires_at": expires.isoformat(),
                    "bound_ip": bound_ip,
                    "account_id": account_id,
                    "execution_id": execution_id,
                })
        return {
            "token_id": token_id,
            "token": secret,          # returned exactly once
            "capability": capability,
            "expires_at": expires.isoformat(),
        }

    def introspect(
        self, token: str, *, capability: str, source_ip: str | None
    ) -> dict[str, Any]:
        """Answer 'may this caller do this, right now?'.

        Deliberately conflates every failure into a terse reason. A caller
        probing the boundary learns whether it was allowed, not which of the
        several checks it failed.
        """
        state = self.system_state()
        base = {
            "valid": False, "capability": None, "agent_id": None,
            "token_id": None, "system_state": state["state"],
        }

        row = self.db.execute(
            "SELECT * FROM tokens WHERE token_hash=?", (_hash_secret(token),)
        ).fetchone()
        if row is None:
            return {**base, "reason": "unknown_token"}
        if row["revoked_at"] is not None:
            return {**base, "reason": "revoked"}
        if row["expires_at"] < utc_now():
            return {**base, "reason": "expired"}
        if row["capability"] != capability:
            return {**base, "reason": "wrong_capability"}
        # IP binding: a token exfiltrated from the VM is useless from anywhere
        # else, which bounds what a leaked token is worth.
        if row["bound_ip"] and row["bound_ip"] != source_ip:
            log.warning(
                "token %s presented from %s, bound to %s",
                row["token_id"], source_ip, row["bound_ip"],
            )
            return {**base, "reason": "ip_mismatch"}

        return {
            "valid": True,
            "reason": "ok",
            "capability": row["capability"],
            "agent_id": row["agent_id"],
            "account_id": row["account_id"],
            "execution_id": row["execution_id"],
            "token_id": row["token_id"],
            "system_state": state["state"],
        }

    def revoke_all_tokens(self, reason: str, *, audit: AuditHook | None = None) -> int:
        with transaction(self.db) as conn:
            count = conn.execute(
                "UPDATE tokens SET revoked_at=?, revoked_reason=? WHERE revoked_at IS NULL",
                (utc_now(), reason),
            ).rowcount
            self._restrictive_audit(
                conn, audit, {"count": count, "reason": reason},
                action="revoke_all_tokens",
            )
            return count

    def revoke_refresh_credential(
        self, cred_id: str, *, audit: AuditHook | None = None
    ) -> bool:
        with transaction(self.db) as conn:
            result = conn.execute(
                "UPDATE refresh_credentials SET revoked_at=? "
                "WHERE cred_id=? AND revoked_at IS NULL",
                (utc_now(), cred_id),
            )
            revoked = result.rowcount == 1
            self._restrictive_audit(
                conn, audit, {"cred_id": cred_id, "revoked": revoked},
                action="revoke_refresh_credential",
            )
            return revoked

    def revoke_execution_credentials(
        self, *, execution_id: str, reason: str,
        audit: AuditHook | None = None,
    ) -> dict[str, int]:
        now = utc_now()

        with transaction(self.db) as conn:
            updated = conn.execute(
                "UPDATE execution_environments "
                "SET credentials_blocked = 1 "
                "WHERE execution_id = ?",
                (execution_id,),
            ).rowcount

            if updated != 1:
                raise ValueError("Unknown execution environment")

            result = {}

            for table in ("tokens", "refresh_credentials"):
                result[table] = conn.execute(
                    f"UPDATE {table} "
                    "SET revoked_at=?, revoked_reason=? "
                    "WHERE execution_id=? AND revoked_at IS NULL",
                    (now, reason, execution_id),
                ).rowcount

            self._restrictive_audit(
                conn, audit, dict(result), action="revoke_execution_credentials",
            )

            return result

    # -- refresh credentials --------------------------------------------

    def issue_refresh_credential(
        self, *, agent_id: str, label: str,
        account_id: str | None = None,
        execution_id: str | None = None,
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        secret = f"{REFRESH_PREFIX}_{secrets.token_urlsafe(32)}"
        cred_id = secrets.token_hex(8)
        now = datetime.now(timezone.utc)
        expires = now + timedelta(days=self.refresh_ttl_days)
        resource_id = None

        with transaction(self.db) as conn:
            if account_id is not None or execution_id is not None:
                validate_credential_binding(
                    conn,
                    account_id=account_id,
                    execution_id=execution_id,
                )
                execution = conn.execute(
                    "SELECT resource_id FROM execution_environments "
                    "WHERE execution_id=? AND account_id=?",
                    (execution_id, account_id),
                ).fetchone()

                if execution is None:
                    raise ValueError("Execution not found")

                resource_id = execution["resource_id"]

            conn.execute(
                "INSERT INTO refresh_credentials (cred_id, cred_hash, agent_id, label, "
                "issued_at, expires_at, account_id, execution_id) "
                "VALUES (?,?,?,?,?,?,?,?)",
                (cred_id, _hash_secret(secret), agent_id, label,
                 now.isoformat(), expires.isoformat(),
                 account_id, execution_id),
            )
            if audit is not None:
                # The credential itself is deliberately absent.
                audit(conn, {
                    "cred_id": cred_id,
                    "expires_at": expires.isoformat(),
                    "account_id": account_id,
                    "execution_id": execution_id,
                })
        return {
            "cred_id": cred_id,
            "credential": secret,
            "expires_at": expires.isoformat(),
            "resource_id": resource_id,
        }

    def check_refresh_credential(self, credential: str) -> dict[str, Any] | None:
        row = self.db.execute(
            "SELECT * FROM refresh_credentials WHERE cred_hash=?",
            (_hash_secret(credential),),
        ).fetchone()
        if row is None or row["revoked_at"] is not None or row["expires_at"] < utc_now():
            return None
        return {"cred_id": row["cred_id"], "agent_id": row["agent_id"]}

    def refresh_access_tokens(
        self, *, credential: str,
        capabilities: list[str],
        bound_ip: str,
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Mint access tokens from a refresh credential, atomically.

        `audit`, if given, is called once per issued token inside the same
        transaction; its result also carries the refresh credential id.
        """

        if not bound_ip:
            raise ValueError("Source IP required")

        if any(c not in TOKEN_PREFIXES for c in capabilities):
            raise ValueError("Unknown capability")

        with transaction(self.db) as conn:
            state = conn.execute(
                "SELECT value FROM system_state WHERE key='state'"
            ).fetchone()

            if state is None or state["value"] == STATE_FROZEN:
                raise ValueError("System unavailable")

            row = conn.execute(
                "SELECT * FROM refresh_credentials WHERE cred_hash=?",
                (_hash_secret(credential),),
            ).fetchone()

            if (
                row is None
                or row["revoked_at"] is not None
                or row["expires_at"] <= utc_now()
            ):
                raise ValueError("Invalid refresh credential")

            validate_credential_binding(
                conn,
                account_id=row["account_id"],
                execution_id=row["execution_id"],
            )

            issued = {}
            token_audit = None
            if audit is not None:
                cred_id = row["cred_id"]

                def token_audit(c, result):
                    audit(c, {**result, "cred_id": cred_id})

            for capability in dict.fromkeys(capabilities):
                issued[capability] = self.issue_token(
                    capability=capability,
                    agent_id=row["account_id"],
                    bound_ip=bound_ip,
                    account_id=row["account_id"],
                    execution_id=row["execution_id"],
                    conn=conn,
                    audit=token_audit,
                )

            return issued

    # -- grants ----------------------------------------------------------

    def create_grant(
        self,
        *,
        capability: str,
        scope: dict[str, Any],
        created_by: str,
        account_id: str | None = None,
        experiment_id: str | None = None,
        request_id: int | None = None,
        max_spend_usd: float | None = None,
        max_invocations: int | None = None,
        expires_in_days: int | None = None,
        delegatable: bool = False,
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Create a bounded, expiring grant.

        ENFORCED by `reserve()`: `capability`, `max_spend_usd`,
        `max_invocations`, `expires_at`, `revoked_at`.

        INFORMATIONAL — `scope`. It is free-form JSON passed through to whatever
        gateway implements the capability, and the control plane does not
        interpret it. `{"max_videos": 5}` constrains nothing until a publishing
        gateway exists to read it. Do not treat a scope value as a limit; put
        real limits in `max_spend_usd` / `max_invocations`, which bind.
        See docs/ENFORCEMENT.md.

        `None` for a bound keeps its existing meaning (no limit of that kind).
        Any other malformed bound raises InvalidAuthorityInput before anything
        is written: previously NaN was stored as NULL (unlimited spend) and
        `expires_in_days=0` as no expiry.
        """
        max_spend_usd = check_amount(max_spend_usd, name="max_spend_usd", optional=True)
        max_invocations = check_count(max_invocations, name="max_invocations", optional=True)
        if type(delegatable) is not bool:
            raise InvalidAuthorityInput("delegatable must be a boolean")
        grant_id = f"grant_{secrets.token_hex(6)}"
        now = datetime.now(timezone.utc)
        expires = expiry_after_days(now, expires_in_days)
        with transaction(self.db) as conn:
            conn.execute(
                "INSERT INTO grants (grant_id, capability, experiment_id, request_id, scope, "
                "max_spend_usd, max_invocations, created_at, expires_at, created_by, account_id, delegatable) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    grant_id, capability, experiment_id, request_id,
                    json.dumps(scope, sort_keys=True), max_spend_usd, max_invocations,
                    now.isoformat(), expires, created_by, account_id, int(delegatable),
                ),
            )
            if audit is not None:
                audit(conn, {"grant_id": grant_id, "expires_at": expires})
        return {"grant_id": grant_id, "expires_at": expires}

    def delegate_grant(
        self, *, actor_account_id, parent_grant_id,
        recipient_account_id, max_spend_usd=None,
        max_invocations=None, expires_in_days=None,
        delegatable=False, revocable=True,
        audit: AuditHook | None = None,
    ):
        """Create derived authority without expanding the parent grant."""
        if type(delegatable) is not bool or type(revocable) is not bool:
            raise ValueError("Invalid delegation flags")

        try:
            max_spend_usd = check_amount(
                max_spend_usd, name="max_spend_usd", optional=True,
            )
        except InvalidAuthorityInput:
            raise InvalidAuthorityInput("Invalid spend limit") from None

        try:
            max_invocations = check_count(
                max_invocations, name="max_invocations", optional=True,
            )
        except InvalidAuthorityInput:
            raise InvalidAuthorityInput("Invalid invocation limit") from None

        try:
            # Computed now only to refuse an overflowing duration before the
            # transaction; recomputed below against the parent chain.
            expiry_after_days(datetime.now(timezone.utc), expires_in_days)
        except InvalidAuthorityInput:
            raise InvalidAuthorityInput("Invalid duration") from None

        with transaction(self.db) as conn:
            # The HTTP handler checks the state before reading the body; that
            # read is not authoritative. A freeze committed after it is
            # caught here, so no grant is delegated after a freeze.
            if self._frozen_under_lock(conn):
                raise SystemFrozen("System frozen")

            chain = self._grant_chain(conn, parent_grant_id)
            if not chain:
                raise ValueError("Inactive parent grant")

            parent = chain[0]

            if parent["account_id"] != actor_account_id:
                raise ValueError("Not the grant holder")

            if not actor_account_id or not parent["delegatable"]:
                raise ValueError("Delegation not permitted")

            if parent["capability"] in EXACT_LIMIT_CAPABILITIES:
                # Delegated transfer, purchase or metered authority is an unsupported grant form:
                # its exact subunit limit would not carry over. Refused here,
                # and refused again at reservation if such a row exists.
                raise ValueError("Delegation not permitted")

            if recipient_account_id == actor_account_id:
                raise ValueError("Cannot delegate to self")

            if conn.execute(
                "SELECT 1 FROM accounts WHERE account_id=?",
                (recipient_account_id,),
            ).fetchone() is None:
                raise ValueError("Unknown recipient")

            self._expire_stale_reservations(conn)

            for ancestor in chain:
                limit = ancestor["max_spend_usd"]

                if limit is not None:
                    remaining = max(
                        0, limit - self._authority_committed(
                            conn, ancestor["grant_id"]
                        )
                    )
                    if max_spend_usd is None:
                        max_spend_usd = remaining
                    elif max_spend_usd > remaining:
                        raise ValueError("Exceeds available authority")

                limit = ancestor["max_invocations"]

                if limit is not None:
                    remaining = max(
                        0, limit - ancestor["invocations_used"]
                    )
                    if max_invocations is None:
                        max_invocations = remaining
                    elif max_invocations > remaining:
                        raise ValueError("Exceeds available invocations")

            now = datetime.now(timezone.utc)

            expiries = [
                row["expires_at"] for row in chain
                if row["expires_at"] is not None
            ]

            if expires_in_days is not None:
                requested = expiry_after_days(now, expires_in_days)
                if expiries and requested > min(expiries):
                    raise ValueError("Exceeds parent duration")
                expiries.append(requested)

            expires = min(expiries) if expiries else None
            grant_id = f"grant_{secrets.token_hex(6)}"

            conn.execute(
                "INSERT INTO grants "
                "(grant_id, capability, experiment_id, scope, "
                "max_spend_usd, max_invocations, created_at, "
                "expires_at, created_by, account_id, parent_grant_id, "
                "delegatable, revocable) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    grant_id, parent["capability"],
                    parent["experiment_id"], parent["scope"],
                    max_spend_usd, max_invocations,
                    now.isoformat(), expires, actor_account_id,
                    recipient_account_id, parent_grant_id,
                    int(delegatable), int(revocable),
                ),
            )

            result = {
                "grant_id": grant_id,
                "parent_grant_id": parent_grant_id,
                "account_id": recipient_account_id,
                "expires_at": expires,
            }
            if audit is not None:
                audit(conn, dict(result))

        return result

    def revoke_delegation(
        self, *, actor_account_id, grant_id, audit: AuditHook | None = None
    ):
        """Only the original delegator can revoke a revocable grant.

        `audit` is called only when a grant was actually revoked; a refused
        revocation changes nothing and records nothing (as before).
        """
        with transaction(self.db) as conn:
            revoked = conn.execute(
                "UPDATE grants SET revoked_at=? "
                "WHERE grant_id=? AND created_by=? "
                "AND parent_grant_id IS NOT NULL "
                "AND revocable=1 AND revoked_at IS NULL",
                (utc_now(), grant_id, actor_account_id),
            ).rowcount == 1
            if revoked:
                self._restrictive_audit(
                    conn, audit, {"grant_id": grant_id, "ok": True},
                    action="revoke_delegation",
                )
            return revoked

    def active_grants(self, capability: str | None = None, *, account_id: str | None = None) -> list[dict[str, Any]]:
        """Active grants, with REAL remaining capacity computed from usage.

        `max_spend_usd` was previously stored and displayed but never consulted,
        so a grant could show a $20 cap while spending was governed solely by
        the config ceiling. The remaining figures below come from the same
        tables `reserve()` reads, so what the OWNER sees is what is enforced.
        """
        now = utc_now()
        clauses = ["revoked_at IS NULL", "(expires_at IS NULL OR expires_at > ?)"]
        params: list[Any] = [now]
        if account_id is not None:
            clauses.append("account_id = ?")
            params.append(account_id)

        if capability:
            clauses.append("capability = ?")
            params.append(capability)
        rows = self.db.execute(
            f"SELECT * FROM grants WHERE {' AND '.join(clauses)} ORDER BY created_at DESC",
            params,
        ).fetchall()
        out = []
        for r in rows:
            chain = self._grant_chain(self.db, r["grant_id"])
            if not chain:
                continue

            spent = self.grant_spend(self.db, r["grant_id"])

            spend_limits = [
                max(0.0, g["max_spend_usd"] -
                    self._authority_committed(self.db, g["grant_id"]))
                for g in chain
                if g["max_spend_usd"] is not None
            ]

            invocation_limits = [
                max(0, g["max_invocations"] - g["invocations_used"])
                for g in chain
                if g["max_invocations"] is not None
            ]
            out.append(
                {
                    "grant_id": r["grant_id"],
                    "account_id": r["account_id"],
                    "capability": r["capability"],
                    "experiment_id": r["experiment_id"],
                    "request_id": r["request_id"],
                    # INFORMATIONAL: free-form, passed to whichever gateway
                    # implements the capability. The control plane does not
                    # interpret it -- see docs/ENFORCEMENT.md.
                    "scope": json.loads(r["scope"]),
                    "max_spend_usd": r["max_spend_usd"],
                    "spend_used_usd": round(spent, 6),
                    "spend_remaining_usd": (
                        round(min(spend_limits), 6)
                        if spend_limits else None
                    ),
                    "max_invocations": r["max_invocations"],
                    "invocations_used": r["invocations_used"],
                    "invocations_remaining": (
                        min(invocation_limits)
                        if invocation_limits else None
                    ),
                    "created_at": r["created_at"],
                    "expires_at": r["expires_at"],
                    "created_by": r["created_by"],
                    "parent_grant_id": r["parent_grant_id"],
                    "delegatable": bool(r["delegatable"]),
                    "revocable": bool(r["revocable"]),
                }
            )
        return out

    def grant_spend(self, conn: sqlite3.Connection, grant_id: str) -> float:
        row = conn.execute(
            "SELECT COALESCE(SUM(amount),0) AS total FROM usage_events "
            "WHERE grant_id = ? AND meter = 'usd'",
            (grant_id,),
        ).fetchone()
        return float(row["total"])

    def _grant_open_reserved(self, conn: sqlite3.Connection, grant_id: str) -> float:
        row = conn.execute(
            "SELECT COALESCE(SUM(amount_usd),0) AS total FROM reservations "
            "WHERE grant_id = ? AND state = 'open'",
            (grant_id,),
        ).fetchone()
        return float(row["total"])

    def _grant_chain(self, conn, grant_id):
        """Resolve authority ancestry, failing closed on invalid chains."""
        chain = []
        seen = set()
        now = utc_now()

        while grant_id is not None:
            if grant_id in seen:
                return None

            seen.add(grant_id)

            row = conn.execute(
                "SELECT * FROM grants WHERE grant_id=?",
                (grant_id,),
            ).fetchone()

            if row is None or row["revoked_at"] is not None:
                return None

            if row["expires_at"] is not None and row["expires_at"] <= now:
                return None

            if chain and row["capability"] != chain[0]["capability"]:
                return None

            chain.append(row)
            grant_id = row["parent_grant_id"]

        return chain

    def _authority_committed(self, conn, grant_id):
        """Count direct and descendant spending, including reservations."""
        row = conn.execute(
            """
            WITH RECURSIVE descendants(id) AS (
                SELECT grant_id FROM grants WHERE grant_id = ?
                UNION
                SELECT g.grant_id FROM grants g
                JOIN descendants d ON g.parent_grant_id = d.id
            )
            SELECT
                (SELECT COALESCE(SUM(amount), 0)
                 FROM usage_events
                 WHERE meter = 'usd'
                 AND grant_id IN (SELECT id FROM descendants))
                +
                (SELECT COALESCE(SUM(amount_usd), 0)
                 FROM reservations
                 WHERE state = 'open'
                 AND grant_id IN (SELECT id FROM descendants))
                AS total
            """,
            (grant_id,),
        ).fetchone()

        return float(row["total"])

    def _select_grant(
        self, conn: sqlite3.Connection, capability: str,
        amount_usd: float, account_id: str | None = None
    ) -> tuple[str | None, str | None]:
        """Pick the grant this spend is charged against.

        Returns (grant_id, denial_reason). Grants expiring soonest are consumed
        first, so a grant does not sit unused until it lapses while a later one
        is drained.

        Transfer and purchase grants are never selected here (see
        EXACT_LIMIT_CAPABILITIES); `reserve` refuses them first, and this is
        the second guard.
        """
        if capability in EXACT_LIMIT_CAPABILITIES:
            return None, "unsupported_grant"
        now = utc_now()
        rows = conn.execute(
            "SELECT * FROM grants WHERE capability = ? AND revoked_at IS NULL "
            "AND account_id IS ? "
            "AND (expires_at IS NULL OR expires_at > ?) "
            "ORDER BY (expires_at IS NULL), expires_at ASC",
            (capability, account_id, now),
        ).fetchall()

        if not rows:
            if account_id is None and capability in STANDING_CAPABILITIES:
                return None, None
            return None, "no_active_grant"

        exhausted = False
        for row in rows:
            grant_id = row["grant_id"]

            chain = self._grant_chain(conn, grant_id)
            if not chain:
                continue

            permitted = True

            for ancestor in chain:
                ancestor_id = ancestor["grant_id"]
                invocation_limit = ancestor["max_invocations"]
                spend_limit = ancestor["max_spend_usd"]

                if (
                    invocation_limit is not None
                    and ancestor["invocations_used"] >= invocation_limit
                ):
                    permitted = False
                    break

                if spend_limit is not None:
                    committed = self._authority_committed(
                        conn, ancestor_id
                    )
                    if committed + amount_usd > spend_limit:
                        permitted = False
                        break

            if not permitted:
                exhausted = True
                continue

            return grant_id, None

        return None, "grant_exhausted" if exhausted else "no_active_grant"

    def revoke_grant(
        self, grant_id: str, reason: str, *, audit: AuditHook | None = None
    ) -> bool:
        with transaction(self.db) as conn:
            ok = conn.execute(
                "UPDATE grants SET revoked_at=? WHERE grant_id=? AND revoked_at IS NULL",
                (utc_now(), grant_id),
            ).rowcount > 0
            self._restrictive_audit(
                conn, audit, {"grant_id": grant_id, "reason": reason, "ok": ok},
                action="revoke_grant",
            )
            return ok

    # -- internal transfers (opt-in; see transfer_authority.py) -------------
    #
    # Only reachable through AuthService when `balance.account_transfers` is
    # enabled, and then only from the Balance uid. Amounts and limits are
    # exact integers of asset subunits; the legacy REAL USD columns are never
    # read as monetary limits.

    def create_transfer_grant(
        self,
        *,
        account_id: str,
        asset_code: str,
        max_total_subunits: int,
        max_invocations: int | None = None,
        expires_in_days: int | None = None,
        created_by: str = "OWNER",
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Owner-created `balance_transfer` grant for one account and asset.

        `max_total_subunits` is required: the most this grant may ever
        authorize in total (reserved, claimed and completed transfers count;
        denied and cancelled ones do not). Never delegatable, no USD ceiling,
        no scope. Invalid input raises InvalidAuthorityInput before anything
        is written.
        """
        if not isinstance(account_id, str) or not account_id:
            raise InvalidAuthorityInput("account_id is required")
        if not isinstance(asset_code, str) or not ASSET_RE.fullmatch(asset_code):
            raise InvalidAuthorityInput("asset_code is malformed")
        if (
            type(max_total_subunits) is not int
            or not 0 < max_total_subunits <= TRANSFER_LIMIT_MAX
        ):
            raise InvalidAuthorityInput(
                "max_total_subunits must be a positive integer number of subunits"
            )
        max_invocations = check_count(max_invocations, name="max_invocations", optional=True)
        grant_id = f"grant_{secrets.token_hex(6)}"
        now = datetime.now(timezone.utc)
        expires = expiry_after_days(now, expires_in_days)
        with transaction(self.db) as conn:
            if conn.execute(
                "SELECT 1 FROM accounts WHERE account_id=?", (account_id,)
            ).fetchone() is None:
                raise InvalidAuthorityInput("Unknown account")
            conn.execute(
                "INSERT INTO grants (grant_id, capability, scope, max_spend_usd, "
                "max_invocations, created_at, expires_at, created_by, account_id, "
                "delegatable, revocable) VALUES (?,?,'{}',NULL,?,?,?,?,?,0,1)",
                (
                    grant_id, BALANCE_TRANSFER_CAPABILITY, max_invocations,
                    now.isoformat(), expires, created_by, account_id,
                ),
            )
            conn.execute(
                "INSERT INTO transfer_grant_limits (grant_id, asset_code, "
                "max_total_subunits, created_at) VALUES (?,?,?,?)",
                (grant_id, asset_code, max_total_subunits, now.isoformat()),
            )
            result = {
                "grant_id": grant_id,
                "account_id": account_id,
                "capability": BALANCE_TRANSFER_CAPABILITY,
                "expires_at": expires,
            }
            if audit is not None:
                audit(conn, dict(result))
        return result

    @staticmethod
    def _transfer_row(conn: sqlite3.Connection, intent: dict[str, Any]) -> sqlite3.Row | None:
        return conn.execute(
            "SELECT * FROM transfer_authorizations WHERE account_id=? AND request_id=?",
            (intent["account_id"], intent["request_id"]),
        ).fetchone()

    @staticmethod
    def _transfer_view(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "outcome": row["state"],
            "reservation_id": row["reservation_id"],
            "grant_id": row["grant_id"],
            "reason": row["reason"],
            "operation_id": row["operation_id"],
        }

    @staticmethod
    def _transfer_outcome(outcome: str, reason: str | None = None) -> dict[str, Any]:
        """An answer with no authorization row behind it (`conflict`,
        `unknown`)."""
        return {
            "outcome": outcome, "reservation_id": None, "grant_id": None,
            "reason": reason, "operation_id": None,
        }

    @staticmethod
    def _transfer_audit(row: sqlite3.Row) -> dict[str, Any]:
        """Audit payload: identifiers and state only. No amount, wallet or
        asset, so authority events reveal no balance information."""
        return {
            "reservation_id": row["reservation_id"],
            "account_id": row["account_id"],
            "execution_id": row["execution_id"],
            "request_id": row["request_id"],
            "intent_digest": row["intent_digest"],
            "grant_id": row["grant_id"],
            "state": row["state"],
            "reason": row["reason"],
        }

    @staticmethod
    def _transfer_grant_limit(
        conn: sqlite3.Connection, grant: sqlite3.Row
    ) -> sqlite3.Row | None:
        """The exact limit of a SUPPORTED transfer grant, else None.

        Supported means: created by create_transfer_grant (an exact subunit
        limit row exists), not delegated and not delegatable, no legacy USD
        ceiling, empty scope. Any other form is refused, never used with
        some of its limits ignored.
        """
        if grant["capability"] != BALANCE_TRANSFER_CAPABILITY:
            return None
        if grant["parent_grant_id"] is not None or grant["delegatable"]:
            return None
        if grant["max_spend_usd"] is not None:
            return None
        try:
            if json.loads(grant["scope"] or "{}") != {}:
                return None
        except ValueError:
            return None
        return conn.execute(
            "SELECT * FROM transfer_grant_limits WHERE grant_id=?", (grant["grant_id"],)
        ).fetchone()

    @staticmethod
    def _transfer_committed(conn: sqlite3.Connection, grant_id: str) -> int:
        """Exact subunits authorized under a grant and not released. Summed
        in Python: SQLite would turn an overflowing SUM into a REAL."""
        placeholders = ",".join("?" for _ in COMMITTED_STATES)
        total = 0
        for row in conn.execute(
            "SELECT amount FROM transfer_authorizations "
            f"WHERE grant_id=? AND state IN ({placeholders})",
            (grant_id, *COMMITTED_STATES),
        ):
            total += row["amount"]
        return total

    def _select_transfer_grant(
        self, conn: sqlite3.Connection, intent: dict[str, Any]
    ) -> tuple[str | None, str | None]:
        rows = conn.execute(
            "SELECT * FROM grants WHERE capability=? AND account_id=? "
            "AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) "
            "ORDER BY (expires_at IS NULL), expires_at ASC, created_at ASC",
            (BALANCE_TRANSFER_CAPABILITY, intent["account_id"], utc_now()),
        ).fetchall()
        unsupported = exhausted = False
        for grant in rows:
            limit = self._transfer_grant_limit(conn, grant)
            if limit is None:
                unsupported = True
                continue
            if limit["asset_code"] != intent["asset_code"]:
                continue
            if (
                grant["max_invocations"] is not None
                and grant["invocations_used"] >= grant["max_invocations"]
            ):
                exhausted = True
                continue
            committed = self._transfer_committed(conn, grant["grant_id"])
            if committed + intent["amount"] > limit["max_total_subunits"]:
                exhausted = True
                continue
            return grant["grant_id"], None
        if exhausted:
            return None, "grant_exhausted"
        if unsupported:
            return None, "unsupported_grant"
        return None, "no_active_grant"

    def _transfer_grant_active(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        grant = conn.execute(
            "SELECT * FROM grants WHERE grant_id=?", (row["grant_id"],)
        ).fetchone()
        if grant is None or grant["revoked_at"] is not None:
            return False
        if grant["expires_at"] is not None and grant["expires_at"] <= utc_now():
            return False
        if grant["account_id"] != row["account_id"]:
            return False
        limit = self._transfer_grant_limit(conn, grant)
        return limit is not None and limit["asset_code"] == row["asset_code"]

    @staticmethod
    def _transfer_token_ok(
        conn: sqlite3.Connection, token_id: str | None, account_id: str, execution_id: str,
        capability: str = BALANCE_TRANSFER_CAPABILITY,
    ) -> bool:
        """The reserving token is still a valid token of exactly `capability`
        (`balance_transfer` unless a purchase asks), of exactly this account
        and execution, and the binding is current."""
        if not isinstance(token_id, str) or not token_id:
            return False
        row = conn.execute("SELECT * FROM tokens WHERE token_id=?", (token_id,)).fetchone()
        if (
            row is None
            or row["revoked_at"] is not None
            or row["expires_at"] <= utc_now()
            or row["capability"] != capability
            or row["account_id"] != account_id
            or row["execution_id"] != execution_id
        ):
            return False
        try:
            validate_credential_binding(conn, account_id=account_id, execution_id=execution_id)
        except ValueError:
            return False
        return True

    def transfer_reserve(
        self, *, intent: Any, token_id: Any,
        audit: AuditHook | None = None,
        denial_audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Durably reserve authority for one transfer intent (before any hold).

        Idempotent per (account_id, request_id): the same intent again returns
        the stored row whatever its state, without re-checking anything (a
        replay grants nothing new); a different intent under the same id is a
        `conflict`. A new reservation needs, in one write transaction: system
        not frozen, the token valid for exactly this account and execution,
        and a supported grant for the asset with room for the exact amount.

        A refusal is recorded too, as a `denied` row bound to the intent
        (no grant, no invocation, nothing counted). It is the final answer
        for this intent: a concurrent or later reservation of the same
        intent, even after a freeze lifts or capacity frees, returns the
        same denial, so Balance may release the request on it without
        risking a reservation nobody will ever resolve.
        """
        intent = normalize_intent(intent)
        digest = intent_digest(intent)
        if not isinstance(token_id, str) or not token_id:
            raise InvalidAuthorityInput("token_id is required")
        with transaction(self.db) as conn:
            existing = self._transfer_row(conn, intent)
            if existing is not None:
                if existing["intent_digest"] != digest:
                    return self._transfer_outcome("conflict")
                return self._transfer_view(existing)
            grant_id: str | None = None
            if self._frozen_under_lock(conn):
                denial: str | None = "frozen"
            elif not self._transfer_token_ok(
                conn, token_id, intent["account_id"], intent["execution_id"],
            ):
                denial = "invalid_credential"
            else:
                grant_id, denial = self._select_transfer_grant(conn, intent)
            if denial is not None:
                now = utc_now()
                conn.execute(
                    "INSERT INTO transfer_authorizations (reservation_id, account_id, "
                    "request_id, intent_digest, execution_id, payer_account_id, "
                    "payee_account_id, asset_code, amount, token_id, grant_id, state, "
                    "reason, created_at, closed_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,?,NULL,'denied',?,?,?)",
                    (
                        f"xres_{secrets.token_hex(24)}", intent["account_id"],
                        intent["request_id"], digest, intent["execution_id"],
                        intent["payer_account_id"], intent["payee_account_id"],
                        intent["asset_code"], intent["amount"], token_id, denial,
                        now, now,
                    ),
                )
                row = self._transfer_row(conn, intent)
                self._restrictive_audit(
                    conn, denial_audit, self._transfer_audit(row),
                    action="transfer_reserve_denied",
                )
                return self._transfer_view(row)

            conn.execute(
                "INSERT INTO transfer_authorizations (reservation_id, account_id, "
                "request_id, intent_digest, execution_id, payer_account_id, "
                "payee_account_id, asset_code, amount, token_id, grant_id, state, "
                "created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,'reserved',?)",
                (
                    f"xres_{secrets.token_hex(24)}", intent["account_id"],
                    intent["request_id"], digest, intent["execution_id"],
                    intent["payer_account_id"], intent["payee_account_id"],
                    intent["asset_code"], intent["amount"], token_id, grant_id,
                    utc_now(),
                ),
            )
            # Invocations are consumed at reservation, as for `reserve`.
            conn.execute(
                "UPDATE grants SET invocations_used = invocations_used + 1 "
                "WHERE grant_id = ?",
                (grant_id,),
            )
            row = self._transfer_row(conn, intent)
            if audit is not None:
                audit(conn, self._transfer_audit(row))
            return self._transfer_view(row)

    def transfer_claim(
        self, *, intent: Any,
        audit: AuditHook | None = None,
        denial_audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """The single-use authorization ordering point.

        Called by Balance only after the funds are held. For a `reserved` row,
        re-checks in one write transaction: not frozen, the reserving token
        still valid and bound, the grant still active and supported. Then
        either `claimed` (the transfer may complete, whatever happens later)
        or `denied` (durable and terminal; the hold may be released). Any
        other state is returned unchanged, so a lost reply is recovered by
        asking again. A different intent under the same id is a `conflict`.
        """
        intent = normalize_intent(intent)
        digest = intent_digest(intent)
        with transaction(self.db) as conn:
            row = self._transfer_row(conn, intent)
            if row is None:
                return self._transfer_outcome("unknown")
            if row["intent_digest"] != digest:
                return self._transfer_outcome("conflict")
            if row["state"] != "reserved":
                return self._transfer_view(row)

            reason = None
            if self._frozen_under_lock(conn):
                reason = "frozen"
            elif not self._transfer_token_ok(
                conn, row["token_id"], row["account_id"], row["execution_id"],
            ):
                reason = "invalid_credential"
            elif not self._transfer_grant_active(conn, row):
                reason = "grant_inactive"

            now = utc_now()
            if reason is not None:
                conn.execute(
                    "UPDATE transfer_authorizations SET state='denied', reason=?, "
                    "closed_at=? WHERE reservation_id=? AND state='reserved'",
                    (reason, now, row["reservation_id"]),
                )
                row = self._transfer_row(conn, intent)
                self._restrictive_audit(
                    conn, denial_audit, self._transfer_audit(row),
                    action="transfer_claim_denied",
                )
                return self._transfer_view(row)

            conn.execute(
                "UPDATE transfer_authorizations SET state='claimed', claimed_at=? "
                "WHERE reservation_id=? AND state='reserved'",
                (now, row["reservation_id"]),
            )
            row = self._transfer_row(conn, intent)
            if audit is not None:
                audit(conn, self._transfer_audit(row))
            return self._transfer_view(row)

    def transfer_cancel(
        self, *, intent: Any, reason: Any, audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Cancel an UNCLAIMED reservation, durably.

        `reserved` becomes `cancelled`. An id Auth has never seen gets a
        `cancelled` tombstone bound to the intent, so a reservation arriving
        late can never revive it. `claimed` and `completed` are returned
        unchanged: an authorized transfer is completed, not cancelled.
        """
        intent = normalize_intent(intent)
        digest = intent_digest(intent)
        if not isinstance(reason, str) or not _TRANSFER_REASON_RE.fullmatch(reason):
            raise InvalidAuthorityInput("reason must be a short lowercase code")
        with transaction(self.db) as conn:
            row = self._transfer_row(conn, intent)
            now = utc_now()
            if row is None:
                conn.execute(
                    "INSERT INTO transfer_authorizations (reservation_id, account_id, "
                    "request_id, intent_digest, execution_id, payer_account_id, "
                    "payee_account_id, asset_code, amount, token_id, grant_id, state, "
                    "reason, created_at, closed_at) "
                    "VALUES (?,?,?,?,?,?,?,?,?,NULL,NULL,'cancelled',?,?,?)",
                    (
                        f"xres_{secrets.token_hex(24)}", intent["account_id"],
                        intent["request_id"], digest, intent["execution_id"],
                        intent["payer_account_id"], intent["payee_account_id"],
                        intent["asset_code"], intent["amount"], reason, now, now,
                    ),
                )
            elif row["intent_digest"] != digest:
                return self._transfer_outcome("conflict")
            elif row["state"] == "reserved":
                conn.execute(
                    "UPDATE transfer_authorizations SET state='cancelled', reason=?, "
                    "closed_at=? WHERE reservation_id=? AND state='reserved'",
                    (reason, now, row["reservation_id"]),
                )
            else:
                return self._transfer_view(row)
            row = self._transfer_row(conn, intent)
            self._restrictive_audit(
                conn, audit, self._transfer_audit(row), action="transfer_cancel",
            )
            return self._transfer_view(row)

    def transfer_complete(
        self, *, intent: Any, operation_id: Any, audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Record Balance's capture operation for a CLAIMED transfer.

        Bookkeeping only: authority was final at the claim, and the amount
        keeps counting against the grant either way. Idempotent for the same
        operation id; another operation id is a `conflict`.
        """
        intent = normalize_intent(intent)
        digest = intent_digest(intent)
        if not isinstance(operation_id, str) or not _TRANSFER_OPERATION_RE.fullmatch(operation_id):
            raise InvalidAuthorityInput("operation_id is malformed")
        with transaction(self.db) as conn:
            row = self._transfer_row(conn, intent)
            if row is None:
                return self._transfer_outcome("unknown")
            if row["intent_digest"] != digest:
                return self._transfer_outcome("conflict")
            if row["state"] == "completed" and row["operation_id"] != operation_id:
                return self._transfer_outcome("conflict")
            if row["state"] != "claimed":
                return self._transfer_view(row)
            conn.execute(
                "UPDATE transfer_authorizations SET state='completed', operation_id=?, "
                "closed_at=? WHERE reservation_id=? AND state='claimed'",
                (operation_id, utc_now(), row["reservation_id"]),
            )
            row = self._transfer_row(conn, intent)
            if audit is not None:
                audit(conn, self._transfer_audit(row))
            return self._transfer_view(row)

    def transfer_limits(self, grant_id: str) -> dict[str, Any] | None:
        """Exact limit and use of a transfer grant (owner tooling, tests)."""
        grant = self.db.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
        if grant is None:
            return None
        limit = self._transfer_grant_limit(self.db, grant)
        if limit is None:
            return None
        committed = self._transfer_committed(self.db, grant_id)
        return {
            "grant_id": grant_id,
            "asset_code": limit["asset_code"],
            "max_total_subunits": limit["max_total_subunits"],
            "committed_subunits": committed,
            "remaining_subunits": max(0, limit["max_total_subunits"] - committed),
            "max_invocations": grant["max_invocations"],
            "invocations_used": grant["invocations_used"],
        }

    # -- fixed-price purchases (opt-in; see purchase_authority.py) ----------
    #
    # Only reachable through AuthService when `balance.account_purchases` is
    # enabled, and then only from the Balance uid. Separate from transfers:
    # own capability, grants, limits, rows and audit events.

    def create_purchase_grant(
        self,
        *,
        account_id: str,
        asset_code: str,
        service_id: str,
        max_total_subunits: int,
        max_invocations: int | None = None,
        expires_in_days: int | None = None,
        created_by: str = "OWNER",
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Owner-created `balance_purchase` grant for one account, one asset
        and one service.

        `max_total_subunits` is required: the most this grant may ever have
        committed (reserved, claimed and charged purchases count; released,
        cancelled and denied ones do not). Never delegatable, no USD
        ceiling, no scope. Invalid input raises InvalidAuthorityInput before
        anything is written.
        """
        if not isinstance(account_id, str) or not account_id:
            raise InvalidAuthorityInput("account_id is required")
        if not isinstance(asset_code, str) or not ASSET_RE.fullmatch(asset_code):
            raise InvalidAuthorityInput("asset_code is malformed")
        if not isinstance(service_id, str) or not SERVICE_ID_RE.fullmatch(service_id):
            raise InvalidAuthorityInput("service_id is malformed")
        if (
            type(max_total_subunits) is not int
            or not 0 < max_total_subunits <= TRANSFER_LIMIT_MAX
        ):
            raise InvalidAuthorityInput(
                "max_total_subunits must be a positive integer number of subunits"
            )
        max_invocations = check_count(max_invocations, name="max_invocations", optional=True)
        grant_id = f"grant_{secrets.token_hex(6)}"
        now = datetime.now(timezone.utc)
        expires = expiry_after_days(now, expires_in_days)
        with transaction(self.db) as conn:
            if conn.execute(
                "SELECT 1 FROM accounts WHERE account_id=?", (account_id,)
            ).fetchone() is None:
                raise InvalidAuthorityInput("Unknown account")
            conn.execute(
                "INSERT INTO grants (grant_id, capability, scope, max_spend_usd, "
                "max_invocations, created_at, expires_at, created_by, account_id, "
                "delegatable, revocable) VALUES (?,?,'{}',NULL,?,?,?,?,?,0,1)",
                (
                    grant_id, BALANCE_PURCHASE_CAPABILITY, max_invocations,
                    now.isoformat(), expires, created_by, account_id,
                ),
            )
            conn.execute(
                "INSERT INTO purchase_grant_limits (grant_id, asset_code, service_id, "
                "max_total_subunits, created_at) VALUES (?,?,?,?,?)",
                (grant_id, asset_code, service_id, max_total_subunits, now.isoformat()),
            )
            result = {
                "grant_id": grant_id,
                "account_id": account_id,
                "capability": BALANCE_PURCHASE_CAPABILITY,
                "expires_at": expires,
            }
            if audit is not None:
                audit(conn, dict(result))
        return result

    @staticmethod
    def _purchase_row(conn: sqlite3.Connection, intent: dict[str, Any]) -> sqlite3.Row | None:
        return conn.execute(
            "SELECT * FROM purchase_authorizations WHERE account_id=? AND request_id=?",
            (intent["account_id"], intent["request_id"]),
        ).fetchone()

    @staticmethod
    def _purchase_view(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "outcome": row["state"],
            "reservation_id": row["reservation_id"],
            "grant_id": row["grant_id"],
            "reason": row["reason"],
            "operation_id": row["operation_id"],
        }

    @staticmethod
    def _purchase_audit(row: sqlite3.Row) -> dict[str, Any]:
        """Audit payload: identifiers and state only. No price, wallet or
        asset, so authority events reveal no balance information."""
        return {
            "reservation_id": row["reservation_id"],
            "account_id": row["account_id"],
            "execution_id": row["execution_id"],
            "request_id": row["request_id"],
            "intent_digest": row["intent_digest"],
            "service_id": row["service_id"],
            "grant_id": row["grant_id"],
            "state": row["state"],
            "reason": row["reason"],
        }

    @staticmethod
    def _purchase_grant_limit(
        conn: sqlite3.Connection, grant: sqlite3.Row
    ) -> sqlite3.Row | None:
        """The exact limit of a SUPPORTED purchase grant, else None.

        Supported means: created by create_purchase_grant (an exact subunit
        limit row for one asset and one service exists), not delegated and
        not delegatable, no legacy USD ceiling, empty scope. Any other form
        is refused, never used with some of its limits ignored."""
        if grant["capability"] != BALANCE_PURCHASE_CAPABILITY:
            return None
        if grant["parent_grant_id"] is not None or grant["delegatable"]:
            return None
        if grant["max_spend_usd"] is not None:
            return None
        try:
            if json.loads(grant["scope"] or "{}") != {}:
                return None
        except ValueError:
            return None
        return conn.execute(
            "SELECT * FROM purchase_grant_limits WHERE grant_id=?", (grant["grant_id"],)
        ).fetchone()

    @staticmethod
    def _purchase_committed(conn: sqlite3.Connection, grant_id: str) -> int:
        """Exact subunits committed under a grant (summed in Python)."""
        placeholders = ",".join("?" for _ in PURCHASE_COMMITTED_STATES)
        total = 0
        for row in conn.execute(
            "SELECT amount FROM purchase_authorizations "
            f"WHERE grant_id=? AND state IN ({placeholders})",
            (grant_id, *PURCHASE_COMMITTED_STATES),
        ):
            total += row["amount"]
        return total

    def _select_purchase_grant(
        self, conn: sqlite3.Connection, intent: dict[str, Any]
    ) -> tuple[str | None, str | None]:
        rows = conn.execute(
            "SELECT * FROM grants WHERE capability=? AND account_id=? "
            "AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) "
            "ORDER BY (expires_at IS NULL), expires_at ASC, created_at ASC",
            (BALANCE_PURCHASE_CAPABILITY, intent["account_id"], utc_now()),
        ).fetchall()
        unsupported = exhausted = False
        for grant in rows:
            limit = self._purchase_grant_limit(conn, grant)
            if limit is None:
                unsupported = True
                continue
            if (limit["asset_code"], limit["service_id"]) != (
                intent["asset_code"], intent["service_id"],
            ):
                continue
            if (
                grant["max_invocations"] is not None
                and grant["invocations_used"] >= grant["max_invocations"]
            ):
                exhausted = True
                continue
            committed = self._purchase_committed(conn, grant["grant_id"])
            if committed + intent["amount"] > limit["max_total_subunits"]:
                exhausted = True
                continue
            return grant["grant_id"], None
        if exhausted:
            return None, "grant_exhausted"
        if unsupported:
            return None, "unsupported_grant"
        return None, "no_active_grant"

    def _purchase_grant_active(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        grant = conn.execute(
            "SELECT * FROM grants WHERE grant_id=?", (row["grant_id"],)
        ).fetchone()
        if grant is None or grant["revoked_at"] is not None:
            return False
        if grant["expires_at"] is not None and grant["expires_at"] <= utc_now():
            return False
        if grant["account_id"] != row["account_id"]:
            return False
        limit = self._purchase_grant_limit(conn, grant)
        return limit is not None and (limit["asset_code"], limit["service_id"]) == (
            row["asset_code"], row["service_id"],
        )

    def _insert_purchase_row(
        self, conn: sqlite3.Connection, intent: dict[str, Any], digest: str, *,
        token_id: str | None, grant_id: str | None, state: str, reason: str | None,
    ) -> sqlite3.Row:
        now = utc_now()
        closed = now if state in ("cancelled", "denied") else None
        conn.execute(
            "INSERT INTO purchase_authorizations (reservation_id, account_id, request_id, "
            "intent_digest, execution_id, payer_account_id, service_id, offer_id, "
            "beneficiary_account_id, asset_code, amount, token_id, grant_id, state, "
            "reason, created_at, closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                f"pres_{secrets.token_hex(24)}", intent["account_id"], intent["request_id"],
                digest, intent["execution_id"], intent["payer_account_id"],
                intent["service_id"], intent["offer_id"], intent["beneficiary_account_id"],
                intent["asset_code"], intent["amount"], token_id, grant_id, state,
                reason, now, closed,
            ),
        )
        return self._purchase_row(conn, intent)

    def purchase_reserve(
        self, *, intent: Any, token_id: Any,
        audit: AuditHook | None = None,
        denial_audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Durably reserve purchase authority for one intent, before any hold.

        Idempotent per (account_id, request_id): the same intent returns the
        stored row whatever its state; another intent under the same id is a
        `conflict`. A new reservation needs, in one write transaction: not
        frozen, the token a valid `balance_purchase` token of exactly this
        account and execution, and a supported grant for this asset and
        service with room for the exact price. A refusal is recorded as a
        `denied` row (no grant, nothing consumed): the final answer for this
        intent, as for transfers."""
        intent = normalize_purchase_intent(intent)
        digest = purchase_digest(intent)
        if not isinstance(token_id, str) or not token_id:
            raise InvalidAuthorityInput("token_id is required")
        with transaction(self.db) as conn:
            existing = self._purchase_row(conn, intent)
            if existing is not None:
                if existing["intent_digest"] != digest:
                    return self._transfer_outcome("conflict")
                return self._purchase_view(existing)
            grant_id: str | None = None
            if self._frozen_under_lock(conn):
                denial: str | None = "frozen"
            elif not self._transfer_token_ok(
                conn, token_id, intent["account_id"], intent["execution_id"],
                capability=BALANCE_PURCHASE_CAPABILITY,
            ):
                denial = "invalid_credential"
            else:
                grant_id, denial = self._select_purchase_grant(conn, intent)
            if denial is not None:
                row = self._insert_purchase_row(
                    conn, intent, digest, token_id=token_id, grant_id=None,
                    state="denied", reason=denial,
                )
                self._restrictive_audit(
                    conn, denial_audit, self._purchase_audit(row),
                    action="purchase_reserve_denied",
                )
                return self._purchase_view(row)
            row = self._insert_purchase_row(
                conn, intent, digest, token_id=token_id, grant_id=grant_id,
                state="reserved", reason=None,
            )
            # Invocations are consumed at reservation and never returned.
            conn.execute(
                "UPDATE grants SET invocations_used = invocations_used + 1 WHERE grant_id = ?",
                (grant_id,),
            )
            if audit is not None:
                audit(conn, self._purchase_audit(row))
            return self._purchase_view(row)

    def purchase_claim(
        self, *, intent: Any,
        audit: AuditHook | None = None,
        denial_audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """The single-use authorization ordering point, after the price is
        held and BEFORE any fulfillment begins. For a `reserved` row,
        re-checks in one write transaction: not frozen, the reserving token
        still valid and bound, the grant still active and supported. Then
        `claimed` (fulfillment may begin; the purchase ends charged or
        released, never denied) or `denied` (durable; the hold may be
        voided). Any other state is returned unchanged."""
        intent = normalize_purchase_intent(intent)
        digest = purchase_digest(intent)
        with transaction(self.db) as conn:
            row = self._purchase_row(conn, intent)
            if row is None:
                return self._transfer_outcome("unknown")
            if row["intent_digest"] != digest:
                return self._transfer_outcome("conflict")
            if row["state"] != "reserved":
                return self._purchase_view(row)
            reason = None
            if self._frozen_under_lock(conn):
                reason = "frozen"
            elif not self._transfer_token_ok(
                conn, row["token_id"], row["account_id"], row["execution_id"],
                capability=BALANCE_PURCHASE_CAPABILITY,
            ):
                reason = "invalid_credential"
            elif not self._purchase_grant_active(conn, row):
                reason = "grant_inactive"
            now = utc_now()
            if reason is not None:
                conn.execute(
                    "UPDATE purchase_authorizations SET state='denied', reason=?, closed_at=? "
                    "WHERE reservation_id=? AND state='reserved'",
                    (reason, now, row["reservation_id"]),
                )
                row = self._purchase_row(conn, intent)
                self._restrictive_audit(
                    conn, denial_audit, self._purchase_audit(row),
                    action="purchase_claim_denied",
                )
                return self._purchase_view(row)
            conn.execute(
                "UPDATE purchase_authorizations SET state='claimed', claimed_at=? "
                "WHERE reservation_id=? AND state='reserved'",
                (now, row["reservation_id"]),
            )
            row = self._purchase_row(conn, intent)
            if audit is not None:
                audit(conn, self._purchase_audit(row))
            return self._purchase_view(row)

    def purchase_cancel(
        self, *, intent: Any, reason: Any, audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Cancel an UNCLAIMED reservation, durably (`reserved` ->
        `cancelled`; a tombstone for an id never seen). A claimed purchase
        is returned unchanged: it can only be completed or released."""
        intent = normalize_purchase_intent(intent)
        digest = purchase_digest(intent)
        if not isinstance(reason, str) or not _TRANSFER_REASON_RE.fullmatch(reason):
            raise InvalidAuthorityInput("reason must be a short lowercase code")
        with transaction(self.db) as conn:
            row = self._purchase_row(conn, intent)
            if row is None:
                row = self._insert_purchase_row(
                    conn, intent, digest, token_id=None, grant_id=None,
                    state="cancelled", reason=reason,
                )
            elif row["intent_digest"] != digest:
                return self._transfer_outcome("conflict")
            elif row["state"] == "reserved":
                conn.execute(
                    "UPDATE purchase_authorizations SET state='cancelled', reason=?, "
                    "closed_at=? WHERE reservation_id=? AND state='reserved'",
                    (reason, utc_now(), row["reservation_id"]),
                )
                row = self._purchase_row(conn, intent)
            else:
                return self._purchase_view(row)
            self._restrictive_audit(
                conn, audit, self._purchase_audit(row), action="purchase_cancel",
            )
            return self._purchase_view(row)

    def purchase_complete(
        self, *, intent: Any, operation_id: Any, audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Record Balance's capture for a CLAIMED purchase (charged). The
        price keeps counting against the grant. Idempotent for the same
        operation id; another operation id, or a released purchase, is a
        `conflict`."""
        intent = normalize_purchase_intent(intent)
        digest = purchase_digest(intent)
        if not isinstance(operation_id, str) or not _TRANSFER_OPERATION_RE.fullmatch(operation_id):
            raise InvalidAuthorityInput("operation_id is malformed")
        with transaction(self.db) as conn:
            row = self._purchase_row(conn, intent)
            if row is None:
                return self._transfer_outcome("unknown")
            if row["intent_digest"] != digest:
                return self._transfer_outcome("conflict")
            if row["state"] == "completed" and row["operation_id"] != operation_id:
                return self._transfer_outcome("conflict")
            if row["state"] == "released":
                return self._transfer_outcome("conflict")
            if row["state"] != "claimed":
                return self._purchase_view(row)
            conn.execute(
                "UPDATE purchase_authorizations SET state='completed', operation_id=?, "
                "closed_at=? WHERE reservation_id=? AND state='claimed'",
                (operation_id, utc_now(), row["reservation_id"]),
            )
            row = self._purchase_row(conn, intent)
            if audit is not None:
                audit(conn, self._purchase_audit(row))
            return self._purchase_view(row)

    def purchase_release(
        self, *, intent: Any, operation_id: Any, reason: Any,
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Release a CLAIMED purchase whose fulfillment the service durably
        confirmed as not done (failed, unsupported, no result). Balance has
        voided the hold (`operation_id` is that void); the price stops
        counting against the grant. The invocation stays consumed.

        Idempotent; a completed (charged) purchase is a `conflict`: a charge
        is never turned into a release. Unknown or ambiguous fulfillment is
        never released: Balance only calls this on a confirmed failure."""
        intent = normalize_purchase_intent(intent)
        digest = purchase_digest(intent)
        if not isinstance(operation_id, str) or not _TRANSFER_OPERATION_RE.fullmatch(operation_id):
            raise InvalidAuthorityInput("operation_id is malformed")
        if not isinstance(reason, str) or not _TRANSFER_REASON_RE.fullmatch(reason):
            raise InvalidAuthorityInput("reason must be a short lowercase code")
        with transaction(self.db) as conn:
            row = self._purchase_row(conn, intent)
            if row is None:
                return self._transfer_outcome("unknown")
            if row["intent_digest"] != digest:
                return self._transfer_outcome("conflict")
            if row["state"] == "completed":
                return self._transfer_outcome("conflict")
            if row["state"] == "released" and row["operation_id"] != operation_id:
                return self._transfer_outcome("conflict")
            if row["state"] != "claimed":
                return self._purchase_view(row)
            conn.execute(
                "UPDATE purchase_authorizations SET state='released', reason=?, "
                "operation_id=?, closed_at=? WHERE reservation_id=? AND state='claimed'",
                (reason, operation_id, utc_now(), row["reservation_id"]),
            )
            row = self._purchase_row(conn, intent)
            self._restrictive_audit(
                conn, audit, self._purchase_audit(row), action="purchase_release",
            )
            return self._purchase_view(row)

    def purchase_limits(self, grant_id: str) -> dict[str, Any] | None:
        """Exact limit and use of a purchase grant (owner tooling, tests)."""
        grant = self.db.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
        if grant is None:
            return None
        limit = self._purchase_grant_limit(self.db, grant)
        if limit is None:
            return None
        committed = self._purchase_committed(self.db, grant_id)
        return {
            "grant_id": grant_id,
            "asset_code": limit["asset_code"],
            "service_id": limit["service_id"],
            "max_total_subunits": limit["max_total_subunits"],
            "committed_subunits": committed,
            "remaining_subunits": max(0, limit["max_total_subunits"] - committed),
            "max_invocations": grant["max_invocations"],
            "invocations_used": grant["invocations_used"],
        }

    # -- metered activity (opt-in; see metered_authority.py) ---------------
    #
    # Only reachable through AuthService when `balance.account_metered` is
    # enabled, and then only from the Balance uid. Separate from transfers
    # and purchases: own capability, grants, limits, rows and audit events.

    def create_metered_grant(
        self,
        *,
        account_id: str,
        asset_code: str,
        service_id: str,
        max_total_subunits: int,
        max_invocations: int | None = None,
        expires_in_days: int | None = None,
        created_by: str = "OWNER",
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Owner-created `balance_metered` grant for one account, one asset
        and one service.

        `max_total_subunits` is required: the lifetime most this grant may
        ever have committed (open activities count their authorized maximum,
        settled ones the amount actually charged). Never delegatable, no USD
        ceiling, no scope. Invalid input raises InvalidAuthorityInput before
        anything is written."""
        if not isinstance(account_id, str) or not account_id:
            raise InvalidAuthorityInput("account_id is required")
        if not isinstance(asset_code, str) or not ASSET_RE.fullmatch(asset_code):
            raise InvalidAuthorityInput("asset_code is malformed")
        if not isinstance(service_id, str) or not SERVICE_ID_RE.fullmatch(service_id):
            raise InvalidAuthorityInput("service_id is malformed")
        if (
            type(max_total_subunits) is not int
            or not 0 < max_total_subunits <= TRANSFER_LIMIT_MAX
        ):
            raise InvalidAuthorityInput(
                "max_total_subunits must be a positive integer number of subunits"
            )
        max_invocations = check_count(max_invocations, name="max_invocations", optional=True)
        grant_id = f"grant_{secrets.token_hex(6)}"
        now = datetime.now(timezone.utc)
        expires = expiry_after_days(now, expires_in_days)
        with transaction(self.db) as conn:
            if conn.execute(
                "SELECT 1 FROM accounts WHERE account_id=?", (account_id,)
            ).fetchone() is None:
                raise InvalidAuthorityInput("Unknown account")
            conn.execute(
                "INSERT INTO grants (grant_id, capability, scope, max_spend_usd, "
                "max_invocations, created_at, expires_at, created_by, account_id, "
                "delegatable, revocable) VALUES (?,?,'{}',NULL,?,?,?,?,?,0,1)",
                (
                    grant_id, BALANCE_METERED_CAPABILITY, max_invocations,
                    now.isoformat(), expires, created_by, account_id,
                ),
            )
            conn.execute(
                "INSERT INTO metered_grant_limits (grant_id, asset_code, service_id, "
                "max_total_subunits, created_at) VALUES (?,?,?,?,?)",
                (grant_id, asset_code, service_id, max_total_subunits, now.isoformat()),
            )
            result = {
                "grant_id": grant_id,
                "account_id": account_id,
                "capability": BALANCE_METERED_CAPABILITY,
                "expires_at": expires,
            }
            if audit is not None:
                audit(conn, dict(result))
        return result

    @staticmethod
    def _metered_row(conn: sqlite3.Connection, intent: dict[str, Any]) -> sqlite3.Row | None:
        return conn.execute(
            "SELECT * FROM metered_authorizations WHERE account_id=? AND request_id=?",
            (intent["account_id"], intent["request_id"]),
        ).fetchone()

    @staticmethod
    def _metered_view(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "outcome": row["state"],
            "reservation_id": row["reservation_id"],
            "grant_id": row["grant_id"],
            "reason": row["reason"],
            "operation_id": row["operation_id"],
            "charged_amount": row["charged_amount"],
        }

    @staticmethod
    def _metered_outcome(outcome: str) -> dict[str, Any]:
        """An answer with no authorization row behind it (`conflict`, `unknown`)."""
        return {
            "outcome": outcome, "reservation_id": None, "grant_id": None,
            "reason": None, "operation_id": None, "charged_amount": None,
        }

    @staticmethod
    def _metered_audit(row: sqlite3.Row) -> dict[str, Any]:
        """Audit payload: identifiers and state only. No amount, cost, wallet
        or asset, so authority events reveal no balance information."""
        return {
            "reservation_id": row["reservation_id"],
            "account_id": row["account_id"],
            "execution_id": row["execution_id"],
            "request_id": row["request_id"],
            "intent_digest": row["intent_digest"],
            "service_id": row["service_id"],
            "grant_id": row["grant_id"],
            "state": row["state"],
            "reason": row["reason"],
        }

    @staticmethod
    def _metered_grant_limit(
        conn: sqlite3.Connection, grant: sqlite3.Row
    ) -> sqlite3.Row | None:
        """The exact limit of a SUPPORTED metered grant, else None: created by
        create_metered_grant, not delegated or delegatable, no legacy USD
        ceiling, empty scope. Any other form is refused, never used with
        some of its limits ignored."""
        if grant["capability"] != BALANCE_METERED_CAPABILITY:
            return None
        if grant["parent_grant_id"] is not None or grant["delegatable"]:
            return None
        if grant["max_spend_usd"] is not None:
            return None
        try:
            if json.loads(grant["scope"] or "{}") != {}:
                return None
        except ValueError:
            return None
        return conn.execute(
            "SELECT * FROM metered_grant_limits WHERE grant_id=?", (grant["grant_id"],)
        ).fetchone()

    @staticmethod
    def _metered_committed(conn: sqlite3.Connection, grant_id: str) -> int:
        """Exact subunits committed under a grant (summed in Python): the
        maximum of every open activity plus the charge of every settled one."""
        placeholders = ",".join("?" for _ in METERED_OPEN_STATES)
        total = 0
        for row in conn.execute(
            "SELECT max_amount FROM metered_authorizations "
            f"WHERE grant_id=? AND state IN ({placeholders})",
            (grant_id, *METERED_OPEN_STATES),
        ):
            total += row["max_amount"]
        for row in conn.execute(
            "SELECT charged_amount FROM metered_authorizations "
            "WHERE grant_id=? AND state='settled'",
            (grant_id,),
        ):
            total += row["charged_amount"]
        return total

    def _select_metered_grant(
        self, conn: sqlite3.Connection, intent: dict[str, Any]
    ) -> tuple[str | None, str | None]:
        rows = conn.execute(
            "SELECT * FROM grants WHERE capability=? AND account_id=? "
            "AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > ?) "
            "ORDER BY (expires_at IS NULL), expires_at ASC, created_at ASC",
            (BALANCE_METERED_CAPABILITY, intent["account_id"], utc_now()),
        ).fetchall()
        unsupported = exhausted = False
        for grant in rows:
            limit = self._metered_grant_limit(conn, grant)
            if limit is None:
                unsupported = True
                continue
            if (limit["asset_code"], limit["service_id"]) != (
                intent["asset_code"], intent["service_id"],
            ):
                continue
            if (
                grant["max_invocations"] is not None
                and grant["invocations_used"] >= grant["max_invocations"]
            ):
                exhausted = True
                continue
            committed = self._metered_committed(conn, grant["grant_id"])
            if committed + intent["max_amount"] > limit["max_total_subunits"]:
                exhausted = True
                continue
            return grant["grant_id"], None
        if exhausted:
            return None, "grant_exhausted"
        if unsupported:
            return None, "unsupported_grant"
        return None, "no_active_grant"

    def _metered_grant_active(self, conn: sqlite3.Connection, row: sqlite3.Row) -> bool:
        grant = conn.execute(
            "SELECT * FROM grants WHERE grant_id=?", (row["grant_id"],)
        ).fetchone()
        if grant is None or grant["revoked_at"] is not None:
            return False
        if grant["expires_at"] is not None and grant["expires_at"] <= utc_now():
            return False
        if grant["account_id"] != row["account_id"]:
            return False
        limit = self._metered_grant_limit(conn, grant)
        return limit is not None and (limit["asset_code"], limit["service_id"]) == (
            row["asset_code"], row["service_id"],
        )

    def _insert_metered_row(
        self, conn: sqlite3.Connection, intent: dict[str, Any], digest: str, *,
        token_id: str | None, grant_id: str | None, state: str, reason: str | None,
    ) -> sqlite3.Row:
        now = utc_now()
        closed = now if state in ("cancelled", "denied") else None
        conn.execute(
            "INSERT INTO metered_authorizations (reservation_id, account_id, request_id, "
            "intent_digest, execution_id, payer_account_id, service_id, quote_id, "
            "beneficiary_account_id, asset_code, max_amount, token_id, grant_id, state, "
            "reason, created_at, closed_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                f"mres_{secrets.token_hex(24)}", intent["account_id"], intent["request_id"],
                digest, intent["execution_id"], intent["payer_account_id"],
                intent["service_id"], intent["quote_id"], intent["beneficiary_account_id"],
                intent["asset_code"], intent["max_amount"], token_id, grant_id, state,
                reason, now, closed,
            ),
        )
        return self._metered_row(conn, intent)

    def metered_reserve(
        self, *, intent: Any, token_id: Any,
        audit: AuditHook | None = None,
        denial_audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Durably reserve metered authority for the authorized MAXIMUM of
        one intent, before any hold.

        Idempotent per (account_id, request_id): the same intent returns the
        stored row whatever its state; another intent under the same id is a
        `conflict`. A new reservation needs, in one write transaction: not
        frozen, the token a valid `balance_metered` token of exactly this
        account and execution, and a supported grant for this asset and
        service with room for the maximum. A refusal is recorded as a
        `denied` row (no grant, nothing consumed): the final answer for this
        intent."""
        intent = normalize_metered_intent(intent)
        digest = metered_digest(intent)
        if not isinstance(token_id, str) or not token_id:
            raise InvalidAuthorityInput("token_id is required")
        with transaction(self.db) as conn:
            existing = self._metered_row(conn, intent)
            if existing is not None:
                if existing["intent_digest"] != digest:
                    return self._metered_outcome("conflict")
                return self._metered_view(existing)
            grant_id: str | None = None
            if self._frozen_under_lock(conn):
                denial: str | None = "frozen"
            elif not self._transfer_token_ok(
                conn, token_id, intent["account_id"], intent["execution_id"],
                capability=BALANCE_METERED_CAPABILITY,
            ):
                denial = "invalid_credential"
            else:
                grant_id, denial = self._select_metered_grant(conn, intent)
            if denial is not None:
                row = self._insert_metered_row(
                    conn, intent, digest, token_id=token_id, grant_id=None,
                    state="denied", reason=denial,
                )
                self._restrictive_audit(
                    conn, denial_audit, self._metered_audit(row),
                    action="metered_reserve_denied",
                )
                return self._metered_view(row)
            row = self._insert_metered_row(
                conn, intent, digest, token_id=token_id, grant_id=grant_id,
                state="reserved", reason=None,
            )
            # Invocations are consumed at reservation and never returned.
            conn.execute(
                "UPDATE grants SET invocations_used = invocations_used + 1 WHERE grant_id = ?",
                (grant_id,),
            )
            if audit is not None:
                audit(conn, self._metered_audit(row))
            return self._metered_view(row)

    def metered_claim(
        self, *, intent: Any,
        audit: AuditHook | None = None,
        denial_audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """The single-use authorization ordering point, after the maximum is
        held and BEFORE any dispatch. For a `reserved` row, re-checks in one
        write transaction: not frozen, the reserving token still valid and
        bound, the grant still active and supported. Then `claimed` (work
        may be dispatched; the activity always ends `settled`, never denied)
        or `denied` (durable; the hold may be voided). Any other state is
        returned unchanged."""
        intent = normalize_metered_intent(intent)
        digest = metered_digest(intent)
        with transaction(self.db) as conn:
            row = self._metered_row(conn, intent)
            if row is None:
                return self._metered_outcome("unknown")
            if row["intent_digest"] != digest:
                return self._metered_outcome("conflict")
            if row["state"] != "reserved":
                return self._metered_view(row)
            reason = None
            if self._frozen_under_lock(conn):
                reason = "frozen"
            elif not self._transfer_token_ok(
                conn, row["token_id"], row["account_id"], row["execution_id"],
                capability=BALANCE_METERED_CAPABILITY,
            ):
                reason = "invalid_credential"
            elif not self._metered_grant_active(conn, row):
                reason = "grant_inactive"
            now = utc_now()
            if reason is not None:
                conn.execute(
                    "UPDATE metered_authorizations SET state='denied', reason=?, closed_at=? "
                    "WHERE reservation_id=? AND state='reserved'",
                    (reason, now, row["reservation_id"]),
                )
                row = self._metered_row(conn, intent)
                self._restrictive_audit(
                    conn, denial_audit, self._metered_audit(row),
                    action="metered_claim_denied",
                )
                return self._metered_view(row)
            conn.execute(
                "UPDATE metered_authorizations SET state='claimed', claimed_at=? "
                "WHERE reservation_id=? AND state='reserved'",
                (now, row["reservation_id"]),
            )
            row = self._metered_row(conn, intent)
            if audit is not None:
                audit(conn, self._metered_audit(row))
            return self._metered_view(row)

    def metered_cancel(
        self, *, intent: Any, reason: Any, audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Cancel an UNCLAIMED reservation, durably (`reserved` ->
        `cancelled`; a tombstone for an id never seen). A claimed activity
        is returned unchanged: it can only be settled."""
        intent = normalize_metered_intent(intent)
        digest = metered_digest(intent)
        if not isinstance(reason, str) or not _TRANSFER_REASON_RE.fullmatch(reason):
            raise InvalidAuthorityInput("reason must be a short lowercase code")
        with transaction(self.db) as conn:
            row = self._metered_row(conn, intent)
            if row is None:
                row = self._insert_metered_row(
                    conn, intent, digest, token_id=None, grant_id=None,
                    state="cancelled", reason=reason,
                )
            elif row["intent_digest"] != digest:
                return self._metered_outcome("conflict")
            elif row["state"] == "reserved":
                conn.execute(
                    "UPDATE metered_authorizations SET state='cancelled', reason=?, "
                    "closed_at=? WHERE reservation_id=? AND state='reserved'",
                    (reason, utc_now(), row["reservation_id"]),
                )
                row = self._metered_row(conn, intent)
            else:
                return self._metered_view(row)
            self._restrictive_audit(
                conn, audit, self._metered_audit(row), action="metered_cancel",
            )
            return self._metered_view(row)

    def metered_settle(
        self, *, intent: Any, operation_id: Any, charged_amount: Any,
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Record Balance's settlement of a CLAIMED activity: the capture (a
        positive charge) or void (zero) operation and the exact amount
        charged, 0 .. max_amount. From then on only the charge counts
        against the grant; the unused remainder is released. The invocation
        stays consumed.

        Bookkeeping: the funds were decided by Balance on the service's
        verified cost evidence. Idempotent for the same operation and
        amount; anything else for a settled row is a `conflict` (a recorded
        charge is never changed). Never grants anything."""
        intent = normalize_metered_intent(intent)
        digest = metered_digest(intent)
        if not isinstance(operation_id, str) or not _TRANSFER_OPERATION_RE.fullmatch(operation_id):
            raise InvalidAuthorityInput("operation_id is malformed")
        if (
            type(charged_amount) is not int
            or not 0 <= charged_amount <= intent["max_amount"]
        ):
            raise InvalidAuthorityInput(
                "charged_amount must be an integer from 0 to the authorized maximum"
            )
        with transaction(self.db) as conn:
            row = self._metered_row(conn, intent)
            if row is None:
                return self._metered_outcome("unknown")
            if row["intent_digest"] != digest:
                return self._metered_outcome("conflict")
            if row["state"] == "settled":
                if (row["operation_id"], row["charged_amount"]) != (operation_id, charged_amount):
                    return self._metered_outcome("conflict")
                return self._metered_view(row)
            if row["state"] != "claimed":
                return self._metered_view(row)
            conn.execute(
                "UPDATE metered_authorizations SET state='settled', operation_id=?, "
                "charged_amount=?, closed_at=? WHERE reservation_id=? AND state='claimed'",
                (operation_id, charged_amount, utc_now(), row["reservation_id"]),
            )
            row = self._metered_row(conn, intent)
            # Settlement only ever reduces committed authority: recorded even
            # if its audit event cannot be written (an explicit gap instead).
            self._restrictive_audit(
                conn, audit, self._metered_audit(row), action="metered_settle",
            )
            return self._metered_view(row)

    def metered_limits(self, grant_id: str) -> dict[str, Any] | None:
        """Exact limit and use of a metered grant (owner tooling, tests)."""
        grant = self.db.execute("SELECT * FROM grants WHERE grant_id=?", (grant_id,)).fetchone()
        if grant is None:
            return None
        limit = self._metered_grant_limit(self.db, grant)
        if limit is None:
            return None
        committed = self._metered_committed(self.db, grant_id)
        return {
            "grant_id": grant_id,
            "asset_code": limit["asset_code"],
            "service_id": limit["service_id"],
            "max_total_subunits": limit["max_total_subunits"],
            "committed_subunits": committed,
            "remaining_subunits": max(0, limit["max_total_subunits"] - committed),
            "max_invocations": grant["max_invocations"],
            "invocations_used": grant["invocations_used"],
        }

    # -- trusted commits ---------------------------------------------------

    def mark_commit_trusted(
        self, *, sha: str, ref: str, marked_by: str, note: str = "",
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Record that the OWNER reviewed this commit and would restore to it.

        A push is evidence that the agent wrote something; it is not evidence that
        the something is safe. Only this call creates a recovery point.
        """
        if not re.fullmatch(r"[0-9a-f]{40}", sha):
            raise ValueError("sha must be a full 40-character hex commit id")
        with transaction(self.db) as conn:
            conn.execute(
                "INSERT INTO trusted_commits (sha, ref, marked_at, marked_by, note) "
                "VALUES (?,?,?,?,?) ON CONFLICT(sha) DO UPDATE SET "
                "marked_at=excluded.marked_at, marked_by=excluded.marked_by, "
                "note=excluded.note, revoked_at=NULL",
                (sha, ref, utc_now(), marked_by, note),
            )
            if audit is not None:
                audit(conn, {"sha": sha, "ref": ref, "marked_at": utc_now()})
        return {"sha": sha, "ref": ref, "marked_at": utc_now()}

    def revoke_commit_trust(
        self, sha: str, reason: str, *, audit: AuditHook | None = None
    ) -> bool:
        """Withdraw a trust mark -- used when bisection shows a commit that was
        marked trusted actually post-dates the injection point."""
        with transaction(self.db) as conn:
            ok = conn.execute(
                "UPDATE trusted_commits SET revoked_at=?, "
                "note=COALESCE(note,'')||' | revoked: '||? WHERE sha=? AND revoked_at IS NULL",
                (utc_now(), reason, sha),
            ).rowcount > 0
            self._restrictive_audit(
                conn, audit, {"sha": sha, "reason": reason, "ok": ok},
                action="revoke_commit_trust",
            )
            return ok

    def trusted_commits(self, *, before: str | None = None, limit: int = 50) -> list[dict[str, Any]]:
        """Trust marks, newest first.

        `before` restricts to marks made before a timestamp -- which is exactly
        the recovery query: given the injection point found by bisecting the
        fetch log, what is the newest commit trusted before it?
        """
        clauses = ["revoked_at IS NULL"]
        params: list[Any] = []
        if before:
            clauses.append("marked_at < ?")
            params.append(before)
        rows = self.db.execute(
            f"SELECT * FROM trusted_commits WHERE {' AND '.join(clauses)} "
            "ORDER BY marked_at DESC LIMIT ?",
            (*params, limit),
        ).fetchall()
        return [dict(row) for row in rows]

    # -- usage accounting ------------------------------------------------

    def _window_start(self, window: str) -> str | None:
        seconds = parse_window(window)
        if seconds is None:
            return None
        return (datetime.now(timezone.utc) - timedelta(seconds=seconds)).isoformat()

    def _settled(self, conn: sqlite3.Connection, capability: str, meter: str, window: str) -> float:
        start = self._window_start(window)
        if start is None:
            row = conn.execute(
                "SELECT COALESCE(SUM(amount),0) AS total FROM usage_events "
                "WHERE capability=? AND meter=?",
                (capability, meter),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT COALESCE(SUM(amount),0) AS total FROM usage_events "
                "WHERE capability=? AND meter=? AND ts >= ?",
                (capability, meter, start),
            ).fetchone()
        return float(row["total"])

    def _expire_stale_reservations(self, conn: sqlite3.Connection) -> int:
        cutoff = (
            datetime.now(timezone.utc) - timedelta(seconds=RESERVATION_TTL_SECONDS)
        ).isoformat()
        count = conn.execute(
            "UPDATE reservations SET state='expired', settled_at=? "
            "WHERE state='open' AND capability != 'infer' AND created_at < ?",
            (utc_now(), cutoff),
        ).rowcount
        if count:
            log.warning(
                "expired %d stale reservation(s); a proxy died mid-request or a "
                "request outlived RESERVATION_TTL_SECONDS", count
            )
        return count

    def _open_reserved(self, conn: sqlite3.Connection, capability: str) -> float:
        row = conn.execute(
            "SELECT COALESCE(SUM(amount_usd),0) AS total FROM reservations "
            "WHERE capability=? AND state='open'",
            (capability,),
        ).fetchone()
        return float(row["total"])

    def _resolve_reservation_identity(
        self, conn: sqlite3.Connection, *,
        token_id: str, capability: str,
    ) -> dict[str, str]:

        row = conn.execute(
            "SELECT * FROM tokens WHERE token_id=?",
            (token_id,),
        ).fetchone()

        if (
            row is None
            or row["revoked_at"] is not None
            or row["expires_at"] <= utc_now()
            or row["capability"] != capability
        ):
            raise ValueError("Invalid reservation credential")

        validate_credential_binding(
            conn,
            account_id=row["account_id"],
            execution_id=row["execution_id"],
        )

        return {
            "account_id": row["account_id"],
            "execution_id": row["execution_id"],
        }

    def reserve(
        self, *, capability: str, amount_usd: float, detail: dict[str, Any] | None = None,
        account_id: str | None = None,
        token_id: str | None = None
    ) -> dict[str, Any]:
        """Atomically claim budget before a spend is made.

        The whole check-and-claim runs inside one BEGIN IMMEDIATE, and open
        reservations count as spent. Without both properties, four concurrent
        requests -- which is exactly what a sub-agent swarm produces -- each
        read the same remaining budget and collectively blow the cap.

        The freeze check is in the same transaction. Reading the state before
        BEGIN IMMEDIATE left a window in which a freeze could commit between
        the read and the insert, and the reservation was then granted while
        frozen. A freeze committed before this transaction now denies it; a
        freeze committed after it is caught by `claim_reservation`, which
        re-checks the state, so a reservation is never permission to dispatch
        after a freeze. Neither can recall an action already dispatched.

        `amount_usd` must be a finite non-negative number (zero allowed); an
        invalid amount raises InvalidAuthorityInput before any read or write.
        """
        amount_usd = check_amount(amount_usd, name="amount_usd")

        if capability in EXACT_LIMIT_CAPABILITIES:
            # Transfer and purchase grants are used only by transfer_reserve
            # and purchase_reserve, with their exact subunit limits. The
            # legacy USD budget path never reads, counts against or consumes
            # them, writes no reservation and consumes no invocation.
            return {
                "granted": False, "reservation_id": None,
                "reason": "unsupported_grant", "remaining_usd": 0.0, "window": "",
                "grant_id": None,
            }

        limits = self.limits.get(capability, Limits())

        with transaction(self.db) as conn:
            # Authoritative, under the write lock. Only FROZEN denies here, as
            # before; a THROTTLED state (expired or not) does not, so the
            # throttle-expiry write in system_state() is not needed.
            state = conn.execute(
                "SELECT value FROM system_state WHERE key='state'"
            ).fetchone()
            if state is None or state["value"] == STATE_FROZEN:
                # A missing state row fails closed, as in claim_reservation
                # and refresh_access_tokens.
                return {
                    "granted": False, "reservation_id": None,
                    "reason": "frozen", "remaining_usd": 0.0, "window": "",
                    "grant_id": None,
                }

            if token_id is not None:
                try:
                    identity = self._resolve_reservation_identity(
                        conn,
                        token_id=token_id,
                        capability=capability,
                    )
                    account_id = identity["account_id"]
                except ValueError:
                    return {
                        "granted": False,
                        "reservation_id": None,
                        "reason": "invalid_credential",
                        "remaining_usd": 0.0,
                        "window": "",
                        "grant_id": None,
                    }

            self._expire_stale_reservations(conn)

            if limits.max_concurrent is not None:
                open_count = conn.execute(
                    "SELECT COUNT(*) AS n FROM reservations WHERE capability=? AND state='open'",
                    (capability,),
                ).fetchone()["n"]
                if open_count >= limits.max_concurrent:
                    return {
                        "granted": False, "reservation_id": None,
                        "reason": "max_concurrent", "remaining_usd": 0.0,
                        "window": f"concurrent:{limits.max_concurrent}",
                        "grant_id": None,
                    }

            # The grant is the narrower of the two constraints and is checked
            # first: a capability with no grant and no standing entitlement is
            # denied before any config ceiling is even consulted.
            grant_id, grant_denial = self._select_grant(
                conn, capability, amount_usd,
                account_id=account_id,
            )
            if grant_denial is not None:
                return {
                    "granted": False, "reservation_id": None,
                    "reason": grant_denial, "remaining_usd": 0.0,
                    "window": "grant", "grant_id": None,
                }

            reserved = self._open_reserved(conn, capability)
            for window, cap in limits.budgets:
                committed = self._settled(conn, capability, "usd", window) + reserved
                if committed + amount_usd > cap:
                    return {
                        "granted": False, "reservation_id": None,
                        "reason": "budget_exceeded",
                        "remaining_usd": max(0.0, cap - committed),
                        "window": window, "grant_id": None,
                    }

            reservation_id = f"res_{secrets.token_hex(32)}"
            conn.execute(
                "INSERT INTO reservations (reservation_id, capability, amount_usd, state, "
                "detail, created_at, grant_id) VALUES (?,?,?,'open',?,?,?)",
                (
                    reservation_id, capability, amount_usd,
                    json.dumps(detail or {}, sort_keys=True, default=str), utc_now(),
                    grant_id,
                ),
            )
            # Invocations are consumed at reservation, not settlement: a
            # request that is issued and then abandoned still used the grant.
            if grant_id is not None:
                for ancestor in self._grant_chain(conn, grant_id):
                    conn.execute(
                        "UPDATE grants SET invocations_used = invocations_used + 1 "
                        "WHERE grant_id = ?",
                        (ancestor["grant_id"],),
                    )

            smallest = min(
                (cap - self._settled(conn, capability, "usd", w) - reserved - amount_usd
                 for w, cap in limits.budgets),
                default=0.0,
            )

        return {
            "granted": True, "reservation_id": reservation_id,
            "reason": "ok", "remaining_usd": max(0.0, smallest), "window": "",
            "grant_id": grant_id,
        }

    def claim_reservation(
        self, reservation_id: str, *,
        expected_model: str,
        max_output_tokens: int,
        required_usd: float,
    ) -> dict[str, Any]:
        if not isinstance(expected_model, str) or not expected_model:
            return {"ok": False}
        try:
            check_count(max_output_tokens, name="max_output_tokens", minimum=1)
            required_usd = check_amount(required_usd, name="required_usd")
        except InvalidAuthorityInput:
            return {"ok": False}

        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT * FROM reservations "
                "WHERE reservation_id=? AND capability='infer' "
                "AND state='open' AND claimed_at IS NULL",
                (reservation_id,),
            ).fetchone()

            if row is None:
                return {"ok": False}

            if row["grant_id"] is not None:
                if not self._grant_chain(conn, row["grant_id"]):
                    return {"ok": False}

            detail = json.loads(row["detail"])

            state = conn.execute(
                "SELECT * FROM system_state WHERE key='state'"
            ).fetchone()

            if state is None or state["value"] == STATE_FROZEN:
                return {"ok": False}

            now = utc_now()

            token = conn.execute(
                "SELECT * FROM tokens WHERE token_id=?",
                (detail.get("token_id"),),
            ).fetchone()

            if (
                token is None
                or token["revoked_at"] is not None
                or token["expires_at"] <= now
                or token["capability"] != "infer"
                or token["agent_id"] != detail.get("agent_id")
            ):
                return {"ok": False}


            if (
                detail.get("model") != expected_model
                or max_output_tokens > detail.get("max_tokens", 0)
                or required_usd > row["amount_usd"]
                or not detail.get("agent_id")
                or not detail.get("token_id")
            ):
                return {"ok": False}

            changed = conn.execute(
                "UPDATE reservations SET claimed_at=? "
                "WHERE reservation_id=? AND claimed_at IS NULL",
                (utc_now(), reservation_id),
            ).rowcount

        return {"ok": changed == 1}

    def settle(
        self, reservation_id: str, actual_usd: float,
        *, expected_model: str | None = None,
        audit: AuditHook | None = None,
    ) -> dict[str, Any]:
        """Convert a reservation into real recorded spend.

        `audit` is called only when spend is actually recorded, not for a
        repeated settlement of the same amount or a refused one.

        `actual_usd` must be a finite non-negative number (zero allowed);
        otherwise InvalidAuthorityInput is raised before anything is read or
        written. It is not capped at the reserved amount: real spend that
        exceeded the reservation is still recorded, as before.
        """
        actual_usd = check_amount(actual_usd, name="actual_usd")
        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT * FROM reservations WHERE reservation_id=?", (reservation_id,)
            ).fetchone()
            if row is None:
                return {"ok": False, "reason": "unknown_reservation"}
            detail = json.loads(row["detail"])

            if expected_model is not None:
                detail = json.loads(row["detail"])
                if row["capability"] != "infer":
                    return {"ok": False, "reason": "capability_mismatch"}
                if detail.get("model") != expected_model:
                    return {"ok": False, "reason": "model_mismatch"}
                if row["state"] not in ("open", "settled"):
                    return {"ok": False, "reason": "invalid_reservation_state"}

            if row["state"] == "settled":
                if row["settled_usd"] != actual_usd:
                    return {
                        "ok": False,
                        "reason": "settlement_amount_conflict",
                    }
                return {
                    "ok": True,
                    "capability": row["capability"],
                    "settled_usd": row["settled_usd"],
                    "already_settled": True,
                    "grant_id": row["grant_id"],
                }

            if row["state"] != "open":
                # An expired reservation still settles: the money was really
                # spent, and dropping it would under-report the budget.
                log.warning(
                    "settling reservation %s in state %s", reservation_id, row["state"]
                )
            conn.execute(
                "UPDATE reservations SET state='settled', settled_usd=?, settled_at=? "
                "WHERE reservation_id=?",
                (actual_usd, utc_now(), reservation_id),
            )
            conn.execute(
                "INSERT INTO usage_events (capability, meter, amount, ts, detail, grant_id) "
                "VALUES (?,?,?,?,?,?)",
                (
                    row["capability"], "usd", actual_usd, utc_now(),
                    row["detail"], row["grant_id"],
                ),
            )
            if audit is not None:
                audit(conn, {
                    "reservation_id": reservation_id,
                    "capability": row["capability"],
                    "settled_usd": actual_usd,
                    "grant_id": row["grant_id"],
                })
        return {
            "ok": True, "capability": row["capability"],
            "settled_usd": actual_usd, "grant_id": row["grant_id"],
        }

    def pending_inference_reservations(
        self, older_than_seconds: int = 300
    ) -> list[dict[str, Any]]:
        cutoff = (
            datetime.now(timezone.utc)
            - timedelta(seconds=older_than_seconds)
        ).isoformat()

        rows = self.db.execute(
            "SELECT reservation_id, amount_usd, detail, created_at "
            "FROM reservations "
            "WHERE capability='infer' AND state='open' "
            "AND created_at < ? ORDER BY created_at",
            (cutoff,),
        ).fetchall()

        return [dict(row) for row in rows]

    def release(self, reservation_id: str) -> dict[str, Any]:
        """Cancel a reservation that never became a charge (request rejected
        upstream, client disconnected before any tokens were produced)."""
        with transaction(self.db) as conn:
            changed = conn.execute(
                "UPDATE reservations SET state='released', settled_at=? "
                "WHERE reservation_id=? AND state='open' AND claimed_at IS NULL",
                (utc_now(), reservation_id),
            ).rowcount
        return {"ok": changed > 0}

    def consume_rate(self, *, capability: str, meter: str, cost: float = 1.0) -> dict[str, Any]:
        """Atomically consume from a non-monetary meter (requests, fetches,
        novel domains, capability requests).

        `cost` must be finite and non-negative: a negative cost used to be
        inserted as negative usage and so freed rate budget.
        """
        cost = check_amount(cost, name="cost")
        limits = self.limits.get(capability, Limits())
        specs = limits.rate_specs(meter)

        with transaction(self.db) as conn:
            # Authoritative, under the write lock, as in reserve(). The state
            # used to be read before BEGIN IMMEDIATE, so a freeze committed in
            # between still let this consumption through. Only FROZEN denies,
            # as before; a missing state row fails closed.
            if self._frozen_under_lock(conn):
                return {"allowed": False, "reason": "frozen", "meter": meter, "window": ""}
            for window, cap in specs:
                used = self._settled(conn, capability, meter, window)
                if used + cost > cap:
                    return {
                        "allowed": False, "reason": "rate_exceeded",
                        "meter": meter, "window": window,
                        "used": used, "cap": cap,
                    }
            conn.execute(
                "INSERT INTO usage_events (capability, meter, amount, ts) VALUES (?,?,?,?)",
                (capability, meter, cost, utc_now()),
            )
        return {"allowed": True, "reason": "ok", "meter": meter, "window": ""}

    def record_meter(self, *, capability: str, meter: str, amount: float = 1.0) -> None:
        """Record without enforcing (denial counters, observational meters).

        `amount` must be finite and non-negative. Usage rows are summed by
        every budget and rate check, including the `usd` meter, so a negative
        amount here would have reduced recorded spend.
        """
        amount = check_amount(amount, name="amount")
        with transaction(self.db) as conn:
            conn.execute(
                "INSERT INTO usage_events (capability, meter, amount, ts) VALUES (?,?,?,?)",
                (capability, meter, amount, utc_now()),
            )

    def usage_summary(self) -> dict[str, Any]:
        """Everything the dashboard needs to render the facts panel."""
        out: dict[str, Any] = {"state": self.system_state(), "capabilities": {}}
        with transaction(self.db, immediate=False) as conn:
            for capability, limits in self.limits.items():
                entry: dict[str, Any] = {"budgets": [], "rates": {}}
                for window, cap in limits.budgets:
                    used = self._settled(conn, capability, "usd", window)
                    reserved = self._open_reserved(conn, capability)
                    entry["budgets"].append(
                        {
                            "window": window, "cap_usd": cap,
                            "used_usd": round(used, 6),
                            "reserved_usd": round(reserved, 6),
                            "remaining_usd": round(max(0.0, cap - used - reserved), 6),
                            "fraction": round((used + reserved) / cap, 4) if cap else 0.0,
                        }
                    )
                for meter, specs in (limits.rates or {}).items():
                    entry["rates"][meter] = [
                        {
                            "window": window, "cap": cap,
                            "used": self._settled(conn, capability, meter, window),
                        }
                        for window, cap in specs
                    ]
                out["capabilities"][capability] = entry
        return out
