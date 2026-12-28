"""Balance & Transactions, Phase 1: local authoritative monetary store.

A standalone SQLite double-entry ledger. No network, no live data and no
integration with the Gateway. Committed events can be sent to the Trusted Log
afterwards by the opt-in delivery in delivery.py; the store itself never waits
on, or depends on, the log. Account-scoped READS can be bound to verified
Account & Authority identity by the opt-in, read-only interface in
account_reads.py (on a connection from open_read_only); no monetary operation
is reachable through it.
It is meant to be the only authoritative monetary store in this design; its
database is a logical, separate file, not a new deployed service.

Trust model (read this first)
-----------------------------
Every method takes a `TrustedCaller`. The store TRUSTS that context: it does
not authenticate anyone. Its checks (capabilities, "the payer's owner is the
caller") are scoping rules that a future service boundary must back with
verified identity and authorization. Nothing here is complete auth security.

Amounts
-------
Exact integers of subunits (see amounts.py). An asset's precision is fixed
when it is defined (approved initial precision: 9 decimal places). No floats,
no rounding, no arithmetic in SQL.

Accounts and balances
---------------------
* `agent` and `system` accounts: posted >= 0, 0 <= held <= posted, so
  available = posted - held >= 0. No overdraft, debt, subsidy or negative
  exception exists; these are enforced in Python before every write and again
  by CHECK constraints in the schema.
* one `issuance` contra account per asset, created with the asset. It is
  debited only by an explicit, authorized issuance (and credited only by a
  referenced compensation of one). Its balance is -(outstanding supply), never
  below -max_supply. It never holds funds and can never pay a transfer or
  hold, so no internal operation creates money.

Semantics:

* posted    - net of committed postings (credits - debits).
* held      - sum of the remaining amounts of OPEN holds on the account.
* available - posted - held. Transfers and new holds need amount <= available.

A hold is represented once: a `holds` row plus the materialized `held`
counter. It moves no money. Capture (single, possibly partial) posts the
captured amount from payer to the hold's payee and releases the whole hold;
the uncaptured rest becomes available again. Void releases the whole hold.
Both are terminal.

History
-------
Operations, postings, posting lines, accounts and assets are immutable
(triggers refuse UPDATE and DELETE). Holds can only move from `open` to a
terminal status. Corrections are new `compensate` operations that reference
the original and post the reverse entry; they need the reversed party to have
the funds available (no negative balance is ever created by a correction).

Idempotency
-----------
Each monetary request carries a caller-supplied `request_id`, scoped to the
trusted initiator (`TrustedCaller.principal`), and a digest of the normalized
request. The same request again returns the original stored receipt with no
new posting or event; a different request under the same id is refused.
Refused requests are not recorded and may be retried.

Events
------
Every committed operation writes one event into the local `audit_outbox` in
the same transaction. So does every metered incident, when it is opened and
when it is resolved (metered_events.py), and every recorded or held external
receipt observation (external_schema.py). Delivery to the Trusted Log is
separate, post-commit and opt-in (delivery.py); a delivery failure never
changes ledger state.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from common.dbutil import connect, transaction, utc_now
from common.external_receipt_events import EXTERNAL_EVENT_TYPES
from common.metered_incident_events import INCIDENT_EVENT_TYPES

from . import outbox
from .external_schema import (
    _immutable,
    _no_replace,
    EXTERNAL_FUNDING_PREFIX,
    EXTERNAL_INCOME_CATEGORY,
    EXTERNAL_REF_MAPPING,
    EXTERNAL_REF_RECEIPT,
    EXTERNAL_SCHEMA_STATEMENTS,
    RESERVED_REF_KEYS,
    check_external_credit,
    funding_ref_for,
    is_reserved_category,
    link_credit,
    read_external_snapshot,
    record_reservation_floor,
    refresh_external_guards,
    require_non_agent,
    verify_external_records,
)
from .metered_events import verify_incident_events
from .metered_schema import (
    METERED_SCHEMA_STATEMENTS,
    apply_metered_additions,
    require_metered_format,
)
from .purchase_schema import PURCHASE_SCHEMA_STATEMENTS
from .transfer_schema import RECONCILE_SCHEMA_STATEMENTS, TRANSFER_SCHEMA_STATEMENTS
from .amounts import (
    DEFAULT_PRECISION,
    SQLITE_INT_MAX,
    check_amount,
    check_precision,
    checked_add,
)
from .errors import (
    AmountError,
    CompensationRefused,
    DuplicateFunding,
    HoldNotOpen,
    IdempotencyConflict,
    InsufficientFunds,
    InvalidRequest,
    LedgerInvariantError,
    NotAuthorized,
    NotFound,
    SchemaError,
    SetupConflict,
    SupplyLimitExceeded,
)

SCHEMA_VERSION = 7

# The partial indexes and the selectors must agree, including outstanding
# Auth acknowledgements for otherwise terminal requests.
_PENDING = {
    "transfer": "(state NOT IN ('completed', 'cancelled', 'denied') "
                "OR (state = 'completed' AND auth_finalized = 0))",
    "purchase": "(state NOT IN ('completed', 'failed', 'cancelled', 'denied') "
                "OR (state IN ('completed', 'failed') AND auth_finalized = 0))",
}


def _ensure_batch_schema(conn: sqlite3.Connection) -> None:
    for kind, pending in _PENDING.items():
        # An existing current-format cursor has no frozen round yet.
        table = f"{kind}_reconcile_cursor"
        if not any(row[1] == "round_end" for row in conn.execute(f"PRAGMA table_info({table})")):
            conn.execute(f"ALTER TABLE {table} ADD COLUMN round_end "
                         "INTEGER NOT NULL DEFAULT 0 CHECK (round_end >= 0)")
        # As in metered recovery, equal partial-index keys are ordered by
        # rowid. Both ends of a round can be sought in this one range.
        conn.execute(f"DROP INDEX IF EXISTS ix_{kind}_pending")
        conn.execute(f"CREATE INDEX IF NOT EXISTS ix_{kind}_pending_order "
                     f"ON {kind}_requests({pending}) WHERE {pending} = 1")


KIND_AGENT = "agent"
KIND_SYSTEM = "system"
KIND_ISSUANCE = "issuance"
OPENABLE_KINDS = (KIND_AGENT, KIND_SYSTEM)

#: Store-level capabilities of a trusted caller context.
CAP_SETUP = "setup"      # define assets, open accounts
CAP_ISSUE = "issue"      # issue against an authorized funding operation
CAP_CORRECT = "correct"  # post referenced compensations
CAP_SYSTEM = "system"    # act on / read any account (future system services)
#: Report observations of external incoming funds through a bound channel.
CAP_EXTERNAL_OBSERVE = "external_observe"
#: Approve the issuance of a confirmed external receipt (with CAP_ISSUE).
CAP_EXTERNAL_APPROVE = "external_approve"
ALL_CAPABILITIES = frozenset({
    CAP_SETUP, CAP_ISSUE, CAP_CORRECT, CAP_SYSTEM, CAP_EXTERNAL_OBSERVE, CAP_EXTERNAL_APPROVE,
})

OP_ISSUE = "issue"
OP_TRANSFER = "transfer"
OP_HOLD = "hold"
OP_CAPTURE = "capture"
OP_VOID = "void"
OP_COMPENSATE = "compensate"
POSTING_OPS = frozenset({OP_ISSUE, OP_TRANSFER, OP_CAPTURE, OP_COMPENSATE})
COMPENSABLE_OPS = frozenset({OP_ISSUE, OP_TRANSFER, OP_CAPTURE})

EVENT_TYPES = {
    OP_ISSUE: "balance.issued",
    OP_TRANSFER: "balance.transferred",
    OP_HOLD: "balance.hold_placed",
    OP_CAPTURE: "balance.hold_captured",
    OP_VOID: "balance.hold_voided",
    OP_COMPENSATE: "balance.compensated",
}
EVENT_ASSET_DEFINED = "balance.asset_defined"
EVENT_ACCOUNT_OPENED = "balance.account_opened"
SETUP_EVENT_TYPES = frozenset({EVENT_ASSET_DEFINED, EVENT_ACCOUNT_OPENED})

ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:\-]{0,127}$")
ASSET_RE = re.compile(r"^[A-Z][A-Z0-9_]{1,31}$")
CATEGORY_RE = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)*$")
MAX_CATEGORY_LEN = 64
MAX_REFS = 16
ISSUANCE_PREFIX = "issuance:"


def issuance_account_id(asset_code: str) -> str:
    return f"{ISSUANCE_PREFIX}{asset_code}"


def _asset_source_id(asset_code: str) -> str:
    """Source of the asset-defined event id (see outbox.event_id_for)."""
    return f"asset:{asset_code}"


def _account_source_id(account_id: str) -> str:
    """Source of the account-opened event id (see outbox.event_id_for)."""
    return f"account:{account_id}"


# --------------------------------------------------------------------------
# Schema
# --------------------------------------------------------------------------


SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE assets (
        asset_code  TEXT PRIMARY KEY,
        precision   INTEGER NOT NULL
                    CHECK (typeof(precision) = 'integer' AND precision BETWEEN 0 AND 18),
        max_supply  INTEGER NOT NULL
                    CHECK (typeof(max_supply) = 'integer' AND max_supply > 0),
        created_at  TEXT NOT NULL,
        created_by  TEXT NOT NULL
    )
    """,
    *_immutable("assets"),
    """
    CREATE TABLE accounts (
        account_id  TEXT PRIMARY KEY,
        asset_code  TEXT NOT NULL REFERENCES assets(asset_code),
        kind        TEXT NOT NULL CHECK (kind IN ('agent', 'system', 'issuance')),
        owner_ref   TEXT NOT NULL,
        created_at  TEXT NOT NULL,
        created_by  TEXT NOT NULL
    )
    """,
    "CREATE UNIQUE INDEX ux_accounts_issuance ON accounts(asset_code) WHERE kind = 'issuance'",
    *_immutable("accounts"),
    # Materialized balances. Updated by the store only, always to a value
    # computed in Python; the CHECKs are a second line of defence.
    """
    CREATE TABLE balances (
        account_id        TEXT PRIMARY KEY REFERENCES accounts(account_id),
        kind              TEXT NOT NULL CHECK (kind IN ('agent', 'system', 'issuance')),
        posted            INTEGER NOT NULL CHECK (typeof(posted) = 'integer'),
        held              INTEGER NOT NULL CHECK (typeof(held) = 'integer' AND held >= 0),
        last_operation_id TEXT,
        updated_at        TEXT NOT NULL,
        CHECK (kind = 'issuance' OR (posted >= 0 AND held <= posted)),
        CHECK (kind != 'issuance' OR (posted <= 0 AND held = 0))
    )
    """,
    """
    CREATE TRIGGER balances_kind_matches_account BEFORE INSERT ON balances
    WHEN NEW.kind IS NOT (SELECT kind FROM accounts WHERE account_id = NEW.account_id)
    BEGIN SELECT RAISE(ABORT, 'balances.kind must match the account'); END
    """,
    """
    CREATE TRIGGER balances_identity_immutable BEFORE UPDATE OF account_id, kind ON balances
    BEGIN SELECT RAISE(ABORT, 'balances identity is immutable'); END
    """,
    """
    CREATE TRIGGER balances_no_delete BEFORE DELETE ON balances
    BEGIN SELECT RAISE(ABORT, 'balances rows cannot be deleted'); END
    """,
    """
    CREATE TABLE operations (
        seq                      INTEGER PRIMARY KEY AUTOINCREMENT,
        operation_id             TEXT NOT NULL UNIQUE,
        initiator                TEXT NOT NULL,
        request_id               TEXT NOT NULL,
        request_digest           TEXT NOT NULL,
        op_type                  TEXT NOT NULL CHECK (op_type IN
                                 ('issue', 'transfer', 'hold', 'capture', 'void', 'compensate')),
        category                 TEXT NOT NULL,
        actor                    TEXT NOT NULL,
        asset_code               TEXT NOT NULL REFERENCES assets(asset_code),
        amount                   INTEGER NOT NULL
                                 CHECK (typeof(amount) = 'integer' AND amount > 0),
        payer_account_id         TEXT REFERENCES accounts(account_id),
        payee_account_id         TEXT REFERENCES accounts(account_id),
        hold_id                  TEXT,
        posting_id               TEXT,
        funding_ref              TEXT,
        compensates_operation_id TEXT REFERENCES operations(operation_id),
        refs                     TEXT NOT NULL,
        created_at               TEXT NOT NULL,
        receipt                  TEXT NOT NULL,
        UNIQUE (initiator, request_id)
    )
    """,
    """
    CREATE UNIQUE INDEX ux_operations_funding
    ON operations(asset_code, funding_ref) WHERE op_type = 'issue'
    """,
    "CREATE INDEX ix_operations_compensates ON operations(compensates_operation_id)",
    *_immutable("operations"),
    """
    CREATE TABLE postings (
        posting_id   TEXT PRIMARY KEY,
        operation_id TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
        asset_code   TEXT NOT NULL REFERENCES assets(asset_code),
        created_at   TEXT NOT NULL
    )
    """,
    *_immutable("postings"),
    """
    CREATE TABLE posting_lines (
        line_id     INTEGER PRIMARY KEY AUTOINCREMENT,
        posting_id  TEXT NOT NULL REFERENCES postings(posting_id),
        account_id  TEXT NOT NULL REFERENCES accounts(account_id),
        asset_code  TEXT NOT NULL REFERENCES assets(asset_code),
        side        TEXT NOT NULL CHECK (side IN ('debit', 'credit')),
        amount      INTEGER NOT NULL CHECK (typeof(amount) = 'integer' AND amount > 0)
    )
    """,
    "CREATE INDEX ix_posting_lines_posting ON posting_lines(posting_id)",
    "CREATE INDEX ix_posting_lines_account ON posting_lines(account_id)",
    *_immutable("posting_lines"),
    """
    CREATE TABLE holds (
        hold_id                TEXT PRIMARY KEY,
        operation_id           TEXT NOT NULL UNIQUE REFERENCES operations(operation_id),
        account_id             TEXT NOT NULL REFERENCES accounts(account_id),
        payee_account_id       TEXT NOT NULL REFERENCES accounts(account_id),
        asset_code             TEXT NOT NULL REFERENCES assets(asset_code),
        amount                 INTEGER NOT NULL
                               CHECK (typeof(amount) = 'integer' AND amount > 0),
        initiator              TEXT NOT NULL,
        status                 TEXT NOT NULL DEFAULT 'open'
                               CHECK (status IN ('open', 'captured', 'voided')),
        captured_amount        INTEGER NOT NULL DEFAULT 0
                               CHECK (typeof(captured_amount) = 'integer' AND captured_amount >= 0),
        released_amount        INTEGER NOT NULL DEFAULT 0
                               CHECK (typeof(released_amount) = 'integer' AND released_amount >= 0),
        closed_by_operation_id TEXT REFERENCES operations(operation_id),
        created_at             TEXT NOT NULL,
        closed_at              TEXT,
        CHECK (captured_amount <= amount AND released_amount <= amount),
        CHECK (
            (status = 'open' AND captured_amount = 0 AND released_amount = 0
                AND closed_by_operation_id IS NULL AND closed_at IS NULL)
            OR (status = 'captured' AND captured_amount > 0
                AND released_amount = amount - captured_amount
                AND closed_by_operation_id IS NOT NULL AND closed_at IS NOT NULL)
            OR (status = 'voided' AND captured_amount = 0 AND released_amount = amount
                AND closed_by_operation_id IS NOT NULL AND closed_at IS NOT NULL)
        )
    )
    """,
    """
    CREATE TRIGGER holds_identity_immutable
    BEFORE UPDATE OF hold_id, operation_id, account_id, payee_account_id, asset_code,
                     amount, initiator, created_at
    ON holds
    BEGIN SELECT RAISE(ABORT, 'hold identity and amount are immutable'); END
    """,
    """
    CREATE TRIGGER holds_terminal BEFORE UPDATE ON holds WHEN OLD.status != 'open'
    BEGIN SELECT RAISE(ABORT, 'hold status is terminal'); END
    """,
    """
    CREATE TRIGGER holds_no_delete BEFORE DELETE ON holds
    BEGIN SELECT RAISE(ABORT, 'holds rows cannot be deleted'); END
    """,
)


# --------------------------------------------------------------------------
# Caller context and validation
# --------------------------------------------------------------------------


def _check_id(value: object, name: str) -> str:
    if not isinstance(value, str) or not ID_RE.fullmatch(value):
        raise InvalidRequest(f"{name} is malformed")
    return value


def _check_asset_code(value: object) -> str:
    if not isinstance(value, str) or not ASSET_RE.fullmatch(value):
        raise InvalidRequest("asset_code is malformed")
    return value


def _check_category(value: object) -> str:
    """A lowercase dotted category (form only; for the reserved external
    vocabulary see _refuse_external_reservation)."""
    if (
        not isinstance(value, str)
        or len(value) > MAX_CATEGORY_LEN
        or not CATEGORY_RE.fullmatch(value)
    ):
        raise InvalidRequest("category must be a lowercase dotted name")
    return value


def _check_refs(refs: object) -> dict[str, str]:
    if refs is None:
        return {}
    if not isinstance(refs, dict) or len(refs) > MAX_REFS:
        raise InvalidRequest(f"refs must be an object with at most {MAX_REFS} entries")
    out: dict[str, str] = {}
    for key, value in refs.items():
        _check_id(key, "ref name")
        _check_id(value, f"ref {key}")
        out[key] = value
    return dict(sorted(out.items()))


def _refuse_external_reservation(
    *, category: str | None = None, funding_ref: str | None = None,
    refs: dict[str, str] | None = None,
) -> None:
    """The external-income category, `external:` funding references and the
    external receipt refs are reserved for evidence-backed credits
    (external_receipts.py). Every ordinary operation refuses them for a NEW
    request. Called from each operation's `apply`, i.e. only after the
    idempotent replay lookup: the identical replay of a request recorded
    before the reservation (schema version 6) still returns its receipt."""
    if category is not None and is_reserved_category(category):
        raise NotAuthorized("the external-income category is reserved for verified receipts")
    if funding_ref is not None and funding_ref.startswith(EXTERNAL_FUNDING_PREFIX):
        raise NotAuthorized("external funding references are reserved for verified receipts")
    if refs and RESERVED_REF_KEYS & set(refs):
        raise NotAuthorized("external receipt references are reserved for verified receipts")


@dataclass(frozen=True)
class TrustedCaller:
    """Synthetic trusted caller context.

    `principal` is the initiator: request ids are scoped to it and it is the
    party whose own accounts it may debit. `actor` is who is being recorded
    as acting (defaults to the principal), e.g. an owner acting through a
    system tool. The store does not verify any of this; see module docstring.
    """

    principal: str
    actor: str | None = None
    capabilities: frozenset[str] = frozenset()

    def __post_init__(self) -> None:
        _check_id(self.principal, "principal")
        if self.actor is not None:
            _check_id(self.actor, "actor")
        if not isinstance(self.capabilities, frozenset) or not (
            self.capabilities <= ALL_CAPABILITIES
        ):
            raise InvalidRequest("unknown capability in caller context")

    @property
    def acting(self) -> str:
        return self.actor or self.principal

    def can(self, capability: str) -> bool:
        return capability in self.capabilities


def _require(caller: TrustedCaller, capability: str) -> None:
    if not isinstance(caller, TrustedCaller):
        raise NotAuthorized("a TrustedCaller context is required")
    if not caller.can(capability):
        raise NotAuthorized(f"caller lacks the {capability!r} capability")


def _digest(op_type: str, body: dict[str, Any]) -> str:
    return hashlib.sha256(outbox.canonical({"op": op_type, **body}).encode()).hexdigest()


def _new_id(prefix: str) -> str:
    return f"{prefix}_{secrets.token_hex(16)}"


def _check_balance_state(kind: str, posted: int, held: int, account_id: str) -> None:
    if kind == KIND_ISSUANCE:
        if posted > 0 or held != 0:
            raise LedgerInvariantError(f"issuance account {account_id} would hold funds")
        return
    if posted < 0:
        raise LedgerInvariantError(f"account {account_id} would go negative")
    if held < 0 or held > posted:
        raise LedgerInvariantError(f"account {account_id} would hold more than it has")


# --------------------------------------------------------------------------
# Store
# --------------------------------------------------------------------------


class BalanceStore:
    #: True for a connection opened with open_read_only().
    read_only: bool = False

    def __init__(self, path: str | Path, *, default_precision: int = DEFAULT_PRECISION) -> None:
        self.default_precision = check_precision(default_precision)
        self.path = Path(path)
        self.read_only = False
        self.db = connect(self.path)
        try:
            # Capture the opened file for local Gateway pairing. A later
            # pathname replacement must not retarget a live connection.
            name = self.db.execute("PRAGMA database_list").fetchone()["file"]
            self._opened_on = Path(name).stat() if name else None
            self._init_schema()
        except BaseException:
            self.db.close()
            raise

    @classmethod
    def open_read_only(cls, path: str | Path) -> "BalanceStore":
        """A query-only connection to an existing, current Balance database.

        For the account-read interface (account_reads.py). Never creates,
        migrates or writes anything: a missing file or another schema version
        is refused, setup and monetary methods refuse with NotAuthorized, and
        SQLite itself refuses any write on the connection: the file is opened
        in read-only URI mode (`mode=ro`, SQLITE_OPEN_READONLY), and
        `query_only` is set on top as defence in depth. Turning query_only
        off does not make the connection writable.
        The scoped read methods (get_balance, get_receipt, get_operation,
        get_hold) and their access checks are the same as on a writable store.
        """
        path = Path(path)
        if not path.is_file():
            raise SchemaError("balance database does not exist")
        store = cls.__new__(cls)
        store.default_precision = DEFAULT_PRECISION
        store.path = path
        store.read_only = True
        # Not common.dbutil.connect: that sets the journal mode, which can
        # write to the file. as_uri() percent-encodes the path, so `?`, `#`
        # or `%` in a directory name cannot inject or drop URI parameters;
        # mode=ro also means a missing file is never created.
        uri = f"{path.resolve().as_uri()}?mode=ro"
        store.db = sqlite3.connect(uri, uri=True, isolation_level=None, timeout=30.0)
        store.db.row_factory = sqlite3.Row
        try:
            store.db.execute("PRAGMA query_only = ON")
            store.db.execute("PRAGMA foreign_keys = ON")
            store.db.execute("PRAGMA busy_timeout = 30000")
            version = store.db.execute("PRAGMA user_version").fetchone()[0]
            if version != SCHEMA_VERSION:
                raise SchemaError(f"unsupported balance schema version {version}")
            require_metered_format(store.db)
        except BaseException:
            store.db.close()
            raise
        return store

    def _require_writable(self) -> None:
        if self.read_only:
            raise NotAuthorized("this Balance store connection is read-only")

    def close(self) -> None:
        self.db.close()

    def _init_schema(self) -> None:
        with transaction(self.db) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version == SCHEMA_VERSION:
                require_metered_format(conn)
                refresh_external_guards(conn)
                apply_metered_additions(conn)
                _ensure_batch_schema(conn)
                return
            if version != 0:
                raise SchemaError(f"unsupported balance schema version {version}")
            if conn.execute("SELECT 1 FROM sqlite_master WHERE name NOT LIKE 'sqlite_%'").fetchone():
                raise SchemaError("unversioned database already contains objects")
            for statement in (SCHEMA_STATEMENTS + outbox.OUTBOX_SCHEMA_STATEMENTS
                              + TRANSFER_SCHEMA_STATEMENTS + RECONCILE_SCHEMA_STATEMENTS
                              + PURCHASE_SCHEMA_STATEMENTS + METERED_SCHEMA_STATEMENTS
                              + EXTERNAL_SCHEMA_STATEMENTS):
                conn.execute(statement)
            _ensure_batch_schema(conn)
            record_reservation_floor(conn, utc_now())
            apply_metered_additions(conn)
            conn.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def _next_batch(self, kind: str, limit: int) -> list[sqlite3.Row]:
        """Advance a finite round before driving any of the selected requests."""
        if kind not in _PENDING:
            raise ValueError("unknown request type")
        with transaction(self.db) as conn:
            # Resolve the saved identity even if the request has since settled.
            cursor = conn.execute(
                f"SELECT r.rowid AS pos, c.round_end FROM {kind}_reconcile_cursor c "
                f"JOIN {kind}_requests r USING (account_id, request_id) WHERE c.singleton = 1"
            ).fetchone()

            def batch(after: int, through: int, count: int) -> list[sqlite3.Row]:
                return conn.execute(
                    "SELECT created_at, account_id, request_id, rowid AS pos "
                    f"FROM {kind}_requests INDEXED BY ix_{kind}_pending_order "
                    f"WHERE {_PENDING[kind]} = 1 AND rowid > ? AND rowid <= ? "
                    "ORDER BY rowid LIMIT ?", (after, through, count),
                ).fetchall()

            end = cursor["round_end"] if cursor else 0
            keys = batch(cursor["pos"], end, limit) if end else []
            if len(keys) < limit:
                # Requests are append-only. Freeze the next round and stop
                # before any request already returned from the previous one.
                last = conn.execute(
                    f"SELECT COALESCE(MAX(rowid), 0) FROM {kind}_requests"
                ).fetchone()[0]
                prefix = batch(0, keys[0]["pos"] - 1 if keys else last, limit - len(keys))
                if prefix:
                    end = last
                    keys.extend(prefix)
            if keys:
                conn.execute(
                    f"INSERT INTO {kind}_reconcile_cursor "
                    "(singleton, created_at, account_id, request_id, updated_at, round_end) "
                    "VALUES (1, ?, ?, ?, ?, ?) ON CONFLICT(singleton) DO UPDATE SET "
                    "created_at = excluded.created_at, account_id = excluded.account_id, "
                    "request_id = excluded.request_id, updated_at = excluded.updated_at, "
                    "round_end = excluded.round_end",
                    (*keys[-1][:3], utc_now(), end),
                )
        return keys

    # -- lookups -------------------------------------------------------------

    @staticmethod
    def _asset(conn: sqlite3.Connection, asset_code: str) -> sqlite3.Row:
        row = conn.execute("SELECT * FROM assets WHERE asset_code = ?", (asset_code,)).fetchone()
        if row is None:
            raise NotFound(f"unknown asset {asset_code}")
        return row

    @staticmethod
    def _account(conn: sqlite3.Connection, account_id: str) -> sqlite3.Row:
        row = conn.execute(
            "SELECT a.*, b.posted, b.held FROM accounts a "
            "JOIN balances b ON b.account_id = a.account_id WHERE a.account_id = ?",
            (account_id,),
        ).fetchone()
        if row is None:
            raise NotFound(f"unknown account {account_id}")
        return row

    @staticmethod
    def _authorize_debit(caller: TrustedCaller, account: sqlite3.Row) -> None:
        if caller.can(CAP_SYSTEM) or caller.principal == account["owner_ref"]:
            return
        raise NotAuthorized("caller may not debit this account")

    @staticmethod
    def _available(account: sqlite3.Row) -> int:
        return account["posted"] - account["held"]

    # -- setup ---------------------------------------------------------------

    def provision_gateway_ledger(self, caller: TrustedCaller) -> str:
        """Explicit setup on the approved local ledger. Retain the returned
        pin in trusted configuration across restarts. Never call on attach."""
        self._require_writable()
        _require(caller, CAP_SETUP)
        with transaction(self.db) as conn:
            conn.execute("CREATE TABLE IF NOT EXISTS gateway_ledger ("
                         "singleton INTEGER PRIMARY KEY CHECK(singleton = 1), "
                         "pin TEXT NOT NULL)")
            for sql in (*_immutable("gateway_ledger"), *_no_replace("gateway_ledger", "1")):
                conn.execute(sql)
            if not conn.execute("SELECT 1 FROM gateway_ledger").fetchone():
                conn.execute("INSERT INTO gateway_ledger VALUES (1, ?)",
                             (f"{secrets.token_hex(16)}:{self._ledger_file()}",))
            return self.gateway_ledger_pin()

    def _ledger_file(self) -> str:
        self._require_writable()
        opened = self._opened_on
        if opened is None or not os.path.samestat(self.path.stat(), opened):
            raise SchemaError("Gateway needs the original local Balance ledger")
        return f"{opened.st_dev}:{opened.st_ino}"

    def gateway_ledger_pin(self) -> str:
        """A file copy inherits the nonce, but must never inherit authority."""
        row = self.db.execute("SELECT pin FROM gateway_ledger WHERE singleton = 1").fetchone()
        if row is None or not row[0].endswith(":" + self._ledger_file()):
            raise SchemaError("unprovisioned or copied Balance ledger")
        return row[0]

    def define_asset(
        self,
        caller: TrustedCaller,
        asset_code: str,
        *,
        precision: int | None = None,
        max_supply: int = SQLITE_INT_MAX,
    ) -> dict[str, Any]:
        """Define an asset and its issuance account. Idempotent for identical
        parameters; precision and max_supply can never change afterwards."""
        self._require_writable()
        _require(caller, CAP_SETUP)
        asset_code = _check_asset_code(asset_code)
        precision = self.default_precision if precision is None else check_precision(precision)
        max_supply = check_amount(max_supply, name="max_supply")

        with transaction(self.db) as conn:
            row = conn.execute(
                "SELECT * FROM assets WHERE asset_code = ?", (asset_code,)
            ).fetchone()
            if row is not None:
                if (row["precision"], row["max_supply"]) != (precision, max_supply):
                    raise SetupConflict(f"asset {asset_code} exists with other parameters")
                return {**dict(row), "created": False}
            now = utc_now()
            conn.execute(
                "INSERT INTO assets (asset_code, precision, max_supply, created_at, created_by) "
                "VALUES (?,?,?,?,?)",
                (asset_code, precision, max_supply, now, caller.acting),
            )
            issuance = issuance_account_id(asset_code)
            self._insert_account(conn, issuance, asset_code, KIND_ISSUANCE, "SYSTEM", caller, now)
            outbox.enqueue(
                conn, EVENT_ASSET_DEFINED, source_id=_asset_source_id(asset_code),
                actor=caller.acting, occurred_at=now,
                payload={
                    "asset_code": asset_code, "precision": precision,
                    "max_supply": max_supply, "issuance_account_id": issuance,
                    "initiator": caller.principal, "actor": caller.acting,
                },
            )
            row = conn.execute(
                "SELECT * FROM assets WHERE asset_code = ?", (asset_code,)
            ).fetchone()
            return {**dict(row), "created": True}

    def open_account(
        self,
        caller: TrustedCaller,
        account_id: str,
        *,
        asset_code: str,
        owner_ref: str,
        kind: str = KIND_AGENT,
    ) -> dict[str, Any]:
        """Open an agent or system account. A new account starts at zero."""
        self._require_writable()
        _require(caller, CAP_SETUP)
        account_id = _check_id(account_id, "account_id")
        if account_id.startswith(ISSUANCE_PREFIX):
            raise InvalidRequest("issuance accounts are created with their asset")
        asset_code = _check_asset_code(asset_code)
        owner_ref = _check_id(owner_ref, "owner_ref")
        if kind not in OPENABLE_KINDS:
            raise InvalidRequest(f"kind must be one of {OPENABLE_KINDS}")

        with transaction(self.db) as conn:
            self._asset(conn, asset_code)
            row = conn.execute(
                "SELECT * FROM accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
            if row is not None:
                if (row["asset_code"], row["kind"], row["owner_ref"]) != (asset_code, kind, owner_ref):
                    raise SetupConflict(f"account {account_id} exists with other parameters")
                created = False
            else:
                now = utc_now()
                self._insert_account(conn, account_id, asset_code, kind, owner_ref, caller, now)
                outbox.enqueue(
                    conn, EVENT_ACCOUNT_OPENED, source_id=_account_source_id(account_id),
                    actor=caller.acting, occurred_at=now,
                    payload={
                        "account_id": account_id, "asset_code": asset_code,
                        "kind": kind, "owner_ref": owner_ref,
                        "initiator": caller.principal, "actor": caller.acting,
                    },
                )
                created = True
            return {**self._balance_view(self._account(conn, account_id)), "created": created}

    @staticmethod
    def _insert_account(
        conn: sqlite3.Connection, account_id: str, asset_code: str, kind: str,
        owner_ref: str, caller: TrustedCaller, now: str,
    ) -> None:
        conn.execute(
            "INSERT INTO accounts (account_id, asset_code, kind, owner_ref, created_at, created_by) "
            "VALUES (?,?,?,?,?,?)",
            (account_id, asset_code, kind, owner_ref, now, caller.acting),
        )
        conn.execute(
            "INSERT INTO balances (account_id, kind, posted, held, last_operation_id, updated_at) "
            "VALUES (?,?,0,0,NULL,?)",
            (account_id, kind, now),
        )

    # -- operation machinery --------------------------------------------------

    def _run(
        self,
        caller: TrustedCaller,
        op_type: str,
        request_id: str,
        body: dict[str, Any],
        apply: Callable[[sqlite3.Connection, str, str], dict[str, Any]],
    ) -> dict[str, Any]:
        """Idempotent execution: replay check and the operation itself run in
        one BEGIN IMMEDIATE transaction, so two concurrent requests with the
        same id cannot both post."""
        self._require_writable()
        request_id = _check_id(request_id, "request_id")
        with transaction(self.db) as conn:
            return self._run_in(conn, caller, op_type, request_id, body, apply)

    def _run_in(
        self,
        conn: sqlite3.Connection,
        caller: TrustedCaller,
        op_type: str,
        request_id: str,
        body: dict[str, Any],
        apply: Callable[[sqlite3.Connection, str, str], dict[str, Any]],
    ) -> dict[str, Any]:
        """`_run` inside a write transaction the caller already holds, so a
        caller (transfers.py) can commit its own state change atomically with
        the operation. Same replay rules."""
        self._require_writable()
        if not conn.in_transaction:
            raise LedgerInvariantError("operations must run inside a write transaction")
        request_id = _check_id(request_id, "request_id")
        digest = _digest(op_type, {**body, "actor": caller.acting})
        prior = conn.execute(
            "SELECT request_digest, receipt FROM operations "
            "WHERE initiator = ? AND request_id = ?",
            (caller.principal, request_id),
        ).fetchone()
        if prior is not None:
            if prior["request_digest"] != digest:
                raise IdempotencyConflict(
                    "request_id was already used for a different request"
                )
            return json.loads(prior["receipt"])
        return apply(conn, request_id, digest)

    def _commit_operation(
        self,
        conn: sqlite3.Connection,
        *,
        caller: TrustedCaller,
        request_id: str,
        digest: str,
        op_type: str,
        category: str,
        asset_code: str,
        amount: int,
        payer: str | None,
        payee: str | None,
        refs: dict[str, str],
        lines: list[tuple[str, str, int]] = (),
        held_changes: dict[str, int] | None = None,
        hold_id: str | None = None,
        funding_ref: str | None = None,
        compensates: str | None = None,
        extra: dict[str, Any] | None = None,
        after: Callable[[sqlite3.Connection, str, str], None] | None = None,
    ) -> dict[str, Any]:
        """Write operation, posting, balances, hold change and event, in that
        order, inside the caller's transaction."""
        if not conn.in_transaction:
            # On an autocommit connection each write would commit alone.
            raise LedgerInvariantError("operations must run inside a write transaction")
        check_amount(amount)
        now = utc_now()
        operation_id = _new_id("op")
        posting_id = _new_id("pst") if lines else None
        receipt: dict[str, Any] = {
            "operation_id": operation_id,
            "op_type": op_type,
            "category": category,
            "request_id": request_id,
            "initiator": caller.principal,
            "actor": caller.acting,
            "asset_code": asset_code,
            "amount": amount,
            "payer_account_id": payer,
            "payee_account_id": payee,
            "hold_id": hold_id,
            "posting_id": posting_id,
            "funding_ref": funding_ref,
            "compensates_operation_id": compensates,
            "refs": refs,
            "created_at": now,
        }
        # `extra` only adds fields: the receipt and event must state exactly
        # what the operation row stores (refs, funding reference, parties...).
        if extra and (set(extra) & (set(receipt) | {"event_id"})):
            raise LedgerInvariantError("extra receipt fields cannot override the operation")
        receipt.update(extra or {})
        receipt["event_id"] = outbox.event_id_for(operation_id)

        conn.execute(
            "INSERT INTO operations (operation_id, initiator, request_id, request_digest, "
            "op_type, category, actor, asset_code, amount, payer_account_id, "
            "payee_account_id, hold_id, posting_id, funding_ref, compensates_operation_id, "
            "refs, created_at, receipt) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                operation_id, caller.principal, request_id, digest, op_type, category,
                caller.acting, asset_code, amount, payer, payee, hold_id, posting_id,
                funding_ref, compensates, outbox.canonical(refs), now,
                outbox.canonical(receipt),
            ),
        )

        changes: dict[str, list[int]] = {}
        if lines:
            self._post(conn, operation_id, posting_id, asset_code, lines, now, changes)
        for account_id, delta in (held_changes or {}).items():
            changes.setdefault(account_id, [0, 0])[1] += delta
        self._apply_changes(conn, changes, operation_id, now)

        if after is not None:
            after(conn, operation_id, now)

        payload = {k: v for k, v in receipt.items() if k != "event_id"}
        outbox.enqueue(
            conn, EVENT_TYPES[op_type], source_id=operation_id,
            actor=caller.acting, payload=payload, occurred_at=now,
        )
        return receipt

    @staticmethod
    def _post(
        conn: sqlite3.Connection,
        operation_id: str,
        posting_id: str,
        asset_code: str,
        lines: list[tuple[str, str, int]],
        now: str,
        changes: dict[str, list[int]],
    ) -> None:
        debits = credits = 0
        for account_id, side, amount in lines:
            check_amount(amount)
            if side == "debit":
                debits += amount
            elif side == "credit":
                credits += amount
            else:
                raise LedgerInvariantError(f"bad side {side!r}")
        if len(lines) < 2 or debits != credits:
            raise LedgerInvariantError("posting is not balanced")

        conn.execute(
            "INSERT INTO postings (posting_id, operation_id, asset_code, created_at) "
            "VALUES (?,?,?,?)",
            (posting_id, operation_id, asset_code, now),
        )
        for account_id, side, amount in lines:
            row = conn.execute(
                "SELECT asset_code FROM accounts WHERE account_id = ?", (account_id,)
            ).fetchone()
            if row is None or row["asset_code"] != asset_code:
                raise LedgerInvariantError("posting line account has another asset")
            conn.execute(
                "INSERT INTO posting_lines (posting_id, account_id, asset_code, side, amount) "
                "VALUES (?,?,?,?,?)",
                (posting_id, account_id, asset_code, side, amount),
            )
            delta = amount if side == "credit" else -amount
            changes.setdefault(account_id, [0, 0])[0] += delta

    @staticmethod
    def _apply_changes(
        conn: sqlite3.Connection, changes: dict[str, list[int]], operation_id: str, now: str,
    ) -> None:
        for account_id in sorted(changes):
            d_posted, d_held = changes[account_id]
            row = conn.execute(
                "SELECT kind, posted, held FROM balances WHERE account_id = ?", (account_id,)
            ).fetchone()
            if row is None:
                raise LedgerInvariantError(f"no balance row for {account_id}")
            posted = checked_add(row["posted"], d_posted, what="posted balance")
            held = checked_add(row["held"], d_held, what="held balance")
            _check_balance_state(row["kind"], posted, held, account_id)
            cursor = conn.execute(
                "UPDATE balances SET posted = ?, held = ?, last_operation_id = ?, updated_at = ? "
                "WHERE account_id = ?",
                (posted, held, operation_id, now, account_id),
            )
            if cursor.rowcount != 1:
                raise LedgerInvariantError(f"balance update for {account_id} failed")

    def _counterparties(
        self, conn: sqlite3.Connection, payer_id: str, payee_id: str
    ) -> tuple[sqlite3.Row, sqlite3.Row]:
        if payer_id == payee_id:
            raise InvalidRequest("payer and payee must differ")
        payer = self._account(conn, payer_id)
        payee = self._account(conn, payee_id)
        if payer["asset_code"] != payee["asset_code"]:
            raise InvalidRequest("payer and payee hold different assets")
        if KIND_ISSUANCE in (payer["kind"], payee["kind"]):
            raise InvalidRequest("issuance accounts move funds only through issue/compensate")
        return payer, payee

    # -- monetary operations --------------------------------------------------

    def issue(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        asset_code: str,
        amount: int,
        to_account_id: str,
        funding_ref: str,
        category: str = "funding",
        refs: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Issue new funds against an explicit, authorized funding operation
        (`funding_ref`, usable once per asset). Debits the issuance contra
        account, credits the recipient.

        The external-income category, the `external:` funding references and
        the external receipt refs are reserved: this interface refuses them
        (NotAuthorized), so it can never stand in for an evidence-backed
        external credit (external_receipts.py)."""
        return self._run(caller, *self._issue_plan(
            caller, request_id, asset_code=asset_code, amount=amount,
            to_account_id=to_account_id, funding_ref=funding_ref, category=category, refs=refs,
        ))

    def _issue_plan(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        asset_code: str,
        amount: int,
        to_account_id: str,
        funding_ref: str,
        category: str = "funding",
        refs: dict[str, str] | None = None,
        external: bool = False,
    ) -> tuple[str, str, dict[str, Any], Callable[[sqlite3.Connection, str, str], dict[str, Any]]]:
        """Validated (op_type, request_id, body, apply) of an issuance, for
        _run or _run_in.

        `external=True` is only for the approval of a verified external
        receipt (external_receipts.approve_external_issuance), inside its
        transaction. It must carry exactly the reserved category, the
        receipt's `external:` funding reference and exactly the receipt and
        mapping refs. Its apply is the credit gate, whoever calls it: in the
        same transaction it re-checks that the receipt is confirmed, not
        under review and supported by its own evidence history, that asset,
        recipient and amount are exactly the receipt's active mapping and
        exact conversion, and that no issuance in ANY asset used the funding
        reference; and it links the receipt to the operation in that same
        transaction. It also enforces the approval's own authorization: the
        `external_approve` capability (with `issue`) and a principal and
        actor that own no agent wallet. (BalanceStore.verify() still flags
        any reserved issuance without a credited receipt.)"""
        # Exactly a bool, decided now: a mutable or truthy-later object must
        # not select the external path after the gates below were decided.
        if external is not True and external is not False:
            raise InvalidRequest("external must be a bool")
        is_external = external is True
        _require(caller, CAP_ISSUE)
        if is_external:
            _require(caller, CAP_EXTERNAL_APPROVE)
        asset_code = _check_asset_code(asset_code)
        amount = check_amount(amount)
        to_account_id = _check_id(to_account_id, "to_account_id")
        funding_ref = _check_id(funding_ref, "funding_ref")
        category = _check_category(category)
        refs = _check_refs(refs)
        receipt_id = refs.get(EXTERNAL_REF_RECEIPT)
        mapping_id = refs.get(EXTERNAL_REF_MAPPING)
        if is_external and (
            category != EXTERNAL_INCOME_CATEGORY
            or set(refs) != RESERVED_REF_KEYS
            or funding_ref != funding_ref_for(receipt_id)
        ):
            raise LedgerInvariantError("an external credit must reference its own receipt")
        body = {
            "asset_code": asset_code, "amount": amount, "to": to_account_id,
            "funding_ref": funding_ref, "category": category, "refs": dict(refs),
        }
        # What the gates below were decided on. The returned body is the
        # caller's (its digest is the request's identity); if it no longer
        # says exactly this when the plan is applied, nothing is written, so
        # the ledger row, its event and the receipt link cannot disagree with
        # what was checked.
        planned = {**body, "refs": dict(refs)}

        def link(conn: sqlite3.Connection, operation_id: str, now: str) -> None:
            link_credit(conn, receipt_id, mapping_id=mapping_id, asset_code=asset_code,
                        recipient_account_id=to_account_id, amount=amount,
                        operation_id=operation_id, approved_by=caller.acting, now=now)

        def apply(conn: sqlite3.Connection, request_id: str, digest: str) -> dict[str, Any]:
            # Nothing may be written outside a transaction: on an autocommit
            # connection each write would commit on its own, so a later
            # refusal (e.g. the outbox's) would leave a partial issuance.
            if not conn.in_transaction:
                raise LedgerInvariantError("an issuance must run inside a write transaction")
            if body != planned or _digest(OP_ISSUE, {**planned, "actor": caller.acting}) != digest:
                raise LedgerInvariantError("the issuance plan changed after it was checked")
            # The plan's own authorization, enforced where it writes.
            _require(caller, CAP_ISSUE)
            if is_external:
                _require(caller, CAP_EXTERNAL_APPROVE)
                require_non_agent(conn, caller.principal, caller.acting)
                check_external_credit(conn, receipt_id=receipt_id, mapping_id=mapping_id,
                                      asset_code=asset_code, to_account_id=to_account_id,
                                      amount=amount)
            else:
                _refuse_external_reservation(category=category, funding_ref=funding_ref,
                                             refs=refs)
            asset = self._asset(conn, asset_code)
            dest = self._account(conn, to_account_id)
            if dest["asset_code"] != asset_code:
                raise InvalidRequest("recipient account holds another asset")
            if dest["kind"] == KIND_ISSUANCE:
                raise InvalidRequest("cannot issue to an issuance account")
            if conn.execute(
                "SELECT 1 FROM operations WHERE op_type = 'issue' AND asset_code = ? "
                "AND funding_ref = ?",
                (asset_code, funding_ref),
            ).fetchone():
                raise DuplicateFunding("funding_ref was already used for this asset")
            issuance = self._account(conn, issuance_account_id(asset_code))
            supply = -issuance["posted"]
            if supply + amount > asset["max_supply"]:
                raise SupplyLimitExceeded("issuance would exceed the asset's max_supply")
            return self._commit_operation(
                conn, caller=caller, request_id=request_id, digest=digest,
                op_type=OP_ISSUE, category=category, asset_code=asset_code, amount=amount,
                payer=issuance["account_id"], payee=to_account_id, refs=dict(planned["refs"]),
                funding_ref=funding_ref,
                lines=[(issuance["account_id"], "debit", amount), (to_account_id, "credit", amount)],
                after=link if is_external else None,
            )

        return OP_ISSUE, request_id, body, apply

    def transfer(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        from_account_id: str,
        to_account_id: str,
        amount: int,
        category: str = "transfer",
        refs: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Move available funds. Refused unless amount <= payer's available."""
        if not isinstance(caller, TrustedCaller):
            raise NotAuthorized("a TrustedCaller context is required")
        from_account_id = _check_id(from_account_id, "from_account_id")
        to_account_id = _check_id(to_account_id, "to_account_id")
        amount = check_amount(amount)
        category = _check_category(category)
        refs = _check_refs(refs)
        body = {
            "from": from_account_id, "to": to_account_id, "amount": amount,
            "category": category, "refs": refs,
        }

        def apply(conn: sqlite3.Connection, request_id: str, digest: str) -> dict[str, Any]:
            _refuse_external_reservation(category=category, refs=refs)
            payer, payee = self._counterparties(conn, from_account_id, to_account_id)
            self._authorize_debit(caller, payer)
            if amount > self._available(payer):
                raise InsufficientFunds("available balance does not cover the transfer")
            return self._commit_operation(
                conn, caller=caller, request_id=request_id, digest=digest,
                op_type=OP_TRANSFER, category=category, asset_code=payer["asset_code"],
                amount=amount, payer=from_account_id, payee=to_account_id, refs=refs,
                lines=[(from_account_id, "debit", amount), (to_account_id, "credit", amount)],
            )

        return self._run(caller, OP_TRANSFER, request_id, body, apply)

    def hold(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        from_account_id: str,
        payee_account_id: str,
        amount: int,
        category: str = "hold",
        refs: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Reserve available funds for a later single capture to a fixed
        payee. Moves no money; raises the payer's held amount."""
        return self._run(caller, *self._hold_plan(
            caller, request_id, from_account_id=from_account_id,
            payee_account_id=payee_account_id, amount=amount, category=category, refs=refs,
        ))

    def _hold_plan(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        from_account_id: str,
        payee_account_id: str,
        amount: int,
        category: str = "hold",
        refs: dict[str, str] | None = None,
    ) -> tuple[str, str, dict[str, Any], Callable[[sqlite3.Connection, str, str], dict[str, Any]]]:
        """Validated (op_type, request_id, body, apply) of a hold, for _run
        or _run_in."""
        if not isinstance(caller, TrustedCaller):
            raise NotAuthorized("a TrustedCaller context is required")
        from_account_id = _check_id(from_account_id, "from_account_id")
        payee_account_id = _check_id(payee_account_id, "payee_account_id")
        amount = check_amount(amount)
        category = _check_category(category)
        refs = _check_refs(refs)
        body = {
            "from": from_account_id, "payee": payee_account_id, "amount": amount,
            "category": category, "refs": refs,
        }

        def apply(conn: sqlite3.Connection, request_id: str, digest: str) -> dict[str, Any]:
            _refuse_external_reservation(category=category, refs=refs)
            payer, _payee = self._counterparties(conn, from_account_id, payee_account_id)
            self._authorize_debit(caller, payer)
            if amount > self._available(payer):
                raise InsufficientFunds("available balance does not cover the hold")
            hold_id = _new_id("hld")

            def insert_hold(conn: sqlite3.Connection, operation_id: str, now: str) -> None:
                conn.execute(
                    "INSERT INTO holds (hold_id, operation_id, account_id, payee_account_id, "
                    "asset_code, amount, initiator, status, created_at) "
                    "VALUES (?,?,?,?,?,?,?,'open',?)",
                    (hold_id, operation_id, from_account_id, payee_account_id,
                     payer["asset_code"], amount, caller.principal, now),
                )

            return self._commit_operation(
                conn, caller=caller, request_id=request_id, digest=digest,
                op_type=OP_HOLD, category=category, asset_code=payer["asset_code"],
                amount=amount, payer=from_account_id, payee=payee_account_id, refs=refs,
                hold_id=hold_id, held_changes={from_account_id: amount}, after=insert_hold,
            )

        return OP_HOLD, request_id, body, apply

    def _open_hold_for(
        self, conn: sqlite3.Connection, caller: TrustedCaller, hold_id: str
    ) -> sqlite3.Row:
        hold = conn.execute("SELECT * FROM holds WHERE hold_id = ?", (hold_id,)).fetchone()
        if hold is None:
            raise NotFound(f"unknown hold {hold_id}")
        payee = self._account(conn, hold["payee_account_id"])
        if not (
            caller.can(CAP_SYSTEM)
            or caller.principal == hold["initiator"]
            or caller.principal == payee["owner_ref"]
        ):
            raise NotAuthorized("caller may not settle this hold")
        if hold["status"] != "open":
            raise HoldNotOpen(f"hold {hold_id} is {hold['status']}")
        return hold

    def capture(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        hold_id: str,
        amount: int,
        category: str | None = None,
        refs: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Single capture of 0 < amount <= hold amount to the hold's payee.
        The uncaptured remainder is released in the same operation. Terminal.
        `refs` can carry e.g. a result reference of a future purchase."""
        return self._run(caller, *self._capture_plan(
            caller, request_id, hold_id=hold_id, amount=amount, category=category, refs=refs,
        ))

    def _capture_plan(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        hold_id: str,
        amount: int,
        category: str | None = None,
        refs: dict[str, str] | None = None,
    ) -> tuple[str, str, dict[str, Any], Callable[[sqlite3.Connection, str, str], dict[str, Any]]]:
        if not isinstance(caller, TrustedCaller):
            raise NotAuthorized("a TrustedCaller context is required")
        hold_id = _check_id(hold_id, "hold_id")
        amount = check_amount(amount)
        category = None if category is None else _check_category(category)
        refs = _check_refs(refs)
        body = {"hold_id": hold_id, "amount": amount, "category": category, "refs": refs}

        def apply(conn: sqlite3.Connection, request_id: str, digest: str) -> dict[str, Any]:
            # An explicit category is checked; one inherited from the hold
            # is that hold's own (possibly pre-reservation) category.
            _refuse_external_reservation(category=category, refs=refs)
            hold = self._open_hold_for(conn, caller, hold_id)
            if amount > hold["amount"]:
                raise AmountError("capture exceeds the hold amount")
            released = hold["amount"] - amount
            effective_category = category or self._operation_category(conn, hold["operation_id"])

            def close_hold(conn: sqlite3.Connection, operation_id: str, now: str) -> None:
                cursor = conn.execute(
                    "UPDATE holds SET status = 'captured', captured_amount = ?, "
                    "released_amount = ?, closed_by_operation_id = ?, closed_at = ? "
                    "WHERE hold_id = ? AND status = 'open'",
                    (amount, released, operation_id, now, hold_id),
                )
                if cursor.rowcount != 1:
                    raise LedgerInvariantError("hold changed during capture")

            return self._commit_operation(
                conn, caller=caller, request_id=request_id, digest=digest,
                op_type=OP_CAPTURE, category=effective_category,
                asset_code=hold["asset_code"], amount=amount,
                payer=hold["account_id"], payee=hold["payee_account_id"], refs=refs,
                hold_id=hold_id,
                lines=[(hold["account_id"], "debit", amount),
                       (hold["payee_account_id"], "credit", amount)],
                held_changes={hold["account_id"]: -hold["amount"]},
                extra={"hold_amount": hold["amount"], "released_amount": released},
                after=close_hold,
            )

        return OP_CAPTURE, request_id, body, apply

    def void(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        hold_id: str,
        category: str | None = None,
        refs: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Release the whole hold without capturing anything. Terminal."""
        return self._run(caller, *self._void_plan(
            caller, request_id, hold_id=hold_id, category=category, refs=refs,
        ))

    def _void_plan(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        hold_id: str,
        category: str | None = None,
        refs: dict[str, str] | None = None,
    ) -> tuple[str, str, dict[str, Any], Callable[[sqlite3.Connection, str, str], dict[str, Any]]]:
        if not isinstance(caller, TrustedCaller):
            raise NotAuthorized("a TrustedCaller context is required")
        hold_id = _check_id(hold_id, "hold_id")
        category = None if category is None else _check_category(category)
        refs = _check_refs(refs)
        body = {"hold_id": hold_id, "category": category, "refs": refs}

        def apply(conn: sqlite3.Connection, request_id: str, digest: str) -> dict[str, Any]:
            _refuse_external_reservation(category=category, refs=refs)
            hold = self._open_hold_for(conn, caller, hold_id)
            effective_category = category or self._operation_category(conn, hold["operation_id"])

            def close_hold(conn: sqlite3.Connection, operation_id: str, now: str) -> None:
                cursor = conn.execute(
                    "UPDATE holds SET status = 'voided', released_amount = amount, "
                    "closed_by_operation_id = ?, closed_at = ? "
                    "WHERE hold_id = ? AND status = 'open'",
                    (operation_id, now, hold_id),
                )
                if cursor.rowcount != 1:
                    raise LedgerInvariantError("hold changed during void")

            return self._commit_operation(
                conn, caller=caller, request_id=request_id, digest=digest,
                op_type=OP_VOID, category=effective_category,
                asset_code=hold["asset_code"], amount=hold["amount"],
                payer=hold["account_id"], payee=hold["payee_account_id"], refs=refs,
                hold_id=hold_id, held_changes={hold["account_id"]: -hold["amount"]},
                extra={"hold_amount": hold["amount"], "released_amount": hold["amount"]},
                after=close_hold,
            )

        return OP_VOID, request_id, body, apply

    def compensate(
        self,
        caller: TrustedCaller,
        request_id: str,
        *,
        operation_id: str,
        amount: int,
        category: str = "correction",
        refs: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Explicit referenced correction: post the reverse of an issue,
        transfer or capture, for up to the not-yet-compensated amount. The
        reversed party must have the amount available; no negative balance
        or debt is created. Compensating an issuance retires that supply."""
        _require(caller, CAP_CORRECT)
        operation_id = _check_id(operation_id, "operation_id")
        amount = check_amount(amount)
        category = _check_category(category)
        refs = _check_refs(refs)
        body = {"operation_id": operation_id, "amount": amount, "category": category, "refs": refs}

        def apply(conn: sqlite3.Connection, request_id: str, digest: str) -> dict[str, Any]:
            _refuse_external_reservation(category=category, refs=refs)
            original = conn.execute(
                "SELECT * FROM operations WHERE operation_id = ?", (operation_id,)
            ).fetchone()
            if original is None:
                raise NotFound(f"unknown operation {operation_id}")
            if original["op_type"] not in COMPENSABLE_OPS:
                raise CompensationRefused(f"{original['op_type']} operations cannot be compensated")
            lines = conn.execute(
                "SELECT account_id, side, amount FROM posting_lines WHERE posting_id = ? "
                "ORDER BY line_id",
                (original["posting_id"],),
            ).fetchall()
            debit = [l for l in lines if l["side"] == "debit"]
            credit = [l for l in lines if l["side"] == "credit"]
            if len(debit) != 1 or len(credit) != 1:
                raise LedgerInvariantError("original posting is not a two-line entry")
            already = 0
            for row in conn.execute(
                "SELECT amount FROM operations WHERE compensates_operation_id = ?",
                (operation_id,),
            ):
                already += row["amount"]
            if amount > original["amount"] - already:
                raise CompensationRefused("amount exceeds the not-yet-compensated remainder")

            # Reverse: the original credit side pays back the original debit side.
            back_from = self._account(conn, credit[0]["account_id"])
            back_to = debit[0]["account_id"]
            if back_from["kind"] != KIND_ISSUANCE and amount > self._available(back_from):
                raise InsufficientFunds(
                    "the account to be reversed does not have the amount available"
                )
            return self._commit_operation(
                conn, caller=caller, request_id=request_id, digest=digest,
                op_type=OP_COMPENSATE, category=category,
                asset_code=original["asset_code"], amount=amount,
                payer=back_from["account_id"], payee=back_to, refs=refs,
                compensates=operation_id,
                lines=[(back_from["account_id"], "debit", amount), (back_to, "credit", amount)],
            )

        return self._run(caller, OP_COMPENSATE, request_id, body, apply)

    @staticmethod
    def _operation_category(conn: sqlite3.Connection, operation_id: str) -> str:
        row = conn.execute(
            "SELECT category FROM operations WHERE operation_id = ?", (operation_id,)
        ).fetchone()
        if row is None:
            raise LedgerInvariantError("hold without its operation")
        return row["category"]

    # -- scoped reads ---------------------------------------------------------

    @staticmethod
    def _balance_view(account: sqlite3.Row) -> dict[str, Any]:
        return {
            "account_id": account["account_id"],
            "asset_code": account["asset_code"],
            "kind": account["kind"],
            "owner_ref": account["owner_ref"],
            "posted": account["posted"],
            "held": account["held"],
            "available": account["posted"] - account["held"],
        }

    def get_balance(self, caller: TrustedCaller, account_id: str) -> dict[str, Any]:
        """Posted, held and available, for the account owner or a system
        caller. Readers in the same process see only committed state."""
        account_id = _check_id(account_id, "account_id")
        account = self._account(self.db, account_id)
        if not (caller.can(CAP_SYSTEM) or caller.principal == account["owner_ref"]):
            raise NotAuthorized("caller may not read this account")
        return self._balance_view(account)

    def get_receipt(self, caller: TrustedCaller, request_id: str) -> dict[str, Any]:
        """The stored receipt of the caller's own request (lost-response
        recovery). Scoped to the caller's principal."""
        request_id = _check_id(request_id, "request_id")
        row = self.db.execute(
            "SELECT receipt FROM operations WHERE initiator = ? AND request_id = ?",
            (caller.principal, request_id),
        ).fetchone()
        if row is None:
            raise NotFound("no operation for this request_id")
        return json.loads(row["receipt"])

    def get_operation(self, caller: TrustedCaller, operation_id: str) -> dict[str, Any]:
        operation_id = _check_id(operation_id, "operation_id")
        row = self.db.execute(
            "SELECT o.receipt, o.initiator, pa.owner_ref AS payer_owner, pe.owner_ref AS payee_owner "
            "FROM operations o "
            "LEFT JOIN accounts pa ON pa.account_id = o.payer_account_id "
            "LEFT JOIN accounts pe ON pe.account_id = o.payee_account_id "
            "WHERE o.operation_id = ?",
            (operation_id,),
        ).fetchone()
        if row is None:
            raise NotFound(f"unknown operation {operation_id}")
        if not (
            caller.can(CAP_SYSTEM)
            or caller.principal in (row["initiator"], row["payer_owner"], row["payee_owner"])
        ):
            raise NotAuthorized("caller may not read this operation")
        return json.loads(row["receipt"])

    def get_hold(self, caller: TrustedCaller, hold_id: str) -> dict[str, Any]:
        hold_id = _check_id(hold_id, "hold_id")
        row = self.db.execute(
            "SELECT h.*, pa.owner_ref AS payer_owner, pe.owner_ref AS payee_owner "
            "FROM holds h JOIN accounts pa ON pa.account_id = h.account_id "
            "JOIN accounts pe ON pe.account_id = h.payee_account_id WHERE h.hold_id = ?",
            (hold_id,),
        ).fetchone()
        if row is None:
            raise NotFound(f"unknown hold {hold_id}")
        if not (
            caller.can(CAP_SYSTEM)
            or caller.principal in (row["initiator"], row["payer_owner"], row["payee_owner"])
        ):
            raise NotAuthorized("caller may not read this hold")
        return {k: row[k] for k in row.keys() if k not in ("payer_owner", "payee_owner")}

    # -- verification ---------------------------------------------------------

    @staticmethod
    def _verify_setup_events(
        assets: dict[str, dict], accounts: dict[str, dict], events: dict[str, dict],
    ) -> list[str]:
        """Each asset has exactly its asset-defined event and each explicitly
        opened (agent/system) account its account-opened event, with the
        deterministic id, the right type, and a payload, actor and timestamp
        matching the stored setup row. The issuance contra account is created
        by define_asset and has no event of its own.

        Only recorded facts are compared. `initiator` is in the payload but
        not stored in the setup rows, so only its presence and form are
        checked; its value cannot be confirmed from the database.
        """
        problems: list[str] = []
        # event_id -> (label, event_type, expected payload fields, actor, occurred_at)
        expected: dict[str, tuple[str, str, dict[str, Any], str, str]] = {}
        for code, asset in assets.items():
            expected[outbox.event_id_for(_asset_source_id(code))] = (
                f"asset {code}", EVENT_ASSET_DEFINED,
                {
                    "asset_code": code, "precision": asset["precision"],
                    "max_supply": asset["max_supply"],
                    "issuance_account_id": issuance_account_id(code),
                    "actor": asset["created_by"],
                },
                asset["created_by"], asset["created_at"],
            )
        for account_id, account in accounts.items():
            if account["kind"] == KIND_ISSUANCE:
                continue
            expected[outbox.event_id_for(_account_source_id(account_id))] = (
                f"account {account_id}", EVENT_ACCOUNT_OPENED,
                {
                    "account_id": account_id, "asset_code": account["asset_code"],
                    "kind": account["kind"], "owner_ref": account["owner_ref"],
                    "actor": account["created_by"],
                },
                account["created_by"], account["created_at"],
            )

        for event_id, (label, event_type, fields, actor, occurred_at) in expected.items():
            event = events.get(event_id)
            if event is None:
                problems.append(f"{label}: no setup event")
                continue
            try:
                payload = json.loads(event["payload"])
            except (TypeError, ValueError):
                payload = None
            if (
                event["event_type"] != event_type
                or event["actor"] != actor
                or event["occurred_at"] != occurred_at
                or not isinstance(payload, dict)
                or set(payload) != set(fields) | {"initiator"}
                or any(payload[k] != v or type(payload[k]) is not type(v)
                       for k, v in fields.items())
                or not isinstance(payload["initiator"], str)
                or not ID_RE.fullmatch(payload["initiator"])
            ):
                problems.append(f"{label}: setup event does not match")

        for event_id, event in events.items():
            if event["event_type"] in SETUP_EVENT_TYPES and event_id not in expected:
                problems.append(f"event {event_id}: no setup record")
        return problems

    def verify(self) -> dict[str, Any]:
        """Recompute everything from the immutable history and compare.

        Internal integrity check (no caller scoping). All arithmetic is in
        Python integers, so it cannot overflow the way SQL SUM() over a long
        history can. Reads one consistent snapshot and writes nothing.

        Setup events (asset defined, account opened) are checked against the
        assets and accounts rows; see _verify_setup_events. This detects
        missing, altered and orphan event rows. It is not tamper-proofing: a
        party with write access to the database file can rewrite setup rows
        and their events consistently.
        """
        problems: list[str] = []
        with transaction(self.db, immediate=False) as conn:
            assets = {r["asset_code"]: dict(r) for r in conn.execute("SELECT * FROM assets")}
            accounts = {r["account_id"]: dict(r) for r in conn.execute("SELECT * FROM accounts")}
            balances = {r["account_id"]: dict(r) for r in conn.execute("SELECT * FROM balances")}
            ops = {
                r["operation_id"]: dict(r)
                for r in conn.execute("SELECT * FROM operations ORDER BY seq")
            }
            postings = {r["posting_id"]: dict(r) for r in conn.execute("SELECT * FROM postings")}
            lines = [dict(r) for r in conn.execute("SELECT * FROM posting_lines ORDER BY line_id")]
            holds = {r["hold_id"]: dict(r) for r in conn.execute("SELECT * FROM holds")}
            events = {
                r["event_id"]: dict(r)
                for r in conn.execute(
                    "SELECT event_id, event_type, actor, payload, occurred_at FROM audit_outbox"
                )
            }
            incidents = {
                r["incident_id"]: dict(r)
                for r in conn.execute("SELECT * FROM metered_incidents")
            }
            external = read_external_snapshot(conn)

        def is_int(v: Any) -> bool:
            return type(v) is int

        # Accounts and balance rows correspond one to one.
        for account_id, account in accounts.items():
            if account["asset_code"] not in assets:
                problems.append(f"account {account_id}: unknown asset")
            if account_id not in balances:
                problems.append(f"account {account_id}: no balance row")
        for account_id in balances:
            if account_id not in accounts:
                problems.append(f"balance {account_id}: no account")
        for code in assets:
            issuance = issuance_account_id(code)
            if accounts.get(issuance, {}).get("kind") != KIND_ISSUANCE:
                problems.append(f"asset {code}: missing issuance account")

        # Postings: balanced, single-asset, linked to their operation.
        posted_calc = {account_id: 0 for account_id in accounts}
        by_posting: dict[str, list[dict]] = {}
        for line in lines:
            by_posting.setdefault(line["posting_id"], []).append(line)
            if not is_int(line["amount"]) or line["amount"] <= 0:
                problems.append(f"line {line['line_id']}: bad amount")
                continue
            if line["account_id"] not in accounts:
                problems.append(f"line {line['line_id']}: unknown account")
                continue
            sign = 1 if line["side"] == "credit" else -1
            posted_calc[line["account_id"]] += sign * line["amount"]
        for posting_id, posting in postings.items():
            plines = by_posting.get(posting_id, [])
            debit = sum(l["amount"] for l in plines if l["side"] == "debit")
            credit = sum(l["amount"] for l in plines if l["side"] == "credit")
            if len(plines) < 2 or debit != credit:
                problems.append(f"posting {posting_id}: not balanced")
            for l in plines:
                if l["asset_code"] != posting["asset_code"] or (
                    accounts.get(l["account_id"], {}).get("asset_code") != posting["asset_code"]
                ):
                    problems.append(f"posting {posting_id}: mixed assets")
            op = ops.get(posting["operation_id"])
            if op is None or op["posting_id"] != posting_id:
                problems.append(f"posting {posting_id}: not linked to its operation")
        for posting_id in by_posting:
            if posting_id not in postings:
                problems.append(f"lines without posting {posting_id}")

        # Operations: shape, posting linkage, receipt, event.
        compensated: dict[str, int] = {}
        for op_id, op in ops.items():
            if not is_int(op["amount"]) or op["amount"] <= 0:
                problems.append(f"operation {op_id}: bad amount")
                continue
            if op["op_type"] in POSTING_OPS:
                plines = by_posting.get(op["posting_id"] or "", [])
                expected = sorted([
                    ("credit", op["payee_account_id"], op["amount"]),
                    ("debit", op["payer_account_id"], op["amount"]),
                ])
                got = sorted((l["side"], l["account_id"], l["amount"]) for l in plines)
                # The posting must be this operation's own: operations.posting_id
                # is not unique, so two operations could otherwise claim one.
                if (
                    op["posting_id"] not in postings
                    or postings[op["posting_id"]]["operation_id"] != op_id
                    or got != expected
                ):
                    problems.append(f"operation {op_id}: posting does not match")
            elif op["posting_id"] is not None:
                problems.append(f"operation {op_id}: unexpected posting")
            if op["op_type"] == OP_COMPENSATE:
                target = op["compensates_operation_id"]
                if target not in ops:
                    problems.append(f"operation {op_id}: compensates unknown operation")
                else:
                    compensated[target] = compensated.get(target, 0) + op["amount"]
            try:
                receipt = json.loads(op["receipt"])
            except ValueError:
                receipt = {}
            if (receipt.get("operation_id"), receipt.get("amount")) != (op_id, op["amount"]):
                problems.append(f"operation {op_id}: receipt does not match")
            event = events.get(outbox.event_id_for(op_id))
            if event is None:
                problems.append(f"operation {op_id}: no event")
            else:
                payload = json.loads(event["payload"])
                if (
                    event["event_type"] != EVENT_TYPES[op["op_type"]]
                    or payload.get("operation_id") != op_id
                    or payload.get("amount") != op["amount"]
                ):
                    problems.append(f"operation {op_id}: event does not match")
        for target, total in compensated.items():
            if total > ops[target]["amount"]:
                problems.append(f"operation {target}: over-compensated")
        operation_events = set(EVENT_TYPES.values())
        expected_ids = {outbox.event_id_for(op_id) for op_id in ops}
        for event_id, event in events.items():
            if event["event_type"] in operation_events and event_id not in expected_ids:
                problems.append(f"event {event_id}: no operation")

        problems.extend(self._verify_setup_events(assets, accounts, events))
        # Metered incidents: exactly their opened/resolved events, exact content.
        problems.extend(verify_incident_events(incidents, events))
        # External receipts: identity, evidence history, credit linkage and
        # their events, recomputed from the stored evidence.
        problems.extend(verify_external_records(
            assets=assets, accounts=accounts, operations=ops, postings=postings,
            lines_by_posting=by_posting, events=events, **external,
        ))
        known_events = (
            operation_events | SETUP_EVENT_TYPES | INCIDENT_EVENT_TYPES | EXTERNAL_EVENT_TYPES
        )
        for event_id, event in events.items():
            if event["event_type"] not in known_events:
                problems.append(f"event {event_id}: unknown event type")

        # Holds: reconstruct held amounts and check lifecycle linkage.
        held_calc = {account_id: 0 for account_id in accounts}
        for hold_id, hold in holds.items():
            op = ops.get(hold["operation_id"])
            if op is None or op["op_type"] != OP_HOLD or op["hold_id"] != hold_id or (
                op["amount"], op["payer_account_id"], op["payee_account_id"]
            ) != (hold["amount"], hold["account_id"], hold["payee_account_id"]):
                problems.append(f"hold {hold_id}: does not match its operation")
            if hold["status"] == "open":
                if hold["account_id"] in held_calc:
                    held_calc[hold["account_id"]] += hold["amount"]
                continue
            closer = ops.get(hold["closed_by_operation_id"])
            want = OP_CAPTURE if hold["status"] == "captured" else OP_VOID
            amount = hold["captured_amount"] if want == OP_CAPTURE else hold["released_amount"]
            if closer is None or closer["op_type"] != want or closer["hold_id"] != hold_id or (
                closer["amount"] != amount
            ):
                problems.append(f"hold {hold_id}: closing operation does not match")
        for op_id, op in ops.items():
            if op["op_type"] in (OP_CAPTURE, OP_VOID):
                hold = holds.get(op["hold_id"])
                if hold is None or hold["closed_by_operation_id"] != op_id:
                    problems.append(f"operation {op_id}: hold not closed by it")

        # Materialized balances vs. history, and the hard invariants.
        summary: dict[str, dict[str, int]] = {
            code: {"supply": 0, "circulating": 0, "held": 0, "net": 0} for code in assets
        }
        for account_id, account in accounts.items():
            balance = balances.get(account_id)
            if balance is None:
                continue
            posted, held = balance["posted"], balance["held"]
            if not (is_int(posted) and is_int(held)):
                problems.append(f"account {account_id}: non-integer balance")
                continue
            if posted != posted_calc[account_id]:
                problems.append(
                    f"account {account_id}: posted {posted} != reconstructed {posted_calc[account_id]}"
                )
            if held != held_calc[account_id]:
                problems.append(
                    f"account {account_id}: held {held} != reconstructed {held_calc[account_id]}"
                )
            if balance["kind"] != account["kind"]:
                problems.append(f"account {account_id}: kind mismatch")
            calc_posted, calc_held = posted_calc[account_id], held_calc[account_id]
            asset = assets.get(account["asset_code"])
            totals = summary.get(account["asset_code"])
            if asset is None or totals is None:
                continue
            totals["net"] += calc_posted
            if account["kind"] == KIND_ISSUANCE:
                totals["supply"] = -calc_posted
                if calc_posted > 0 or calc_held != 0 or -calc_posted > asset["max_supply"]:
                    problems.append(f"issuance {account_id}: out of range")
            else:
                totals["circulating"] += calc_posted
                totals["held"] += calc_held
                if calc_posted < 0 or calc_held < 0 or calc_held > calc_posted:
                    problems.append(f"account {account_id}: negative or over-held")
        for code, totals in summary.items():
            if totals["net"] != 0 or totals["supply"] != totals["circulating"]:
                problems.append(f"asset {code}: not conserved")

        return {
            "ok": not problems,
            "problems": problems,
            "assets": summary,
            "operations": len(ops),
            "postings": len(postings),
            "holds": len(holds),
            "events": len(events),
            "external_receipts": len(external["receipts"]),
        }
