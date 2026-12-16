"""Trusted log service (cp-log).

Owns ledger.db exclusively. Exposes an append-only interface over a unix socket:
there is no update verb and no delete verb to call, from any uid. Changing
history therefore needs write access to the database file, or control of this
process.

What protects history, and how far, is deliberately limited:

* The hash chain is unkeyed SHA-256. `verify` detects an edit or deletion that
  leaves the rest of the chain untouched. Someone who can write the file can
  also recompute every later hash, and the result verifies cleanly; only
  comparison with a copy held elsewhere exposes that. Removing entries from the
  end is not detected by `verify` at all.
* The export copies entries to object storage on a timer (hourly by default).
  Entries not yet exported have no outside copy. The export does not check the
  chain first, so it copies whatever the database holds at the time, and its
  progress marker lives in the same database. It is a separate copy, not proof
  of integrity, and nothing yet compares it with the live database.
* The copy is unalterable only on an S3 bucket whose object lock and default
  retention are configured outside this code. The `local` backend (the
  default) writes ordinary files.

Producer is set by this service from the caller's peer uid, never taken from
the message. Actor, account and execution ids are still what the calling
service says they are.

Two streams that must never be merged:

  trusted_events — what infrastructure observed and executed. Authoritative.
  agent_claims   — what an agent said, attributed to its account. Stored for
                   analysis. Never authoritative.

Agents have no write path to either. Every caller is a control-plane service,
identified by its peer uid; agents reach this service only indirectly, through
those services. Any number of accounts may be active: events carry account and
execution ids in their payload, and claims and fetch-index rows carry the
account they belong to.

Events sent with a stable `event_id` (the auth service's outbox does this) are
recorded once per (producer, event_id). The duplicate check, the append, the
hash-chain update and the receipt row share one transaction. Sending the same
event again returns the original receipt; the same id with different content is
refused with `event_id_conflict`. The id, the original occurrence time and the
content version are stored inside the payload under `_event`, so the existing
chain covers them with no change to the hash format. The `event_receipts`
lookup table is not itself chained: someone who can write the database can
delete a receipt (a later retry would then append a second copy, visible in
the chain with the same `_event.id`) or forge one. Producer and event-type
checks run before deduplication, so a caller refused for a reserved event type
learns nothing about existing ids.

Some event types can be written by one service only (see RESERVED_EVENT_TYPES):
the Account & Authority namespaces by the auth service, so no other service can
forge a grant, a freeze or a credential event; and research.fetch by the fetch
service, so no other service can manufacture citation evidence.

Monetary records (`balance.*`) are reserved for the optional Balance producer
role. They are accepted only when that role is configured
(`service_users.balance`) AND `balance.trusted_log_delivery` is the boolean
`true` in this service's own configuration; otherwise nobody may write them
(see common.config.balance_log_delivery_enabled). That producer may call
`append` and nothing else, only for BALANCE_EVENT_TYPES, only with a stable
event id, and only with content the redactor leaves unchanged. Metered
incident records (`balance.metered_incident_opened` / `_resolved`) must in
addition have exactly their approved shape (common.metered_incident_events),
and so must external receipt records (`balance.external_observation_recorded`
/ `_held`, common.external_receipt_events).

`query` leaves `balance.*` events out for every caller except the dashboard
(owner) and the log's own uid (operator). In production a caller sees them
only if its uid belongs to exactly one configured role and that role is a
financial reader: a uid shared with any other role never reads them. At
startup in production the log also refuses to run if a financial reader's uid
is shared, whenever the Balance role is configured or the ledger already holds
`balance.*` records (so disabling delivery later does not relax it).
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
from datetime import datetime
from typing import Any

from common.config import (
    BALANCE_DELIVERY_FLAG,
    BALANCE_SECTION,
    Config,
    ConfigError,
    Role,
    balance_log_delivery_enabled,
    get_config,
)
from common.dbutil import connect, transaction, utc_now
from common.hashchain import GENESIS_HASH, canonical_json, entry_hash, verify_chain
from common.external_receipt_events import (
    EXTERNAL_EVENT_TYPES,
    InvalidExternalEvent,
    check_external_event,
)
from common.metered_incident_events import (
    INCIDENT_EVENT_TYPES,
    InvalidIncidentEvent,
    check_incident_event,
)
from common.redact import default_redactor
from common.sockrpc import CallContext, RpcError, RpcServer, UidPolicy
from common.storage import Storage, build_storage
from common.urlnorm import normalize_url

log = logging.getLogger(__name__)

#: Event type whose payload is indexed for the citation cross-check.
FETCH_EVENT_TYPE = "research.fetch"

MAX_QUERY_LIMIT = 1000
MAX_VERIFY_LIMIT = 100_000

#: Lowercase dotted names, e.g. "grant.created". Rejecting anything else keeps
#: the reserved-namespace check below sound: "Grant.created" or " grant.created"
#: cannot slip past it as a look-alike.
EVENT_TYPE_RE = re.compile(r"^[a-z0-9_]+(?:\.[a-z0-9_]+)*$")

#: Event types only one service may write. An entry ending in "." reserves the
#: whole namespace; any other entry is exact.
RESERVED_EVENT_TYPES: dict[str, Role] = {
    # The authority record.
    "account.": Role.AUTH,
    "execution.": Role.AUTH,
    "grant.": Role.AUTH,
    "auth.": Role.AUTH,
    "system.freeze": Role.AUTH,
    "system.unfreeze": Role.AUTH,
    "inference.settled": Role.AUTH,
    "git.commit_trusted": Role.AUTH,
    "git.commit_trust_revoked": Role.AUTH,
    # Citation evidence: feeds fetch_index, which fetched_urls trusts.
    FETCH_EVENT_TYPE: Role.FETCH,
    # Monetary records of Balance & Transactions. Reserved whether or not the
    # Balance producer is configured: without it, nobody may write them.
    "balance.": Role.BALANCE,
}

#: Roles allowed to append to the trusted stream. The uid policy in
#: build_server and the production startup check both use this one list.
#: The optional Balance producer is handled separately (BALANCE_WRITER_ROLE):
#: it may append only BALANCE_EVENT_TYPES and has no other verb.
WRITER_ROLES: tuple[Role, ...] = (
    Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.AUTH, Role.DASH, Role.KILLSWITCH,
)

#: Least-privilege financial producer. Present only when `service_users`
#: names a user for it (see common.config.OPTIONAL_ROLES).
BALANCE_WRITER_ROLE = Role.BALANCE
BALANCE_NAMESPACE = "balance."

#: The only event types the Balance producer may append, and the only types
#: allowed in the `balance.` namespace at all. Must match the types the
#: Balance store writes (checked by tests/test_balance_log_integration.py).
BALANCE_EVENT_TYPES: frozenset[str] = frozenset({
    "balance.asset_defined",
    "balance.account_opened",
    "balance.issued",
    "balance.transferred",
    "balance.hold_placed",
    "balance.hold_captured",
    "balance.hold_voided",
    "balance.compensated",
    # Metered settlement incidents (exact shapes: common.metered_incident_events).
    "balance.metered_incident_opened",
    "balance.metered_incident_resolved",
    # External receipt evidence (exact shapes: common.external_receipt_events).
    "balance.external_observation_recorded",
    "balance.external_observation_held",
})

#: Who may read raw financial records (`balance.*` events) through `query`:
#: the owner boundary (dashboard) and the Trusted Log operator. Every other
#: reader gets query results with those events left out. The Balance
#: producer itself has no query access at all.
FINANCIAL_READER_ROLES: tuple[Role, ...] = (Role.DASH, Role.LOG)

#: Prefix for a producer the peer uid could not pin to a single role. This is
#: always the case in development, where every role is the current uid.
UNVERIFIED_PRODUCER_PREFIX = "unverified:"
MAX_PRODUCER_LABEL = 64

#: Payload key holding the delivery envelope (event id, occurrence time,
#: content version) of an event sent with a stable id. It sits inside the
#: payload so the existing hash chain covers it without any change to the
#: hash format. Callers may not set it themselves.
ENVELOPE_KEY = "_event"

#: Stable event ids: opaque, short, no whitespace.
EVENT_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,127}$")
MAX_EVENT_VERSION = 1000
MAX_OCCURRED_AT_LEN = 64

#: ledger.db schema version (PRAGMA user_version). 0 is the pre-outbox
#: layout; 1 adds event_receipts. Existing rows are never rewritten.
LEDGER_SCHEMA_VERSION = 1

EVENT_RECEIPTS_DDL = """
CREATE TABLE IF NOT EXISTS event_receipts (
    producer       TEXT NOT NULL,
    event_id       TEXT NOT NULL,
    seq            INTEGER NOT NULL UNIQUE REFERENCES trusted_events(seq),
    content_digest TEXT NOT NULL,
    PRIMARY KEY (producer, event_id)
)
"""


def reserved_role(event_type: str) -> Role | None:
    for name, role in RESERVED_EVENT_TYPES.items():
        if event_type == name or (name.endswith(".") and event_type.startswith(name)):
            return role
    return None


def financial_appends_enabled(config: Config) -> bool:
    """Whether this log accepts `balance.*` events at all: the Balance role is
    configured and `balance.trusted_log_delivery` is exactly `true`."""
    return balance_log_delivery_enabled(config)


def _append_roles(config: Config) -> tuple[Role, ...]:
    """Every role that may call `append` under this configuration. The
    Balance producer is an appender only while financial delivery is
    explicitly enabled."""
    if financial_appends_enabled(config):
        return (*WRITER_ROLES, BALANCE_WRITER_ROLE)
    return WRITER_ROLES


def _producer_roles(config: Config) -> tuple[Role, ...]:
    """Roles whose uid must be exclusive in production. A configured Balance
    identity counts even while delivery is disabled: flipping the flag must
    never be what turns a shared uid into a financial writer."""
    if config.has_role(BALANCE_WRITER_ROLE):
        return (*WRITER_ROLES, BALANCE_WRITER_ROLE)
    return WRITER_ROLES


def is_financial_event_type(event_type: str) -> bool:
    return event_type.startswith(BALANCE_NAMESPACE)


def _shared_uids(config: Config, roles: tuple[Role, ...]) -> dict[int, list[str]]:
    shared: dict[int, list[str]] = {}
    for role in roles:
        if not config.has_role(role):
            continue
        uid = config.uid(role)
        holders = sorted(r.value for r in config.roles_of_uid(uid))
        if len(holders) > 1:
            shared[uid] = holders
    return shared


def _describe_shared(shared: dict[int, list[str]]) -> str:
    return "; ".join(
        f"uid {uid} is shared by {', '.join(roles)}" for uid, roles in sorted(shared.items())
    )


def check_writer_uid_separation(config: Config) -> None:
    """Refuse to run in production if a writing role shares its uid.

    Every per-service control here -- reserved event types, derived producers
    -- depends on the kernel telling writers apart by uid. A writing role
    whose uid also belongs to any other role (writer or not) makes that
    impossible: both processes could write each other's reserved events, and
    the producer could only be recorded as unverified.

    Development mode is exempt: there every role is deliberately the current
    uid, and common.config already warns about it at load time.
    """
    if not config.is_production:
        return

    shared = _shared_uids(config, _producer_roles(config))
    if shared:
        raise ConfigError(
            "Refusing to start the trusted log in production: each writing role "
            f"needs its own unix user. {_describe_shared(shared)}."
        )


def check_financial_reader_separation(
    config: Config, *, financial_records_exist: bool = False
) -> None:
    """Refuse to run in production if a financial reader shares its uid.

    Raw `balance.*` records are readable by FINANCIAL_READER_ROLES only
    (owner dashboard and the log operator). If such a uid also belongs to
    another role, that other process could read them too. The check applies
    whenever financial records can exist: the Balance role is configured
    (delivery enabled or not), or the ledger already holds `balance.*`
    records (for example after delivery was disabled and the Balance user
    removed). A configuration without Balance and without financial records
    is left exactly as before.

    Development mode is exempt (every role is one uid there). `query`
    additionally refuses raw financial records to any shared uid in
    production at call time; see LogService._may_read_financial.
    """
    if not config.is_production:
        return
    if not (config.has_role(BALANCE_WRITER_ROLE) or financial_records_exist):
        return

    shared = _shared_uids(config, FINANCIAL_READER_ROLES)
    if shared:
        raise ConfigError(
            "Refusing to start the trusted log in production: raw financial "
            "records may be read only by a financial reader "
            f"({', '.join(r.value for r in FINANCIAL_READER_ROLES)}) with its own "
            f"unix user. {_describe_shared(shared)}."
        )


def _ledger_has_financial_records(conn) -> bool:
    # Range form of "starts with 'balance.'" ('/' follows '.' in ASCII), so
    # the lookup can use ix_events_type_ts instead of scanning the table.
    row = conn.execute(
        "SELECT 1 FROM trusted_events WHERE event_type >= ? AND event_type < ? LIMIT 1",
        (BALANCE_NAMESPACE, BALANCE_NAMESPACE[:-1] + "/"),
    ).fetchone()
    return row is not None


def _scrub_identifier(value: str, field: str) -> str:
    """Identifiers and type names are matched and indexed, so they are refused
    rather than rewritten: a "[REDACTED]" account id would merge unrelated
    rows under one key."""
    if default_redactor.scrub_text(value) != value:
        raise RpcError("bad_request", f"{field} contains secret-like material")
    return value


def _delivery_envelope(args: dict[str, Any]) -> dict[str, Any] | None:
    """Validate the optional stable-id fields. All three or none."""
    event_id = args.get("event_id")
    occurred_at = args.get("occurred_at")
    event_version = args.get("event_version")

    if event_id is None:
        if occurred_at is not None or event_version is not None:
            raise RpcError("bad_request", "occurred_at and event_version require event_id")
        return None

    if not isinstance(event_id, str) or not EVENT_ID_RE.fullmatch(event_id):
        raise RpcError("bad_request", "event_id is malformed")
    _scrub_identifier(event_id, "event_id")

    if not isinstance(occurred_at, str) or not 0 < len(occurred_at) <= MAX_OCCURRED_AT_LEN:
        raise RpcError("bad_request", "occurred_at required with event_id")
    try:
        datetime.fromisoformat(occurred_at)
    except ValueError:
        raise RpcError("bad_request", "occurred_at must be an ISO 8601 time") from None

    if type(event_version) is not int or not 1 <= event_version <= MAX_EVENT_VERSION:
        raise RpcError("bad_request", "event_version must be a positive integer")

    return {"id": event_id, "occurred_at": occurred_at, "version": event_version}


def _content_digest(event_type: str, actor: str, payload: Any, envelope: dict[str, Any]) -> str:
    """Digest of the canonical event as received (after redaction), excluding
    log-side values (ts, seq, producer is part of the key instead)."""
    material = canonical_json(
        {
            "event_type": event_type,
            "actor": actor,
            "payload": payload,
            "occurred_at": envelope["occurred_at"],
            "version": envelope["version"],
        }
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _bounded_limit(value: Any, default: int, maximum: int) -> int:
    """Clamp a caller-supplied limit. SQLite treats a negative LIMIT as "no
    limit", so a bare min() would let `limit=-1` bypass the cap."""
    try:
        limit = int(value) if value is not None else default
    except (TypeError, ValueError):
        raise RpcError("bad_request", "limit must be an integer") from None
    return max(1, min(limit, maximum))


SCHEMA = """
CREATE TABLE IF NOT EXISTS trusted_events (
    seq        INTEGER PRIMARY KEY AUTOINCREMENT,
    ts         TEXT NOT NULL,
    producer   TEXT NOT NULL,
    event_type TEXT NOT NULL,
    actor      TEXT NOT NULL,
    payload    TEXT NOT NULL,
    prev_hash  TEXT NOT NULL,
    entry_hash TEXT NOT NULL UNIQUE
);
CREATE INDEX IF NOT EXISTS ix_events_type_ts ON trusted_events(event_type, ts);
CREATE INDEX IF NOT EXISTS ix_events_actor   ON trusted_events(actor, ts);

CREATE TABLE IF NOT EXISTS agent_claims (
    seq          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts           TEXT NOT NULL,
    producer     TEXT NOT NULL,
    account_id   TEXT NOT NULL,
    execution_id TEXT,
    claim_type   TEXT NOT NULL,
    payload      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_claims_type_ts ON agent_claims(claim_type, ts);
CREATE INDEX IF NOT EXISTS ix_claims_account_ts ON agent_claims(account_id, ts);

-- Populated from research.fetch events. This is what makes the citation
-- cross-check a cheap indexed lookup rather than a table scan of JSON.
-- account_id comes from the event payload; a fetch with no account_id is
-- indexed but can never satisfy an account's citation check.
CREATE TABLE IF NOT EXISTS fetch_index (
    url_normalized TEXT NOT NULL,
    account_id     TEXT,
    seq            INTEGER NOT NULL REFERENCES trusted_events(seq),
    ts             TEXT NOT NULL,
    status         INTEGER,
    content_hash   TEXT,
    body_key       TEXT
);
CREATE INDEX IF NOT EXISTS ix_fetch_account_url ON fetch_index(account_id, url_normalized);

CREATE TABLE IF NOT EXISTS export_state (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"""


class LogService:
    def __init__(self, config: Config) -> None:
        # Before touching the database: a misconfigured production service
        # must not create or open the ledger at all.
        check_writer_uid_separation(config)
        check_financial_reader_separation(config)
        self.config = config
        self.db = connect(config.paths.ledger_db)
        try:
            self.db.executescript(SCHEMA)
            self._migrate()
            # Financial records outlive the configuration that allowed them.
            # With no Balance role configured any more, existing `balance.*`
            # rows still require exclusive reader identities.
            if config.is_production and not config.has_role(BALANCE_WRITER_ROLE):
                check_financial_reader_separation(
                    config, financial_records_exist=_ledger_has_financial_records(self.db)
                )
        except BaseException:
            self.db.close()
            raise
        self._report_financial_delivery_state()
        self._append_lock = asyncio.Lock()
        self._storage: Storage = build_storage(
            config.section("storage"), config.paths.worm_dir
        )
        self._export_interval = int(
            config.section("storage").get("worm_export_interval_seconds", 3600)
        )

    def _migrate(self) -> None:
        """Bring an existing ledger up to LEDGER_SCHEMA_VERSION.

        Additive only: a pre-outbox ledger gains the receipts table. No
        existing event, hash or index row is read back or rewritten, so
        historical hashes and `verify` results are unchanged. A ledger written
        by newer code is refused rather than guessed at.
        """
        with transaction(self.db) as conn:
            version = conn.execute("PRAGMA user_version").fetchone()[0]
            if version > LEDGER_SCHEMA_VERSION or version < 0:
                raise RuntimeError(f"Unsupported ledger schema version: {version}")
            if version < 1:
                conn.execute(EVENT_RECEIPTS_DDL)
                conn.execute("PRAGMA user_version = 1")

    def _report_financial_delivery_state(self) -> None:
        """Say why monetary events will be refused, without refusing to start:
        other producers must keep working when the Balance opt-in is off or
        malformed."""
        if not self.config.has_role(BALANCE_WRITER_ROLE) or financial_appends_enabled(self.config):
            return
        section = self.config.raw.get(BALANCE_SECTION)
        flag = section.get(BALANCE_DELIVERY_FLAG) if isinstance(section, dict) else None
        if section is not None and not isinstance(section, dict):
            log.warning(
                "config section '%s' is not a mapping; Balance financial events "
                "will be refused", BALANCE_SECTION,
            )
        elif flag is not None and type(flag) is not bool:
            log.warning(
                "%s.%s must be true or false (got %s); Balance financial events "
                "will be refused", BALANCE_SECTION, BALANCE_DELIVERY_FLAG, type(flag).__name__,
            )
        else:
            log.info(
                "Balance role configured but %s.%s is not true; Balance financial "
                "events will be refused", BALANCE_SECTION, BALANCE_DELIVERY_FLAG,
            )

    # -- chain head ------------------------------------------------------

    def _head_hash(self, conn=None) -> str:
        row = (conn or self.db).execute(
            "SELECT entry_hash FROM trusted_events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        return row["entry_hash"] if row else GENESIS_HASH

    # -- caller identity -------------------------------------------------

    def _producer(self, ctx: CallContext, claimed: Any) -> str:
        """Who wrote this row, from the kernel's answer rather than the message.

        A uid that belongs to exactly one role is recorded as that role, and the
        caller's label is ignored. A uid shared by several roles (every role in
        development) cannot be pinned down, so the caller's label is kept but
        marked unverified, redacted and length-capped.
        """
        roles = [role for role, uid in self.config.service_uids.items() if uid == ctx.uid]
        if len(roles) == 1:
            return roles[0].value
        label = default_redactor.scrub_text(str(claimed or "unknown"))[:MAX_PRODUCER_LABEL]
        return UNVERIFIED_PRODUCER_PREFIX + label

    def _is_balance_producer(self, ctx: CallContext) -> bool:
        """True only when the kernel uid pins the caller to the Balance role
        alone. In development (one shared uid) this is never true, so the
        restriction below cannot be demonstrated there."""
        return self.config.roles_of_uid(ctx.uid) == [BALANCE_WRITER_ROLE]

    def _may_read_financial(self, ctx: CallContext) -> bool:
        """Whether this caller may see raw `balance.*` records.

        In production the uid must pin the caller to exactly one configured
        role, and that role must be a financial reader. A uid shared with any
        other role (writer or not) is ambiguous and never qualifies, even if
        startup checks were bypassed or the ledger gained financial records
        after startup. Development keeps the plain membership test: there
        every role is one uid and nothing can be told apart.
        """
        if self.config.is_production:
            roles = self.config.roles_of_uid(ctx.uid)
            return len(roles) == 1 and roles[0] in FINANCIAL_READER_ROLES
        return ctx.uid in self.config.uids(*FINANCIAL_READER_ROLES)

    def _check_financial_append(
        self,
        ctx: CallContext,
        event_type: str,
        raw_actor: Any,
        payload: dict[str, Any],
        envelope: dict[str, Any] | None,
    ) -> None:
        """Extra rules for monetary records, run before deduplication.

        * The Balance producer may append only BALANCE_EVENT_TYPES, so it
          cannot write general events or pose as another kind of producer.
        * Only those types exist in the `balance.` namespace.
        * Monetary records carry a stable id (outbox delivery only).
        * Their actor and payload must pass redaction unchanged. They hold
          only identifiers and exact integers; if the redactor would alter
          any of it (a reference shaped like a token, a sensitive key name),
          the event is refused instead of being stored with a silently
          changed amount, account or reference.
        * Metered incident records must have exactly their approved shape
          (common.metered_incident_events): no raw evidence, no free text.
        """
        balance_caller = self._is_balance_producer(ctx)
        financial = is_financial_event_type(event_type)
        if not (balance_caller or financial):
            return
        if event_type not in BALANCE_EVENT_TYPES:
            raise RpcError(
                "denied",
                "balance producer may append only approved monetary event types"
                if balance_caller
                else "event type is not an approved monetary event type",
            )
        if envelope is None:
            raise RpcError("bad_request", "monetary events require event_id")
        if not isinstance(raw_actor, str) or not raw_actor:
            raise RpcError("bad_request", "monetary events require an actor")
        if default_redactor.scrub_text(raw_actor) != raw_actor:
            raise RpcError("bad_request", "actor contains secret-like material")
        if default_redactor.scrub(payload) != payload:
            raise RpcError(
                "bad_request",
                "monetary event would be altered by redaction; refused, not rewritten",
            )
        if event_type in INCIDENT_EVENT_TYPES:
            # Incident records have one exact shape: identifiers, codes, a
            # digest and exact integers only, never raw evidence.
            try:
                check_incident_event(event_type, payload)
            except InvalidIncidentEvent as exc:
                raise RpcError("bad_request", f"malformed metered incident event: {exc}") from None
        if event_type in EXTERNAL_EVENT_TYPES:
            # External receipt records have one exact shape: digests, codes
            # and exact integers only, never a raw reference or account.
            try:
                check_external_event(event_type, payload)
            except InvalidExternalEvent as exc:
                raise RpcError("bad_request", f"malformed external receipt event: {exc}") from None

    # -- verbs -----------------------------------------------------------

    async def append(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        producer = self._producer(ctx, args.get("producer"))
        event_type = str(args.get("event_type") or "")
        # Actor is a free-text label: scrubbed, not refused, so an authority
        # event is never lost because its actor looked like a credential.
        actor = default_redactor.scrub_text(str(args.get("actor") or "SYSTEM"))
        payload = args.get("payload") or {}

        if not event_type:
            raise RpcError("bad_request", "event_type required")
        if not EVENT_TYPE_RE.fullmatch(event_type):
            raise RpcError("bad_request", "event_type must be lowercase dotted words")
        _scrub_identifier(event_type, "event_type")
        if not isinstance(payload, dict):
            raise RpcError("bad_request", "payload must be an object")
        if ENVELOPE_KEY in payload:
            raise RpcError("bad_request", f"payload key {ENVELOPE_KEY!r} is reserved")
        envelope = _delivery_envelope(args)

        # The uid check is the kernel's answer, not the caller's: a service that
        # may write events in general still cannot write the authority record.
        # It runs before deduplication, so a refused caller never learns
        # whether an event id exists or receives another producer's receipt.
        if is_financial_event_type(event_type) and not financial_appends_enabled(self.config):
            # Receiving-boundary opt-in, independent of the delivery client:
            # without service_users.balance AND balance.trusted_log_delivery
            # set to exactly `true`, no caller may write monetary records.
            raise RpcError("denied", "monetary events are not enabled on this log")
        role = reserved_role(event_type)
        if role is not None and (
            not self.config.has_role(role) or ctx.uid != self.config.uid(role)
        ):
            # An unconfigured optional role (Balance) owns its namespace too:
            # nobody may write it then. Fail closed.
            raise RpcError("denied", f"event type reserved for {role.value} service")
        self._check_financial_append(ctx, event_type, args.get("actor"), payload, envelope)

        # Redact again here, not only in the client. A caller that forgets (or
        # a compromised one that deliberately skips it) must not be able to
        # write a secret into the permanent record.
        payload = default_redactor.scrub(payload)

        digest = None
        if envelope is not None:
            digest = _content_digest(event_type, actor, payload, envelope)
            payload = {**payload, ENVELOPE_KEY: envelope}

        async with self._append_lock:
            # Head and timestamp are read inside the IMMEDIATE transaction, so
            # the chain cannot fork and ts order follows seq order even if a
            # second writer ever opened this database. The duplicate check,
            # the event, its index rows and its receipt share that transaction.
            with transaction(self.db) as conn:
                if envelope is not None:
                    existing = conn.execute(
                        "SELECT r.seq AS seq, r.content_digest AS content_digest, "
                        "e.entry_hash AS entry_hash, e.ts AS ts "
                        "FROM event_receipts r "
                        "LEFT JOIN trusted_events e ON e.seq = r.seq "
                        "WHERE r.producer = ? AND r.event_id = ?",
                        (producer, envelope["id"]),
                    ).fetchone()
                    if existing is not None:
                        if existing["entry_hash"] is None:
                            log.error(
                                "receipt for event_id=%s points at missing seq %s",
                                envelope["id"], existing["seq"],
                            )
                            raise RpcError(
                                "receipt_inconsistent",
                                "receipt exists but its event is missing",
                            )
                        if existing["content_digest"] != digest:
                            log.warning(
                                "refused event_id=%s from %s: content differs from "
                                "the event already recorded at seq %s",
                                envelope["id"], producer, existing["seq"],
                            )
                            raise RpcError(
                                "event_id_conflict",
                                "event_id already recorded with different content",
                            )
                        return {
                            "seq": existing["seq"],
                            "entry_hash": existing["entry_hash"],
                            "ts": existing["ts"],
                            "event_id": envelope["id"],
                            "duplicate": True,
                        }

                ts = utc_now()
                prev = self._head_hash(conn)
                entry_digest = entry_hash(
                    prev_hash=prev,
                    ts=ts,
                    producer=producer,
                    event_type=event_type,
                    actor=actor,
                    payload=payload,
                )
                cursor = conn.execute(
                    "INSERT INTO trusted_events "
                    "(ts, producer, event_type, actor, payload, prev_hash, entry_hash) "
                    "VALUES (?,?,?,?,?,?,?)",
                    (
                        ts,
                        producer,
                        event_type,
                        actor,
                        json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str),
                        prev,
                        entry_digest,
                    ),
                )
                seq = cursor.lastrowid

                if event_type == FETCH_EVENT_TYPE and payload.get("url"):
                    account_id = payload.get("account_id")
                    conn.execute(
                        "INSERT INTO fetch_index "
                        "(url_normalized, account_id, seq, ts, status, content_hash, body_key) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (
                            normalize_url(str(payload["url"])),
                            account_id if isinstance(account_id, str) and account_id else None,
                            seq,
                            ts,
                            payload.get("status"),
                            payload.get("content_hash"),
                            payload.get("body_key"),
                        ),
                    )

                if envelope is not None:
                    conn.execute(
                        "INSERT INTO event_receipts (producer, event_id, seq, content_digest) "
                        "VALUES (?,?,?,?)",
                        (producer, envelope["id"], seq, digest),
                    )

        receipt = {"seq": seq, "entry_hash": entry_digest, "ts": ts}
        if envelope is not None:
            receipt.update(event_id=envelope["id"], duplicate=False)
        return receipt

    async def append_claim(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        """Record something an agent asserted. Deliberately not hash-chained: this
        stream carries no authority, so its integrity is not load-bearing.

        The claim must name the account it came from. The relaying service gets
        that from token introspection; this service cannot check it, and only
        records it.
        """
        payload = args.get("payload") or {}
        if not isinstance(payload, dict):
            raise RpcError("bad_request", "payload must be an object")
        account_id = args.get("account_id")
        if not isinstance(account_id, str) or not account_id:
            raise RpcError("bad_request", "account_id required")
        _scrub_identifier(account_id, "account_id")
        execution_id = args.get("execution_id")
        if execution_id is not None:
            if not isinstance(execution_id, str) or not execution_id:
                raise RpcError("bad_request", "execution_id must be a non-empty string")
            _scrub_identifier(execution_id, "execution_id")
        ts = utc_now()
        with transaction(self.db) as conn:
            cursor = conn.execute(
                "INSERT INTO agent_claims "
                "(ts, producer, account_id, execution_id, claim_type, payload) "
                "VALUES (?,?,?,?,?,?)",
                (
                    ts,
                    self._producer(ctx, args.get("producer")),
                    account_id,
                    execution_id,
                    default_redactor.scrub_text(str(args.get("claim_type") or "unspecified")),
                    json.dumps(
                        default_redactor.scrub(payload),
                        sort_keys=True,
                        separators=(",", ":"),
                        default=str,
                    ),
                ),
            )
        return {"seq": cursor.lastrowid, "ts": ts}

    async def query(self, ctx: CallContext, args: dict[str, Any]) -> list[dict[str, Any]]:
        limit = _bounded_limit(args.get("limit"), 100, MAX_QUERY_LIMIT)
        clauses: list[str] = []
        params: list[Any] = []

        if args.get("event_type"):
            clauses.append("event_type = ?")
            params.append(str(args["event_type"]))
        if args.get("event_type_prefix"):
            clauses.append("event_type LIKE ?")
            params.append(f"{args['event_type_prefix']}%")
        if args.get("actor"):
            clauses.append("actor = ?")
            params.append(str(args["actor"]))
        if args.get("since"):
            clauses.append("ts >= ?")
            params.append(str(args["since"]))
        if args.get("after_seq"):
            clauses.append("seq > ?")
            params.append(int(args["after_seq"]))
        if not self._may_read_financial(ctx):
            # Raw monetary records stay inside the owner / log-operator
            # boundary. Left out silently, so a filtered query looks the same
            # as one with no matches.
            clauses.append("substr(event_type, 1, ?) != ?")
            params.extend((len(BALANCE_NAMESPACE), BALANCE_NAMESPACE))

        where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        order = "ASC" if args.get("ascending") else "DESC"
        rows = self.db.execute(
            f"SELECT * FROM trusted_events {where} ORDER BY seq {order} LIMIT ?",
            (*params, limit),
        ).fetchall()

        return [
            {
                "seq": row["seq"],
                "ts": row["ts"],
                "producer": row["producer"],
                "event_type": row["event_type"],
                "actor": row["actor"],
                "payload": json.loads(row["payload"]),
                "entry_hash": row["entry_hash"],
            }
            for row in rows
        ]

    async def fetched_urls(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        """Citation cross-check.

        Given URLs an account cited as evidence, report which ones that same
        account actually fetched. A citation that was never fetched is either
        hallucinated or laundered from somewhere else — including from another
        account's fetches — and whoever reviews the work should see it before
        approving anything built on it.
        """
        urls = args.get("urls") or []
        if not isinstance(urls, list):
            raise RpcError("bad_request", "urls must be a list")
        if len(urls) > 200:
            raise RpcError("bad_request", "too many urls")
        account_id = args.get("account_id")
        if not isinstance(account_id, str) or not account_id:
            raise RpcError("bad_request", "account_id required")

        result: dict[str, Any] = {}
        for raw in urls:
            key = str(raw)
            row = self.db.execute(
                "SELECT ts, status, content_hash, body_key FROM fetch_index "
                "WHERE account_id = ? AND url_normalized = ? ORDER BY seq DESC LIMIT 1",
                (account_id, normalize_url(key)),
            ).fetchone()
            result[key] = (
                {
                    "fetched": True,
                    "ts": row["ts"],
                    "status": row["status"],
                    "content_hash": row["content_hash"],
                    "body_key": row["body_key"],
                }
                if row
                else {"fetched": False}
            )
        return result

    async def verify(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        """Re-derive the hash chain over a window and report the first break.

        The start of the window is anchored: its first entry must
        be `from_seq` itself, and must link to the entry before it (or to the
        genesis hash). Otherwise deleting the entry a check starts at would go
        unnoticed. Deleting entries from the *end* of the log is not detectable
        here; compare `stats.head_hash` with the WORM export for that.
        """
        try:
            start = int(args.get("from_seq") or 1)
        except (TypeError, ValueError):
            raise RpcError("bad_request", "from_seq must be an integer") from None
        if start < 1:
            raise RpcError("bad_request", "from_seq must be >= 1")
        limit = _bounded_limit(args.get("limit"), MAX_QUERY_LIMIT, MAX_VERIFY_LIMIT)

        if start == 1:
            anchor = GENESIS_HASH
        else:
            before = self.db.execute(
                "SELECT entry_hash FROM trusted_events WHERE seq = ?", (start - 1,)
            ).fetchone()
            if before is None:
                return {
                    "ok": False,
                    "first_bad_seq": start - 1,
                    "reason": f"anchor entry {start - 1} missing",
                    "checked": 0,
                }
            anchor = before["entry_hash"]

        rows = self.db.execute(
            "SELECT * FROM trusted_events WHERE seq >= ? ORDER BY seq ASC LIMIT ?",
            (start, limit),
        ).fetchall()

        entries = [
            {
                "seq": row["seq"],
                "ts": row["ts"],
                "producer": row["producer"],
                "event_type": row["event_type"],
                "actor": row["actor"],
                "payload": row["payload"],
                "prev_hash": row["prev_hash"],
                "entry_hash": row["entry_hash"],
            }
            for row in rows
        ]
        ok, bad_seq, reason = verify_chain(
            entries, expected_first_seq=start, expected_prev_hash=anchor
        )
        return {"ok": ok, "first_bad_seq": bad_seq, "reason": reason, "checked": len(entries)}

    async def stats(self, ctx: CallContext, args: dict[str, Any]) -> dict[str, Any]:
        events = self.db.execute("SELECT COUNT(*) AS n FROM trusted_events").fetchone()["n"]
        claims = self.db.execute("SELECT COUNT(*) AS n FROM agent_claims").fetchone()["n"]
        exported = self.db.execute(
            "SELECT value FROM export_state WHERE key = 'last_exported_seq'"
        ).fetchone()
        return {
            "trusted_events": events,
            "agent_claims": claims,
            "last_exported_seq": int(exported["value"]) if exported else 0,
            "head_hash": self._head_hash(),
        }

    # -- WORM export -----------------------------------------------------

    def export_pending(self) -> int:
        """Copy un-exported entries to object storage. Returns the count."""
        row = self.db.execute(
            "SELECT value FROM export_state WHERE key = 'last_exported_seq'"
        ).fetchone()
        last = int(row["value"]) if row else 0

        rows = self.db.execute(
            "SELECT * FROM trusted_events WHERE seq > ? ORDER BY seq ASC LIMIT 10000",
            (last,),
        ).fetchall()
        if not rows:
            return 0

        lines = [
            json.dumps(
                {
                    "seq": r["seq"], "ts": r["ts"], "producer": r["producer"],
                    "event_type": r["event_type"], "actor": r["actor"],
                    "payload": json.loads(r["payload"]),
                    "prev_hash": r["prev_hash"], "entry_hash": r["entry_hash"],
                },
                sort_keys=True,
                separators=(",", ":"),
            )
            for r in rows
        ]
        first_seq, last_seq = rows[0]["seq"], rows[-1]["seq"]
        key = f"trusted_events/{first_seq:012d}-{last_seq:012d}.jsonl"
        locator = self._storage.put(
            key, ("\n".join(lines) + "\n").encode("utf-8"), content_type="application/x-ndjson"
        )

        with transaction(self.db) as conn:
            conn.execute(
                "INSERT INTO export_state (key, value) VALUES ('last_exported_seq', ?) "
                "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                (str(last_seq),),
            )
        log.info("exported %d entries (seq %d..%d) to %s", len(rows), first_seq, last_seq, locator)
        return len(rows)

    async def _export_loop(self) -> None:
        while True:
            await asyncio.sleep(self._export_interval)
            try:
                self.export_pending()
            except Exception:
                log.exception("WORM export failed; entries remain queued")

    # -- wiring ----------------------------------------------------------

    def build_server(self) -> RpcServer:
        cfg = self.config
        writers = cfg.uids(*WRITER_ROLES)
        readers = writers | {cfg.uid(Role.LOG)}
        # The Balance producer, if configured, is added to `append` only. It
        # gets no query, claim, citation, verify or stats access.
        appenders = cfg.uids(*_append_roles(cfg))

        policy = UidPolicy(
            verb_uids={
                "append": appenders,
                "append_claim": cfg.uids(Role.INFER, Role.CAP, Role.FETCH),
                "query": readers,
                "fetched_urls": cfg.uids(Role.CAP, Role.DASH),
                "verify": cfg.uids(Role.DASH),
                "stats": cfg.uids(Role.DASH, Role.KILLSWITCH),
            }
        )
        return RpcServer(
            cfg.paths.log_socket,
            handlers={
                "append": self.append,
                "append_claim": self.append_claim,
                "query": self.query,
                "fetched_urls": self.fetched_urls,
                "verify": self.verify,
                "stats": self.stats,
            },
            policy=policy,
        )


async def main() -> None:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    config = get_config()
    config.paths.ensure()

    service = LogService(config)
    server = service.build_server()
    await server.start()
    log.info("log service ready: %s", config.paths.ledger_db)

    asyncio.create_task(service._export_loop())
    await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
