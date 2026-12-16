"""External receipt evidence in the Balance store: schema, rules, events, verification.

Added by Balance schema version 7, additively (no existing row changes). The
workflow itself is in external_receipts.py; this module holds what both it
and BalanceStore.verify() need, and imports nothing from the store.

Tables
------
* `external_sources`: an owner-registered settlement source (the account
  funds are received into), identified by an opaque `source_id`, with the
  `namespace` in which its provider's native transaction references are
  unique. Immutable.
* `external_channel_bindings`: an owner-registered link from one trusted
  ingestion channel's view of an account (`channel_id`, the DIGEST of the
  channel's account reference, and the one trusted `observer` principal
  allowed to report for it) to a source. Immutable; can be retired once.
* `external_asset_mappings`: the configured, exact conversion of a source's
  external currency (integer minor units, `currency_exponent`) into one
  internal asset at a fixed fraction of whole units (`units_num/units_den`
  internal units per external major unit), and the ONE recipient account
  credited. At most one active mapping per (source, currency). Immutable;
  can be retired once.
* `external_receipts`: one row per canonical external economic transaction.
  Its identity and material facts (source, currency, gross/fee/net) are
  fixed by its first observation and immutable. Only `status`,
  `review_required` (0 -> 1) and, exactly once, the credit link change.
* `external_observations`: append-only, immutable record of every distinct
  observation linked to a receipt, with what it did (`outcome`,
  `status_before` -> `status_after`).
* `external_held_observations`: immutable observations that could not be
  linked to a registered source (held for review, no receipt).
* `external_reservation_floor`: one immutable row, written by the version 7
  migration: the highest operation sequence number that existed before the
  external-income vocabulary became reserved. Operations up to it were legal
  under version 6 and stay valid (and replayable); only later operations
  must be evidence-backed credits.

The migration also adds a trigger on `operations` that refuses any new
`external_income` / `external:` issuance unless it is the receipt's own,
first and only issuance (in any asset) of a confirmed receipt not under
review and not held by an ambiguous report (the `external_ambiguous_reports`
view, which the receipt's credit-link trigger checks too).

Canonical identity
------------------
A receipt is identified by (source namespace, native transaction
reference) only:

    native_ref_fingerprint = H("eg-external-native-ref|v1|" + native_ref)
    native_ref_digest      = H("eg-external-transaction|v1|" + namespace + "|"
                               + native_ref_fingerprint)
    receipt_id             = "xr_" + native_ref_digest[:32]

It does not depend on the ingestion channel, the adapter, the observer, the
credited account, the amount or the internal asset. A manual entry and an
adapter observation of the same movement map to the same receipt when both
channels are bound to sources of the same namespace and both report the
provider's native reference verbatim. Different native references are
different receipts: nothing is deduplicated without that verified mapping.

One exception keeps a re-binding from minting a second receipt for one
movement. Two namespaces are LINKED when some channel's view of an account
(channel_id, account reference digest) has ever been bound to sources of
both, and linking is transitive (see linked_namespaces). A report whose own
namespace has no receipt for its native reference, while a linked namespace
does, cannot be told apart from a delayed report of that movement
(whichever channel reported it first). Nor can a report through a view that
has ever been bound to more than one namespace (an AMBIGUOUS view), while a
linked namespace has a receipt for its native reference, even if its own
namespace has one too. Either is linked to the earliest such receipt of
ANOTHER namespace (see receipt_for_report). Its source then differs from
the receipt's, so it is a conflict: the receipt is held for review (or, if
credited, flagged), never credited twice, and the report never settles a
receipt of its own namespace.

Such a linked report may just as well be of ANOTHER receipt of the same
native reference in its own or a linked namespace (e.g. the one of its own
namespace that it did not settle). Whatever it reports (also a failure),
every such receipt is held against issuance while the report exists
(ambiguous_reports, check_unambiguous): none of them is credited on its
own history alone. The database enforces the same hold at its credit
boundary (the `external_ambiguous_reports` view, read by the issuance and
credit-link triggers), so code that skips the Python checks cannot issue
or link such a credit either.

A view's binding is RE-BOUND when an earlier binding of the same view was
to a source of another namespace (rebound_bindings; fixed when the binding
is made). A report through it that names an EXISTING receipt of its own
namespace which that same binding did not register may be a delayed report
of the former namespace's movement (which may have no receipt at all): it
never settles the receipt but is a conflict (ambiguous_own_report; replayed
the same way). And a report recorded through a re-bound binding as its own
namespace's, while the native reference has receipts in more than one
linked namespace (e.g. two receipts an earlier build registered through
successive bindings of one view), holds all of them like a linked report.
Receipt reads expose the hold, and held receipts, credited ones included,
are in the owner's review queue.

Every table refuses a conflicting insert (`*_no_replace`), including one
that reuses an existing row's implicit rowid: an INSERT OR REPLACE would
otherwise delete the existing row without its delete guard. No row may be
stored at a rowid below 1 (`*_rowid_positive`), so the rowid an insert
without one sees (-1) never collides with a stored row. Updatable rows
cannot change their rowid either (UPDATE OR REPLACE would delete the row
holding it).

`IF NOT EXISTS` never replaces a trigger, so a version 7 database created
before these guards would keep weaker ones. Opening a version 7 database
for writing therefore installs the current definition of every external
trigger and view, and any missing index (refresh_external_guards; nothing
is written if all are current)
and refuses a database that already stores a row below rowid 1.

Receipt status
--------------
    pending --> confirmed --> credited       (credited: approval + issuance)
       |  \\         \\
       |   +-> failed  +-> unresolved
       +-------+-----------^
    failed --> unresolved

`credited` and `unresolved` are terminal. Conflicting material facts move a
pending/confirmed/failed receipt to `unresolved` and set `review_required`;
on a credited receipt they only set `review_required` (no debit here).
"""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from collections.abc import Iterable, Mapping
from typing import Any

from common.external_receipt_events import (
    EXTERNAL_EVENT_TYPES,
    EXTERNAL_OBSERVATION_HELD,
    EXTERNAL_OBSERVATION_RECORDED,
    SAME_FACTS_TRANSITIONS,
    InvalidExternalEvent,
    check_external_event,
    external_amounts_problem,
)

from . import outbox
from .amounts import check_amount
from .errors import (
    BalanceError,
    DuplicateFunding,
    LedgerInvariantError,
    NotAuthorized,
    ReceiptNotCreditable,
    SchemaError,
    UnsupportedMapping,
)

#: Reserved ledger vocabulary of external income. The ordinary interfaces
#: refuse all three; only an approved, evidence-backed credit uses them.
EXTERNAL_INCOME_CATEGORY = "external_income"
EXTERNAL_FUNDING_PREFIX = "external:"
EXTERNAL_REF_RECEIPT = "external_receipt"
EXTERNAL_REF_MAPPING = "external_mapping"
RESERVED_REF_KEYS = frozenset({EXTERNAL_REF_RECEIPT, EXTERNAL_REF_MAPPING})


def is_reserved_category(category: str) -> bool:
    return category == EXTERNAL_INCOME_CATEGORY or category.startswith(
        EXTERNAL_INCOME_CATEGORY + "."
    )


def funding_ref_for(receipt_id: str) -> str:
    return f"{EXTERNAL_FUNDING_PREFIX}{receipt_id}"


def request_id_for(receipt_id: str) -> str:
    """Request id of a receipt's issuance (scoped to the approver)."""
    return f"external:{receipt_id}"


def issuance_payer_for(asset_code: str) -> str:
    """The issuance contra account of an asset (store.issuance_account_id):
    the only payer an external credit may have, since it issues new supply."""
    return f"issuance:{asset_code}"


def require_non_agent(conn: sqlite3.Connection, *principals: str) -> None:
    """No party that owns an agent wallet may observe, approve or read
    external funds: an agent's assertion is never evidence."""
    for principal in principals:
        if conn.execute(
            "SELECT 1 FROM accounts WHERE kind = 'agent' AND owner_ref = ? LIMIT 1",
            (principal,),
        ).fetchone():
            raise NotAuthorized("an agent cannot assert, approve or review external funds")


#: Children first (tests drop them in this order to rebuild an older database).
EXTERNAL_TABLES = (
    "external_held_observations", "external_observations", "external_receipts",
    "external_asset_mappings", "external_channel_bindings", "external_sources",
)


def _no_replace(table: str, conflict: str) -> tuple[str, str]:
    """Refuse an insert that conflicts with an existing row (`conflict`, an
    SQL condition over the table's rows and NEW). A REPLACE conflict
    resolution would otherwise delete that row WITHOUT firing its delete
    guard (delete triggers fire on REPLACE only with recursive triggers on,
    a per-connection setting). Fires before the conflict is resolved, so a
    plain INSERT of a duplicate fails as before (IntegrityError).

    The implicit rowid is always part of the conflict: a table with a TEXT
    primary key still has one, and a REPLACE that names an existing row's
    rowid with otherwise new keys would delete that row.

    An insert that does not set the rowid (or its INTEGER PRIMARY KEY
    alias) sees NEW.rowid = -1 before it is assigned. SQLite would accept
    an explicit rowid of -1 (or any value below 1); a row stored there would
    make every later ordinary insert look like a replacement of it. So the
    second trigger refuses any row whose stored rowid is below 1: it runs
    after the rowid is assigned, and its abort undoes the whole statement
    (including any row a REPLACE removed)."""
    return (
        f"""
        CREATE TRIGGER IF NOT EXISTS {table}_no_replace BEFORE INSERT ON {table}
        WHEN EXISTS (SELECT 1 FROM {table} WHERE rowid = NEW.rowid OR {conflict})
        BEGIN SELECT RAISE(ABORT, '{table} rows cannot be replaced'); END
        """,
        f"""
        CREATE TRIGGER IF NOT EXISTS {table}_rowid_positive AFTER INSERT ON {table}
        WHEN NEW.rowid < 1
        BEGIN SELECT RAISE(ABORT, '{table} rowids start from 1'); END
        """,
    )


def _rowid_fixed(table: str) -> str:
    """An updatable row keeps its rowid: UPDATE OR REPLACE setting it to
    another row's rowid would delete that row without its delete guard."""
    return f"""
        CREATE TRIGGER IF NOT EXISTS {table}_rowid_fixed BEFORE UPDATE ON {table}
        WHEN NEW.rowid IS NOT OLD.rowid
        BEGIN SELECT RAISE(ABORT, '{table} rows keep their rowid'); END
        """


def _immutable(table: str) -> tuple[str, str]:
    return (
        f"""
        CREATE TRIGGER IF NOT EXISTS {table}_no_update BEFORE UPDATE ON {table}
        BEGIN SELECT RAISE(ABORT, '{table} rows are immutable'); END
        """,
        f"""
        CREATE TRIGGER IF NOT EXISTS {table}_no_delete BEFORE DELETE ON {table}
        BEGIN SELECT RAISE(ABORT, '{table} rows cannot be deleted'); END
        """,
    )


def _amount_columns() -> str:
    return """
        currency    TEXT NOT NULL,
        gross_minor INTEGER NOT NULL
                    CHECK (typeof(gross_minor) = 'integer' AND gross_minor > 0),
        fee_minor   INTEGER NOT NULL
                    CHECK (typeof(fee_minor) = 'integer' AND fee_minor >= 0
                           AND fee_minor <= gross_minor),
        net_minor   INTEGER NOT NULL
                    CHECK (typeof(net_minor) = 'integer' AND net_minor >= 0
                           AND net_minor = gross_minor - fee_minor),
    """


# `IF NOT EXISTS` throughout, as for the outbox: an older database never has
# these objects, so on a real upgrade every statement creates its object.
EXTERNAL_SCHEMA_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS external_sources (
        source_id  TEXT PRIMARY KEY,
        namespace  TEXT NOT NULL,
        created_at TEXT NOT NULL,
        created_by TEXT NOT NULL
    )
    """,
    *_immutable("external_sources"),
    *_no_replace("external_sources", "source_id = NEW.source_id"),
    """
    CREATE TABLE IF NOT EXISTS external_channel_bindings (
        binding_id         TEXT PRIMARY KEY,
        channel_id         TEXT NOT NULL,
        observer           TEXT NOT NULL,
        account_ref_digest TEXT NOT NULL,
        source_id          TEXT NOT NULL REFERENCES external_sources(source_id),
        created_at         TEXT NOT NULL,
        created_by         TEXT NOT NULL,
        retired_at         TEXT
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS ux_external_bindings_active
    ON external_channel_bindings(channel_id, account_ref_digest) WHERE retired_at IS NULL
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_channel_bindings_immutable
    BEFORE UPDATE ON external_channel_bindings
    WHEN NEW.binding_id IS NOT OLD.binding_id OR NEW.channel_id IS NOT OLD.channel_id
      OR NEW.observer IS NOT OLD.observer
      OR NEW.account_ref_digest IS NOT OLD.account_ref_digest
      OR NEW.source_id IS NOT OLD.source_id OR NEW.created_at IS NOT OLD.created_at
      OR NEW.created_by IS NOT OLD.created_by
      OR OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL
    BEGIN SELECT RAISE(ABORT, 'external channel bindings are immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_channel_bindings_no_delete
    BEFORE DELETE ON external_channel_bindings
    BEGIN SELECT RAISE(ABORT, 'external channel bindings cannot be deleted'); END
    """,
    *_no_replace("external_channel_bindings",
                "binding_id = NEW.binding_id OR (NEW.retired_at IS NULL AND retired_at IS NULL "
                "AND channel_id = NEW.channel_id AND account_ref_digest = NEW.account_ref_digest)"),
    _rowid_fixed("external_channel_bindings"),
    """
    CREATE TABLE IF NOT EXISTS external_asset_mappings (
        mapping_id           TEXT PRIMARY KEY,
        source_id            TEXT NOT NULL REFERENCES external_sources(source_id),
        currency             TEXT NOT NULL,
        currency_exponent    INTEGER NOT NULL CHECK (typeof(currency_exponent) = 'integer'
                             AND currency_exponent BETWEEN 0 AND 18),
        asset_code           TEXT NOT NULL REFERENCES assets(asset_code),
        recipient_account_id TEXT NOT NULL REFERENCES accounts(account_id),
        units_num            INTEGER NOT NULL
                             CHECK (typeof(units_num) = 'integer' AND units_num > 0),
        units_den            INTEGER NOT NULL
                             CHECK (typeof(units_den) = 'integer' AND units_den > 0),
        created_at           TEXT NOT NULL,
        created_by           TEXT NOT NULL,
        retired_at           TEXT
    )
    """,
    """
    CREATE UNIQUE INDEX IF NOT EXISTS ux_external_mappings_active
    ON external_asset_mappings(source_id, currency) WHERE retired_at IS NULL
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_asset_mappings_immutable
    BEFORE UPDATE ON external_asset_mappings
    WHEN NEW.mapping_id IS NOT OLD.mapping_id OR NEW.source_id IS NOT OLD.source_id
      OR NEW.currency IS NOT OLD.currency
      OR NEW.currency_exponent IS NOT OLD.currency_exponent
      OR NEW.asset_code IS NOT OLD.asset_code
      OR NEW.recipient_account_id IS NOT OLD.recipient_account_id
      OR NEW.units_num IS NOT OLD.units_num OR NEW.units_den IS NOT OLD.units_den
      OR NEW.created_at IS NOT OLD.created_at OR NEW.created_by IS NOT OLD.created_by
      OR OLD.retired_at IS NOT NULL OR NEW.retired_at IS NULL
    BEGIN SELECT RAISE(ABORT, 'external asset mappings are immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_asset_mappings_no_delete
    BEFORE DELETE ON external_asset_mappings
    BEGIN SELECT RAISE(ABORT, 'external asset mappings cannot be deleted'); END
    """,
    *_no_replace("external_asset_mappings",
                "mapping_id = NEW.mapping_id OR (NEW.retired_at IS NULL AND retired_at IS NULL "
                "AND source_id = NEW.source_id AND currency = NEW.currency)"),
    _rowid_fixed("external_asset_mappings"),
    f"""
    CREATE TABLE IF NOT EXISTS external_receipts (
        receipt_id           TEXT PRIMARY KEY,
        namespace            TEXT NOT NULL,
        native_ref_digest    TEXT NOT NULL UNIQUE,
        source_id            TEXT NOT NULL REFERENCES external_sources(source_id),
        {_amount_columns()}
        status               TEXT NOT NULL CHECK (status IN
                             ('pending', 'confirmed', 'failed', 'unresolved', 'credited')),
        review_required      INTEGER NOT NULL DEFAULT 0 CHECK (review_required IN (0, 1)),
        first_observation_id TEXT NOT NULL,
        created_at           TEXT NOT NULL,
        updated_at           TEXT NOT NULL,
        mapping_id           TEXT REFERENCES external_asset_mappings(mapping_id),
        asset_code           TEXT REFERENCES assets(asset_code),
        recipient_account_id TEXT REFERENCES accounts(account_id),
        credited_amount      INTEGER CHECK (credited_amount IS NULL
                             OR (typeof(credited_amount) = 'integer' AND credited_amount > 0)),
        operation_id         TEXT UNIQUE REFERENCES operations(operation_id),
        approved_by          TEXT,
        credited_at          TEXT,
        -- The credit link exists exactly when credited, all of it at once.
        CHECK ((status = 'credited') = (operation_id IS NOT NULL)),
        CHECK ((operation_id IS NULL) = (mapping_id IS NULL)),
        CHECK ((operation_id IS NULL) = (asset_code IS NULL)),
        CHECK ((operation_id IS NULL) = (recipient_account_id IS NULL)),
        CHECK ((operation_id IS NULL) = (credited_amount IS NULL)),
        CHECK ((operation_id IS NULL) = (approved_by IS NULL)),
        CHECK ((operation_id IS NULL) = (credited_at IS NULL)),
        CHECK (status != 'unresolved' OR review_required = 1),
        CHECK (status != 'credited' OR net_minor > 0)
    )
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_receipts_insert
    BEFORE INSERT ON external_receipts
    WHEN NEW.status NOT IN ('pending', 'confirmed', 'failed')
      OR NEW.review_required != 0 OR NEW.operation_id IS NOT NULL
    BEGIN SELECT RAISE(ABORT, 'a new external receipt starts from its reported status'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_receipts_facts_immutable
    BEFORE UPDATE OF receipt_id, namespace, native_ref_digest, source_id, currency,
                     gross_minor, fee_minor, net_minor, first_observation_id, created_at
    ON external_receipts
    BEGIN SELECT RAISE(ABORT, 'external receipt identity and facts are immutable'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_receipts_transitions
    BEFORE UPDATE OF status ON external_receipts
    WHEN NEW.status IS NOT OLD.status AND NOT (
        (OLD.status = 'pending' AND NEW.status IN ('confirmed', 'failed', 'unresolved'))
        OR (OLD.status = 'confirmed' AND NEW.status IN ('unresolved', 'credited'))
        OR (OLD.status = 'failed' AND NEW.status = 'unresolved')
    )
    BEGIN SELECT RAISE(ABORT, 'invalid external receipt transition'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_receipts_set_once
    BEFORE UPDATE ON external_receipts
    WHEN (OLD.review_required = 1 AND NEW.review_required IS NOT 1)
      OR (OLD.operation_id IS NOT NULL AND (
          NEW.operation_id IS NOT OLD.operation_id OR NEW.mapping_id IS NOT OLD.mapping_id
          OR NEW.asset_code IS NOT OLD.asset_code
          OR NEW.recipient_account_id IS NOT OLD.recipient_account_id
          OR NEW.credited_amount IS NOT OLD.credited_amount
          OR NEW.approved_by IS NOT OLD.approved_by
          OR NEW.credited_at IS NOT OLD.credited_at))
    BEGIN SELECT RAISE(ABORT, 'external receipt review flag and credit are set once'); END
    """,
    # The credit can only be linked to the receipt's own, exactly matching,
    # external-income issuance, and only from a confirmed receipt not under
    # review that no ambiguous report may concern (external_ambiguous_reports).
    """
    CREATE TRIGGER IF NOT EXISTS external_receipts_credit_gate
    BEFORE UPDATE OF operation_id ON external_receipts
    WHEN NEW.operation_id IS NOT OLD.operation_id AND (
        OLD.status != 'confirmed' OR OLD.review_required != 0
        OR EXISTS (SELECT 1 FROM external_ambiguous_reports
                   WHERE receipt_id = OLD.receipt_id)
        OR NOT EXISTS (
            SELECT 1 FROM operations WHERE operation_id = NEW.operation_id
            AND op_type = 'issue' AND category = 'external_income'
            AND funding_ref = 'external:' || NEW.receipt_id
            AND amount = NEW.credited_amount AND asset_code = NEW.asset_code
            AND payer_account_id = 'issuance:' || NEW.asset_code
            AND payee_account_id = NEW.recipient_account_id))
    BEGIN SELECT RAISE(ABORT, 'external credit does not match a confirmed receipt'); END
    """,
    """
    CREATE TRIGGER IF NOT EXISTS external_receipts_no_delete
    BEFORE DELETE ON external_receipts
    BEGIN SELECT RAISE(ABORT, 'external receipts cannot be deleted'); END
    """,
    *_no_replace("external_receipts",
                "receipt_id = NEW.receipt_id OR native_ref_digest = NEW.native_ref_digest "
                "OR operation_id = NEW.operation_id"),
    _rowid_fixed("external_receipts"),
    f"""
    CREATE TABLE IF NOT EXISTS external_observations (
        seq                    INTEGER PRIMARY KEY AUTOINCREMENT,
        observation_id         TEXT NOT NULL UNIQUE,
        evidence_digest        TEXT NOT NULL UNIQUE,
        receipt_id             TEXT NOT NULL REFERENCES external_receipts(receipt_id),
        binding_id             TEXT NOT NULL REFERENCES external_channel_bindings(binding_id),
        source_id              TEXT NOT NULL REFERENCES external_sources(source_id),
        channel_id             TEXT NOT NULL,
        observer               TEXT NOT NULL,
        actor                  TEXT NOT NULL,
        account_ref_digest     TEXT NOT NULL,
        native_ref_fingerprint TEXT NOT NULL,
        reported_status        TEXT NOT NULL
                               CHECK (reported_status IN ('pending', 'confirmed', 'failed')),
        {_amount_columns()}
        outcome                TEXT NOT NULL CHECK (outcome IN
                               ('registered', 'confirmed', 'failed', 'corroborated', 'stale',
                                'conflict', 'under_review')),
        status_before          TEXT CHECK (status_before IS NULL OR status_before IN
                               ('pending', 'confirmed', 'failed', 'unresolved', 'credited')),
        status_after           TEXT NOT NULL CHECK (status_after IN
                               ('pending', 'confirmed', 'failed', 'unresolved', 'credited')),
        created_at             TEXT NOT NULL,
        CHECK ((outcome = 'registered') = (status_before IS NULL))
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS ix_external_observations_receipt
    ON external_observations(receipt_id, seq)
    """,
    # One channel's reports of one native reference on one account: the same
    # movement, whatever source the account is later bound to.
    """
    CREATE INDEX IF NOT EXISTS ix_external_observations_movement
    ON external_observations(channel_id, account_ref_digest, native_ref_fingerprint, seq)
    """,
    # Every report of one native reference, whichever namespace it was
    # reported through (the ambiguity hold looks them up).
    """
    CREATE INDEX IF NOT EXISTS ix_external_observations_native_ref
    ON external_observations(native_ref_fingerprint)
    """,
    *_immutable("external_observations"),
    *_no_replace("external_observations",
                "seq = NEW.seq OR observation_id = NEW.observation_id "
                "OR evidence_digest = NEW.evidence_digest"),
    # The database's own definition of linked_namespaces (both directions,
    # each namespace also linked to itself): a recursive CTE cannot be
    # written inside a trigger, but a trigger may read a view that uses one.
    """
    CREATE VIEW IF NOT EXISTS external_namespace_links AS
    WITH RECURSIVE
      bound (channel_id, account_ref_digest, namespace) AS (
        SELECT b.channel_id, b.account_ref_digest, s.namespace
        FROM external_channel_bindings b JOIN external_sources s ON s.source_id = b.source_id),
      adjacent (namespace, linked) AS (
        SELECT x.namespace, y.namespace FROM bound x JOIN bound y
        ON y.channel_id = x.channel_id AND y.account_ref_digest = x.account_ref_digest),
      reach (namespace, linked) AS (
        SELECT namespace, linked FROM adjacent
        UNION
        SELECT reach.namespace, adjacent.linked
        FROM reach JOIN adjacent ON adjacent.namespace = reach.linked)
    SELECT namespace, linked FROM reach
    """,
    # The database's own definition of ambiguous_reports: (receipt, report)
    # for every report of the receipt's native reference, through its own
    # or a linked namespace, either recorded on the receipt of ANOTHER linked
    # namespace than the report's source's, or recorded as its own
    # namespace's report (on any receipt of the family, this one included)
    # through a re-bound view (an earlier binding of the view was to another
    # namespace: rebound_bindings) while the family has more than one
    # receipt of that reference. The credit gates below hold any receipt
    # that has one.
    """
    CREATE VIEW IF NOT EXISTS external_ambiguous_reports AS
    SELECT r.receipt_id AS receipt_id, o.observation_id AS observation_id
    FROM external_receipts r
    JOIN external_observations f ON f.observation_id = r.first_observation_id
    JOIN external_observations o ON o.native_ref_fingerprint = f.native_ref_fingerprint
                                 AND o.receipt_id != r.receipt_id
    JOIN external_receipts x ON x.receipt_id = o.receipt_id
    JOIN external_sources s ON s.source_id = o.source_id
    WHERE s.namespace != x.namespace AND x.namespace != r.namespace
      AND x.namespace IN (SELECT linked FROM external_namespace_links
                          WHERE namespace = r.namespace)
      AND s.namespace IN (SELECT linked FROM external_namespace_links
                          WHERE namespace = r.namespace)
    UNION
    SELECT r.receipt_id AS receipt_id, o.observation_id AS observation_id
    FROM external_receipts r
    JOIN external_observations f ON f.observation_id = r.first_observation_id
    JOIN external_observations o ON o.native_ref_fingerprint = f.native_ref_fingerprint
    JOIN external_receipts x ON x.receipt_id = o.receipt_id
    JOIN external_sources s ON s.source_id = o.source_id
    JOIN external_channel_bindings ob ON ob.binding_id = o.binding_id
    WHERE s.namespace = x.namespace
      AND (x.namespace = r.namespace
           OR x.namespace IN (SELECT linked FROM external_namespace_links
                              WHERE namespace = r.namespace))
      AND EXISTS (SELECT 1 FROM external_channel_bindings eb
                  JOIN external_sources es ON es.source_id = eb.source_id
                  WHERE eb.channel_id = ob.channel_id
                    AND eb.account_ref_digest = ob.account_ref_digest
                    AND eb.rowid < ob.rowid
                    AND es.namespace IS NOT (SELECT namespace FROM external_sources
                                             WHERE source_id = ob.source_id))
      AND EXISTS (SELECT 1 FROM external_receipts y
                  JOIN external_observations yf ON yf.observation_id = y.first_observation_id
                  WHERE yf.native_ref_fingerprint = f.native_ref_fingerprint
                    AND y.receipt_id != x.receipt_id
                    AND (y.namespace = r.namespace
                         OR y.namespace IN (SELECT linked FROM external_namespace_links
                                            WHERE namespace = r.namespace)))
    """,
    f"""
    CREATE TABLE IF NOT EXISTS external_held_observations (
        review_id              TEXT PRIMARY KEY,
        evidence_digest        TEXT NOT NULL UNIQUE,
        reason                 TEXT NOT NULL CHECK (reason IN ('unlinked_account')),
        channel_id             TEXT NOT NULL,
        observer               TEXT NOT NULL,
        actor                  TEXT NOT NULL,
        account_ref_digest     TEXT NOT NULL,
        native_ref_fingerprint TEXT NOT NULL,
        reported_status        TEXT NOT NULL
                               CHECK (reported_status IN ('pending', 'confirmed', 'failed')),
        {_amount_columns()}
        created_at             TEXT NOT NULL
    )
    """,
    *_immutable("external_held_observations"),
    *_no_replace("external_held_observations",
                "review_id = NEW.review_id OR evidence_digest = NEW.evidence_digest"),
    """
    CREATE TABLE IF NOT EXISTS external_reservation_floor (
        singleton      INTEGER PRIMARY KEY CHECK (singleton = 1),
        legacy_max_seq INTEGER NOT NULL
                       CHECK (typeof(legacy_max_seq) = 'integer' AND legacy_max_seq >= 0),
        created_at     TEXT NOT NULL
    )
    """,
    *_immutable("external_reservation_floor"),
    *_no_replace("external_reservation_floor", "1"),
    # Verification exempts operations at or below the floor as legacy. A new
    # operation must therefore be stored above it: SQLite accepts an
    # explicit zero, negative or unused lower seq on an AUTOINCREMENT table,
    # which would otherwise pass as legacy. AFTER INSERT: NEW.seq is then
    # the assigned value (a BEFORE trigger sees -1 when it is not given).
    """
    CREATE TRIGGER IF NOT EXISTS operations_seq_above_floor AFTER INSERT ON operations
    WHEN NEW.seq <= (SELECT legacy_max_seq FROM external_reservation_floor WHERE singleton = 1)
    BEGIN SELECT RAISE(ABORT, 'new operations are stored above the legacy floor'); END
    """,
    # Every reserved credit looks up its funding reference in ANY asset (the
    # plan's gate and the trigger below); ux_operations_funding starts with
    # asset_code. Not unique: version 6 allowed reuse across assets.
    """
    CREATE INDEX IF NOT EXISTS ix_operations_issue_funding_ref
    ON operations(funding_ref) WHERE op_type = 'issue'
    """,
    # Database backstop of the external credit path: a new reserved issuance
    # needs a confirmed receipt not under review, that no ambiguous report
    # may concern (external_ambiguous_reports), whose funding reference has
    # never been used by any issuance, in ANY asset. (Rows written before
    # this migration are not affected: a trigger only sees new inserts.)
    """
    CREATE TRIGGER IF NOT EXISTS operations_external_credit_gate
    BEFORE INSERT ON operations
    WHEN NEW.op_type = 'issue' AND (
        NEW.category = 'external_income' OR substr(NEW.funding_ref, 1, 9) = 'external:'
    ) AND (
        NEW.category IS NOT 'external_income'
        OR substr(NEW.funding_ref, 1, 9) IS NOT 'external:'
        OR EXISTS (SELECT 1 FROM operations
                   WHERE op_type = 'issue' AND funding_ref = NEW.funding_ref)
        OR NOT EXISTS (SELECT 1 FROM external_receipts
                       WHERE receipt_id = substr(NEW.funding_ref, 10)
                       AND status = 'confirmed' AND review_required = 0)
        OR EXISTS (SELECT 1 FROM external_ambiguous_reports
                   WHERE receipt_id = substr(NEW.funding_ref, 10))
    )
    BEGIN SELECT RAISE(ABORT, 'an external credit needs its own confirmed receipt, once'); END
    """,
)


def record_reservation_floor(conn: sqlite3.Connection, now: str) -> None:
    """Part of the version 7 migration: remember which operations predate
    the reservation of the external-income vocabulary. Kept if present."""
    # Not INSERT OR IGNORE: the replacement guard refuses any conflicting
    # insert, so an existing floor is skipped explicitly.
    conn.execute(
        "INSERT INTO external_reservation_floor (singleton, legacy_max_seq, created_at) "
        "SELECT 1, (SELECT COALESCE(MAX(seq), 0) FROM operations), ? "
        "WHERE NOT EXISTS (SELECT 1 FROM external_reservation_floor)",
        (now,),
    )


#: Every table guarded by `*_no_replace` / `*_rowid_positive`.
GUARDED_TABLES = EXTERNAL_TABLES + ("external_reservation_floor",)

_OBJECT_NAME = re.compile(r"CREATE (TRIGGER|VIEW|INDEX) IF NOT EXISTS (\w+)")


def _named(statements: Iterable[str], kind: str) -> tuple[tuple[str, str], ...]:
    named = []
    for statement in statements:
        found = _OBJECT_NAME.search(statement)
        if found is not None and found.group(1) == kind:
            named.append((found.group(2), statement))
    return tuple(named)


#: (name, statement) of every trigger the version 7 schema installs.
EXTERNAL_TRIGGERS = _named(EXTERNAL_SCHEMA_STATEMENTS, "TRIGGER")
#: (name, statement) of every view the version 7 schema installs (read by
#: the credit triggers).
EXTERNAL_VIEWS = _named(EXTERNAL_SCHEMA_STATEMENTS, "VIEW")
#: (name, statement) of every index the version 7 schema installs.
EXTERNAL_INDEXES = _named(EXTERNAL_SCHEMA_STATEMENTS, "INDEX")


def tables_below_rowid_1(conn: sqlite3.Connection) -> list[str]:
    """The guarded tables that store a row below rowid 1 (an index range
    lookup per table). Such a row collides with the rowid (-1) every
    ordinary insert sees in its BEFORE INSERT trigger."""
    return [table for table in GUARDED_TABLES
            if conn.execute(f"SELECT 1 FROM {table} WHERE rowid < 1 LIMIT 1").fetchone()]


def refresh_external_guards(conn: sqlite3.Connection) -> None:
    """On opening a version 7 database for writing, in the caller's write
    transaction: make every external trigger the current definition.

    A version 7 database created by an earlier build keeps the triggers it
    was created with (`IF NOT EXISTS` never replaces one), e.g. replacement
    guards that ignore the implicit rowid, and no `*_rowid_positive`, or
    credit gates without the ambiguity hold (and none of the views it
    reads). Each view and trigger is dropped and created again, and any
    missing index added; if every definition was already current, that is
    undone (nothing is written).

    Then refuse (SchemaError) a database that already stores a row below
    rowid 1. Such a row could only be written while the older guards were
    in place; it makes every ordinary insert into its table look like a
    replacement of it, and it cannot be moved or removed without changing
    immutable evidence (and the order rowids give), which is an owner
    decision, not something to do on open. Nothing is changed then."""
    def stored() -> dict[tuple[str, str], str]:
        return {(r[0], r[1]): r[2] for r in conn.execute(
            "SELECT type, name, sql FROM sqlite_master WHERE type IN ('trigger', 'view', 'index')")}

    refreshed = ([("view", name) for name, _ in EXTERNAL_VIEWS]
                 + [("trigger", name) for name, _ in EXTERNAL_TRIGGERS]
                 + [("index", name) for name, _ in EXTERNAL_INDEXES])
    before = stored()
    conn.execute("SAVEPOINT external_guards")
    try:
        # The views the triggers read first (an earlier build has none).
        for name, statement in EXTERNAL_VIEWS:
            conn.execute(f"DROP VIEW IF EXISTS {name}")
            conn.execute(statement)
        for name, statement in EXTERNAL_TRIGGERS:
            conn.execute(f"DROP TRIGGER IF EXISTS {name}")
            conn.execute(statement)
        # Indexes are only added if missing (never rebuilt).
        for _name, statement in EXTERNAL_INDEXES:
            conn.execute(statement)
        after = stored()
        if all(before.get(key) == after.get(key) for key in refreshed):
            conn.execute("ROLLBACK TO external_guards")
    finally:
        conn.execute("RELEASE external_guards")
    low = tables_below_rowid_1(conn)
    if low:
        raise SchemaError(
            f"external records stored below rowid 1 ({', '.join(low)}) need owner review"
        )


# --------------------------------------------------------------------------
# Identity and evidence digests
# --------------------------------------------------------------------------


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def account_ref_digest(channel_id: str, account_ref: str) -> str:
    """Digest of a channel's own reference to an external account. Only the
    digest is stored; the raw reference never is."""
    return _sha(f"eg-external-account-ref|v1|{channel_id}|{account_ref}")


def native_ref_fingerprint(native_ref: str) -> str:
    """Digest of the provider's native transaction reference, as reported."""
    return _sha(f"eg-external-native-ref|v1|{native_ref}")


def native_ref_digest(namespace: str, fingerprint: str) -> str:
    """The canonical transaction identity: namespace + native reference only."""
    return _sha(f"eg-external-transaction|v1|{namespace}|{fingerprint}")


def receipt_id_for(native_digest: str) -> str:
    return f"xr_{native_digest[:32]}"


EVIDENCE_FIELDS = (
    "channel_id", "observer", "account_ref_digest", "native_ref_fingerprint",
    "reported_status", "currency", "gross_minor", "fee_minor", "net_minor",
)
#: A linked observation is also bound to the channel binding and source it
#: was accepted through: the same report under another binding (the account
#: re-bound to another source or observer) is different evidence.
LINKED_EVIDENCE_FIELDS = EVIDENCE_FIELDS + ("binding_id", "source_id")


def evidence_digest(row: Mapping[str, Any], *, linked: bool) -> str:
    """Content digest of one observation: who reported what, through which
    channel, about which account and transaction, and (`linked`) through
    which binding to which source. Identical evidence has the same digest (a
    replay); any material difference gives a new one. Held observations
    (`linked=False`) have no binding."""
    if linked:
        body = {k: row[k] for k in LINKED_EVIDENCE_FIELDS}
        return _sha("eg-external-evidence|v2|linked|" + outbox.canonical(body))
    body = {k: row[k] for k in EVIDENCE_FIELDS}
    return _sha("eg-external-evidence|v1|" + outbox.canonical(body))


def observation_id_for(digest: str) -> str:
    return f"xo_{digest[:32]}"


def review_id_for(digest: str) -> str:
    return f"xh_{digest[:32]}"


# --------------------------------------------------------------------------
# Rules shared by recording and verification
# --------------------------------------------------------------------------

#: (current status, reported status) -> (outcome, new status, needs review),
#: for an observation whose material facts match the receipt's. Derived from
#: the shared definition the event validators use; a conflict needs review.
_SAME_FACTS: dict[tuple[str, str], tuple[str, str, bool]] = {
    key: (outcome, after, outcome == "conflict")
    for key, (outcome, after) in SAME_FACTS_TRANSITIONS.items()
}


def next_state(status: str | None, same_facts: bool, reported: str) -> tuple[str, str, bool]:
    """What one observation does to a receipt: (outcome, new status,
    needs review). `status` None means the receipt does not exist yet."""
    if status is None:
        return "registered", reported, False
    if status == "unresolved":
        return ("under_review" if same_facts else "conflict"), "unresolved", not same_facts
    if not same_facts:
        # Changed amount, account or currency: never overwritten. A receipt
        # not yet credited is held for review; a credited one is flagged.
        return "conflict", ("credited" if status == "credited" else "unresolved"), True
    return _SAME_FACTS[(status, reported)]


FACT_FIELDS = ("source_id", "currency", "gross_minor", "fee_minor", "net_minor")


def facts_of(row: Mapping[str, Any]) -> tuple:
    return tuple(row[k] for k in FACT_FIELDS)


def convert_exact(
    net_minor: int, *, currency_exponent: int, units_num: int, units_den: int, precision: int,
) -> int:
    """External minor units -> internal subunits, exactly or not at all.

    subunits = net_minor * units_num * 10**precision / (units_den * 10**exponent)

    Python integers only (no float, no Decimal); a remainder refuses
    (UnsupportedMapping), a zero or out-of-range result refuses (AmountError).
    """
    for name, value in (("net_minor", net_minor), ("currency_exponent", currency_exponent),
                        ("units_num", units_num), ("units_den", units_den),
                        ("precision", precision)):
        if type(value) is not int or value < 0:
            raise UnsupportedMapping(f"{name} must be a non-negative integer")
    if units_num == 0 or units_den == 0:
        raise UnsupportedMapping("the conversion fraction must be positive")
    quotient, remainder = divmod(
        net_minor * units_num * 10**precision, units_den * 10**currency_exponent,
    )
    if remainder:
        raise UnsupportedMapping("the configured conversion is not exact; refusing to round")
    return check_amount(quotient, name="converted amount")


# --------------------------------------------------------------------------
# Events
# --------------------------------------------------------------------------


def recorded_source_id(observation_id: str) -> str:
    return f"external_observation:{observation_id}"


def held_source_id(review_id: str) -> str:
    return f"external_held:{review_id}"


def recorded_payload(obs: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "observation_id": obs["observation_id"],
        "receipt_id": obs["receipt_id"],
        "source_id": obs["source_id"],
        "channel_id": obs["channel_id"],
        "reported_status": obs["reported_status"],
        "outcome": obs["outcome"],
        "status_before": obs["status_before"],
        "status_after": obs["status_after"],
        "currency": obs["currency"],
        "gross_minor": obs["gross_minor"],
        "fee_minor": obs["fee_minor"],
        "net_minor": obs["net_minor"],
        "evidence_digest": obs["evidence_digest"],
    }


def held_payload(row: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "review_id": row["review_id"],
        "channel_id": row["channel_id"],
        "reason": row["reason"],
        "reported_status": row["reported_status"],
        "currency": row["currency"],
        "gross_minor": row["gross_minor"],
        "fee_minor": row["fee_minor"],
        "net_minor": row["net_minor"],
        "evidence_digest": row["evidence_digest"],
    }


def _enqueue(conn: sqlite3.Connection, event_type: str, source_id: str, actor: str,
             payload: dict[str, Any], occurred_at: str) -> str:
    try:
        check_external_event(event_type, payload)
    except InvalidExternalEvent as exc:
        # Refuse to write (rolling the observation back with it) rather than
        # record an event the Trusted Log would refuse.
        raise LedgerInvariantError(f"external receipt event is malformed: {exc}") from None
    return outbox.enqueue(conn, event_type, source_id=source_id, actor=actor,
                          payload=payload, occurred_at=occurred_at)


def enqueue_recorded(conn: sqlite3.Connection, obs: Mapping[str, Any]) -> str:
    return _enqueue(conn, EXTERNAL_OBSERVATION_RECORDED,
                    recorded_source_id(obs["observation_id"]), obs["actor"],
                    recorded_payload(obs), obs["created_at"])


def enqueue_held(conn: sqlite3.Connection, row: Mapping[str, Any]) -> str:
    return _enqueue(conn, EXTERNAL_OBSERVATION_HELD, held_source_id(row["review_id"]),
                    row["actor"], held_payload(row), row["created_at"])


# --------------------------------------------------------------------------
# Verification (read-only; used by BalanceStore.verify)
# --------------------------------------------------------------------------


def read_external_snapshot(conn: sqlite3.Connection) -> dict[str, Any]:
    """The external tables, read inside the caller's snapshot transaction."""
    def keyed(sql: str, key: str) -> dict[str, dict]:
        return {r[key]: dict(r) for r in conn.execute(sql)}

    floor = conn.execute(
        "SELECT legacy_max_seq FROM external_reservation_floor WHERE singleton = 1"
    ).fetchone()
    return {
        "sources": keyed("SELECT * FROM external_sources", "source_id"),
        "bindings": keyed(BINDINGS_SQL, "binding_id"),
        "mappings": keyed("SELECT * FROM external_asset_mappings", "mapping_id"),
        "receipts": keyed("SELECT * FROM external_receipts", "receipt_id"),
        "observations": [dict(r) for r in conn.execute(
            "SELECT * FROM external_observations ORDER BY seq")],
        "held": keyed("SELECT * FROM external_held_observations", "review_id"),
        "legacy_max_seq": None if floor is None else floor[0],
        "low_rowid_tables": tables_below_rowid_1(conn),
    }


def _refs(op: Mapping[str, Any]) -> dict | None:
    try:
        refs = json.loads(op["refs"])
    except (TypeError, ValueError):
        return None
    return refs if isinstance(refs, dict) else None


def uses_external_reservation(op: Mapping[str, Any]) -> bool:
    refs = _refs(op) or {}
    return (
        is_reserved_category(op["category"] or "")
        or (op["funding_ref"] or "").startswith(EXTERNAL_FUNDING_PREFIX)
        or bool(RESERVED_REF_KEYS & set(refs))
    )


def _predates_reservation(op: Mapping[str, Any], hold_ops: Mapping[str, Mapping[str, Any]],
                          legacy_max_seq: int) -> bool:
    """A reserved marker on an operation that was legal before version 7: the
    operation itself predates the migration, or it is the capture/void of
    such a hold that only inherited the hold's category."""
    if op["seq"] <= legacy_max_seq:
        return True
    if op["op_type"] not in ("capture", "void"):
        return False
    opening = hold_ops.get(op["hold_id"])
    refs = _refs(op) or {}
    return (
        opening is not None and opening["seq"] <= legacy_max_seq
        and op["category"] == opening["category"]
        and not (op["funding_ref"] or "").startswith(EXTERNAL_FUNDING_PREFIX)
        and not (RESERVED_REF_KEYS & set(refs))
    )


def linked_namespaces(bindings: Iterable[Mapping[str, Any]],
                      sources: Mapping[str, Mapping[str, Any]]) -> dict[str, frozenset[str]]:
    """For each namespace, the OTHER namespaces it is linked to: some
    channel's view of an account (channel_id, account reference digest) has
    been bound, by any binding ever made (retired or active), to sources of
    both, or, transitively, through a chain of such views. A native
    reference reported under one of them may be a movement that happened
    while some account was bound to another: two views once bound to A and
    re-bound one to B, one to C, may each report the same A movement, so B
    and C are linked too. Bindings are never deleted, so links only ever
    grow."""
    adjacent: dict[str, set[str]] = {}
    for namespaces in _namespaces_by_view(bindings, sources).values():
        for namespace in namespaces:
            adjacent.setdefault(namespace, set()).update(namespaces)
    linked: dict[str, frozenset[str]] = {}
    for start in adjacent:
        if start in linked:
            continue
        component: set[str] = set()
        todo = [start]
        while todo:
            namespace = todo.pop()
            if namespace not in component:
                component.add(namespace)
                todo.extend(adjacent[namespace] - component)
        for namespace in component:
            linked[namespace] = frozenset(component - {namespace})
    return linked


def _namespaces_by_view(bindings: Iterable[Mapping[str, Any]],
                        sources: Mapping[str, Mapping[str, Any]],
                        ) -> dict[tuple[str, str], set[str]]:
    """For each channel's view of an account (channel_id, account reference
    digest), every namespace it has ever been bound to."""
    by_view: dict[tuple[str, str], set[str]] = {}
    for binding in bindings:
        source = sources.get(binding["source_id"])
        if source is not None:
            by_view.setdefault((binding["channel_id"], binding["account_ref_digest"]),
                               set()).add(source["namespace"])
    return by_view


#: Bindings are read with their (fixed, never reused) rowid as `binding_seq`:
#: the order in which a view's bindings were made.
BINDINGS_SQL = "SELECT rowid AS binding_seq, * FROM external_channel_bindings"


def _config(conn: sqlite3.Connection) -> tuple[dict[str, dict], dict[str, dict]]:
    """All sources and bindings (owner configuration: small)."""
    sources = {r["source_id"]: dict(r) for r in conn.execute("SELECT * FROM external_sources")}
    bindings = {r["binding_id"]: dict(r) for r in conn.execute(BINDINGS_SQL)}
    return sources, bindings


def rebound_bindings(bindings: Iterable[Mapping[str, Any]],
                     sources: Mapping[str, Mapping[str, Any]]) -> frozenset[str]:
    """Ids of the bindings made for a view (channel_id, account reference
    digest) that an EARLIER binding had bound to a source of another
    namespace. A report accepted through one may be a delayed report of a
    movement of that earlier namespace. Fixed once the binding is made
    (bindings are never deleted and keep their rowid), so recording and any
    later replay of its reports agree."""
    by_view: dict[tuple[str, str], list[Mapping[str, Any]]] = {}
    for binding in bindings:
        by_view.setdefault((binding["channel_id"], binding["account_ref_digest"]),
                           []).append(binding)
    rebound: set[str] = set()
    for group in by_view.values():
        seen: set[str | None] = set()
        for binding in sorted(group, key=lambda b: b["binding_seq"]):
            source = sources.get(binding["source_id"])
            namespace = None if source is None else source["namespace"]
            if seen - {namespace}:
                rebound.add(binding["binding_id"])
            seen.add(namespace)
    return frozenset(rebound)


def binding_is_rebound(conn: sqlite3.Connection, binding_id: str) -> bool:
    """rebound_bindings, for one binding, from the stored configuration."""
    sources, bindings = _config(conn)
    return binding_id in rebound_bindings(bindings.values(), sources)


def ambiguous_own_report(obs_binding_id: str, first_binding_id: str,
                         rebound: frozenset[str]) -> bool:
    """Whether a report of a receipt's native reference through a source of
    the receipt's OWN namespace may nonetheless be of another movement: it
    came through a re-bound view (rebound_bindings) and the receipt was not
    registered through that same binding. E.g. the delayed first report of
    a movement of the view's former namespace, which recorded no receipt of
    it, while the current namespace independently has one: it must not
    settle that receipt. It is recorded as a conflict (held for review)."""
    return obs_binding_id in rebound and obs_binding_id != first_binding_id


def receipt_for_report(conn: sqlite3.Connection, namespace: str, fingerprint: str, *,
                       channel_id: str, account_ref_digest: str) -> str:
    """The receipt a report of native reference `fingerprint` through a
    source of `namespace`, by the channel's view (`channel_id`,
    `account_ref_digest`) of an account, belongs to.

    If no LINKED namespace (linked_namespaces) has a receipt for the same
    native reference: the namespace's own receipt (new or existing).

    If one does, the report may be a delayed report of THAT movement (by
    whichever channel), unless it is unambiguously of its own namespace: its
    own namespace already has the receipt AND its view has never been bound
    to any other namespace (then it is that receipt's). Otherwise it is
    linked to the earliest receipt of another, linked namespace: its source
    then differs, so it is a conflict for review. It is never a second
    creditable receipt, and an ambiguous report never settles its own
    namespace's receipt (which may be another, independently observed
    movement)."""
    own = receipt_id_for(native_ref_digest(namespace, fingerprint))
    sources, bindings = _config(conn)
    others = sorted(linked_namespaces(bindings.values(), sources).get(namespace, ()))
    if not others:
        return own
    digests = [native_ref_digest(other, fingerprint) for other in others]
    elsewhere = conn.execute(
        "SELECT receipt_id FROM external_receipts WHERE native_ref_digest IN "
        f"({','.join('?' for _ in digests)}) ORDER BY rowid LIMIT 1",
        digests,
    ).fetchone()
    if elsewhere is None:
        return own
    view = _namespaces_by_view(bindings.values(), sources).get(
        (channel_id, account_ref_digest), set())
    has_own = conn.execute(
        "SELECT 1 FROM external_receipts WHERE receipt_id = ?", (own,)
    ).fetchone() is not None
    if has_own and view <= {namespace}:
        return own
    return elsewhere["receipt_id"]


def _routed_observations(history: list[Mapping[str, Any]],
                         sources: Mapping[str, Mapping[str, Any]],
                         rec: Mapping[str, Any],
                         linked: Mapping[str, frozenset[str]]) -> set[str]:
    """Observations in a receipt's history that do not identify it through
    their own source's namespace but were linked to it by
    receipt_for_report: the same native reference, reported through a
    source of a namespace linked to the receipt's."""
    routed: set[str] = set()
    for obs in history:
        source = sources.get(obs["source_id"])
        if source is None or source["namespace"] == rec["namespace"]:
            continue
        if (
            native_ref_digest(rec["namespace"], obs["native_ref_fingerprint"])
            == rec["native_ref_digest"]
            and rec["namespace"] in linked.get(source["namespace"], ())
        ):
            routed.add(obs["observation_id"])
    return routed


def observation_problems(obs: Mapping[str, Any], sources: Mapping[str, Mapping[str, Any]],
                         bindings: Mapping[str, Mapping[str, Any]], *,
                         routed: bool = False) -> list[str]:
    """What is wrong with one stored observation on its own: its content
    digest and ids, its channel binding, and the receipt it identifies
    (unless `routed`: linked by receipt_for_report to a receipt of a linked
    namespace, which _routed_observations checks)."""
    problems: list[str] = []
    digest = evidence_digest(obs, linked=True)
    if obs["evidence_digest"] != digest or obs["observation_id"] != observation_id_for(digest):
        problems.append("evidence digest does not match")
    binding = bindings.get(obs["binding_id"])
    if binding is None or (
        binding["channel_id"], binding["observer"], binding["account_ref_digest"],
        binding["source_id"],
    ) != (obs["channel_id"], obs["observer"], obs["account_ref_digest"], obs["source_id"]):
        problems.append("not linked to its channel binding")
    source = sources.get(obs["source_id"])
    if source is None or (not routed and receipt_id_for(
        native_ref_digest(source["namespace"], obs["native_ref_fingerprint"])
    ) != obs["receipt_id"]):
        problems.append("does not identify its receipt")
    return problems


def receipt_history_problems(rec: Mapping[str, Any], history: list[Mapping[str, Any]],
                             sources: Mapping[str, Mapping[str, Any]],
                             linked: Mapping[str, frozenset[str]],
                             rebound: frozenset[str]) -> list[str]:
    """What is wrong with one receipt given its observations (in order): its
    identity (the FULL native digest, not only the truncated id), its facts,
    and whether replaying the observations gives its status and flag. An
    observation of another namespace belongs to it only as a report of the
    same native reference through a linked namespace (routed; its facts
    then differ, so the replay requires a conflict). A later report of its
    own namespace through a re-bound binding other than the one that
    registered it (ambiguous_own_report; `rebound`: rebound_bindings)
    replays as a conflict too."""
    problems: list[str] = []
    routed = _routed_observations(history, sources, rec, linked)
    source = sources.get(rec["source_id"])
    if (
        source is None or source["namespace"] != rec["namespace"]
        or receipt_id_for(rec["native_ref_digest"]) != rec["receipt_id"]
    ):
        problems.append("identity does not match its source")
    problem = external_amounts_problem(
        rec["currency"], rec["gross_minor"], rec["fee_minor"], rec["net_minor"],
    )
    if problem is not None:
        problems.append(problem)
    for obs in history:
        if obs["observation_id"] in routed:
            continue
        obs_source = sources.get(obs["source_id"])
        if obs_source is None or native_ref_digest(
            obs_source["namespace"], obs["native_ref_fingerprint"],
        ) != rec["native_ref_digest"]:
            problems.append(
                f"observation {obs['observation_id']} is not of the receipt's native transaction"
            )

    if not history or history[0]["observation_id"] != rec["first_observation_id"] or (
        facts_of(history[0]) != facts_of(rec)
    ):
        problems.append("not registered by its first observation")
        return problems
    status: str | None = None
    flagged = False
    first_binding = history[0]["binding_id"]
    for obs in history:
        if (status == "confirmed" and obs["status_before"] == "credited"
                and rec["status"] == "credited"):
            status = "credited"   # the approval happened in between
        same = facts_of(obs) == facts_of(rec) and not ambiguous_own_report(
            obs["binding_id"], first_binding, rebound)
        outcome, new, flag = next_state(status, same, obs["reported_status"])
        if (obs["status_before"], obs["outcome"], obs["status_after"]) != (status, outcome, new):
            problems.append(f"observation {obs['observation_id']} does not replay")
            return problems
        status, flagged = new, flagged or flag
    if status == "confirmed" and rec["status"] == "credited":
        status = "credited"
    if status != rec["status"] or bool(rec["review_required"]) != flagged:
        problems.append("status does not match its evidence")
    return problems


# --------------------------------------------------------------------------
# The credit gate (inside the approval's transaction)
# --------------------------------------------------------------------------


def check_receipt_evidence(conn: sqlite3.Connection, rec: Mapping[str, Any]) -> None:
    """Refuse (LedgerInvariantError) unless the receipt's stored status is
    exactly what its own observation history gives, every observation is
    intact and bound, and its full native digest matches. The stored status
    alone is not trusted before money is issued."""
    rid = rec["receipt_id"]
    history = [dict(r) for r in conn.execute(
        "SELECT * FROM external_observations WHERE receipt_id = ? ORDER BY seq", (rid,))]
    sources, bindings = _config(conn)
    linked = linked_namespaces(bindings.values(), sources)
    routed = _routed_observations(history, sources, rec, linked)
    problems = [p for obs in history for p in observation_problems(
        obs, sources, bindings, routed=obs["observation_id"] in routed)]
    problems += receipt_history_problems(rec, history, sources, linked,
                                         rebound_bindings(bindings.values(), sources))
    if problems:
        raise LedgerInvariantError(
            f"external receipt {rid} is not supported by its evidence: {problems[0]}"
        )


def ambiguous_reports(conn: sqlite3.Connection, rec: Mapping[str, Any]) -> list[str]:
    """Observation ids of reports that may be of `rec`'s movement but were
    linked by receipt_for_report to a receipt of ANOTHER namespace: reports
    of the same native reference, through a source of `rec`'s namespace or
    of a namespace linked to it, recorded on a receipt of a namespace other
    than their own source's (a delayed or ambiguous report).

    Which of the receipts such a report is about cannot be told. It only
    acts on the receipt it was linked to (a conflict), so the others are not
    contradicted by their own history: e.g. a failure reported through a
    view re-bound to `rec`'s namespace, linked to the older namespace's
    receipt. Every one of them is held against issuance while it exists.
    The `external_ambiguous_reports` view is the database's definition of
    the same set (for verified evidence), read by the credit triggers, so a
    credit posted or linked without this check is refused there too.

    `rec`'s native reference is taken from its first observation (callers
    verify that history first: check_receipt_evidence). Reads only the
    linked namespaces' receipts of that reference (unique index) and their
    observations (indexed by receipt)."""
    first = conn.execute(
        "SELECT native_ref_fingerprint FROM external_observations WHERE observation_id = ?",
        (rec["first_observation_id"],),
    ).fetchone()
    if first is None or native_ref_digest(rec["namespace"], first[0]) != rec["native_ref_digest"]:
        raise LedgerInvariantError(
            f"external receipt {rec['receipt_id']} is not supported by its evidence: "
            f"not registered by its first observation"
        )
    fingerprint = first[0]
    sources, bindings = _config(conn)
    family = linked_namespaces(bindings.values(), sources).get(rec["namespace"], frozenset())
    concerned = family | {rec["namespace"]}
    rebound = rebound_bindings(bindings.values(), sources)
    family_receipts: dict[str, str] = {rec["namespace"]: rec["receipt_id"]}
    for namespace in sorted(family):
        other = conn.execute(
            "SELECT receipt_id FROM external_receipts WHERE native_ref_digest = ?",
            (native_ref_digest(namespace, fingerprint),),
        ).fetchone()
        if other is not None:
            family_receipts[namespace] = other["receipt_id"]
    found: list[str] = []
    for namespace, receipt_id in sorted(family_receipts.items()):
        for obs in conn.execute(
            "SELECT observation_id, source_id, binding_id FROM external_observations "
            "WHERE receipt_id = ? ORDER BY seq", (receipt_id,),
        ):
            source = sources.get(obs["source_id"])
            if source is None or source["namespace"] not in concerned:
                continue
            if receipt_id != rec["receipt_id"] and source["namespace"] != namespace:
                # Linked to another namespace's receipt (receipt_for_report).
                found.append(obs["observation_id"])
            elif (len(family_receipts) > 1 and source["namespace"] == namespace
                  and obs["binding_id"] in rebound):
                # Accepted as its own namespace's report through a re-bound
                # view while another linked namespace has a receipt of the
                # same native reference (e.g. two receipts an earlier build
                # registered through successive bindings of one view): it
                # may be either movement, so every such receipt is held.
                found.append(obs["observation_id"])
    return found


def check_unambiguous(conn: sqlite3.Connection, rec: Mapping[str, Any]) -> None:
    """Refuse (ReceiptNotCreditable) to credit a receipt while a report that
    may be of its movement is linked to another receipt (ambiguous_reports):
    the receipt is held until the owner resolves the ambiguity."""
    if ambiguous_reports(conn, rec):
        raise ReceiptNotCreditable(
            "a report that may be of this movement was linked to another namespace's "
            "receipt; held for review"
        )


CREDIT_OP_MISMATCH = "credit does not match its ledger operation"
CREDIT_POSTING_MISMATCH = "credit's posting does not issue it to the recipient"
CREDIT_RECORD_MISMATCH = "credit's stored receipt or event does not match its operation"
ISSUED_EVENT_TYPE = "balance.issued"

#: Operation columns every persisted representation of a credit (the
#: operation's stored receipt and its issuance event) must state exactly.
_CREDIT_RECORD_FIELDS = (
    "operation_id", "op_type", "category", "request_id", "initiator", "actor", "asset_code",
    "amount", "payer_account_id", "payee_account_id", "hold_id", "posting_id", "funding_ref",
    "compensates_operation_id", "created_at",
)


def _credit_record_problem(op: Mapping[str, Any], event: Mapping[str, Any] | None,
                           refs: dict[str, str]) -> str | None:
    """The operation's stored receipt and its `balance.issued` event must
    name exactly what the operation row (already checked) does: the same
    refs (receipt and mapping), funding reference, parties and amount."""
    try:
        receipt = json.loads(op["receipt"])
        payload = None if event is None else json.loads(event["payload"])
    except (TypeError, ValueError, KeyError, IndexError):
        return CREDIT_RECORD_MISMATCH
    if not isinstance(receipt, dict) or not isinstance(payload, dict):
        return CREDIT_RECORD_MISMATCH
    for record in (receipt, payload):
        if record.get("refs") != refs or any(
            k not in record or record[k] != op[k] for k in _CREDIT_RECORD_FIELDS
        ):
            return CREDIT_RECORD_MISMATCH
    if (
        receipt.get("event_id") != outbox.event_id_for(op["operation_id"])
        or payload != {k: v for k, v in receipt.items() if k != "event_id"}
        or event["event_type"] != ISSUED_EVENT_TYPE
    ):
        return CREDIT_RECORD_MISMATCH
    return None


def credit_operation_problem(
    op: Mapping[str, Any] | None, posting: Mapping[str, Any] | None,
    lines: Iterable[Mapping[str, Any]], *, receipt_id: str, mapping_id: str, asset_code: str,
    recipient_account_id: str, amount: int, event: Mapping[str, Any] | None = None,
) -> str | None:
    """Why `op` (with its posting and posting lines) is not exactly the
    external credit of `receipt_id` under `mapping_id`, or None. The ONE
    definition used both before an existing issuance is adopted (linked)
    and by verification, so the two cannot disagree.

    The operation row: an issuance of exactly `amount` of `asset_code` to
    the mapped recipient, debiting the asset's issuance contra account (new
    supply, not a transfer of existing funds), with the reserved category,
    the receipt's funding reference and exactly the receipt and mapping
    refs. Its posting: owned by THIS operation (two operations cannot claim
    one posting), of the asset, and exactly those two lines (the row alone
    is not trusted: the recipient must actually have received the funds).
    Its persisted receipt and `balance.issued` event (`event`, the outbox
    row): exactly the operation's fields and refs (_credit_record_problem)."""
    payer = issuance_payer_for(asset_code)
    if op is None or (
        op["op_type"], op["category"], op["funding_ref"], op["amount"],
        op["payer_account_id"], op["payee_account_id"], op["asset_code"], _refs(op),
    ) != (
        "issue", EXTERNAL_INCOME_CATEGORY, funding_ref_for(receipt_id), amount,
        payer, recipient_account_id, asset_code,
        {EXTERNAL_REF_MAPPING: mapping_id, EXTERNAL_REF_RECEIPT: receipt_id},
    ):
        return CREDIT_OP_MISMATCH
    got = sorted((l["side"], l["account_id"], l["asset_code"], l["amount"]) for l in lines)
    if posting is None or op["posting_id"] is None or (
        posting["posting_id"], posting["operation_id"], posting["asset_code"],
    ) != (op["posting_id"], op["operation_id"], asset_code) or got != [
        ("credit", recipient_account_id, asset_code, amount),
        ("debit", payer, asset_code, amount),
    ]:
        return CREDIT_POSTING_MISMATCH
    return _credit_record_problem(
        op, event, {EXTERNAL_REF_MAPPING: mapping_id, EXTERNAL_REF_RECEIPT: receipt_id},
    )


def check_adopted_credit(
    conn: sqlite3.Connection, receipt_id: str, operation_id: str, *, mapping_id: str,
    asset_code: str, recipient_account_id: str, amount: int,
) -> None:
    """Before an existing issuance (an idempotent replay of the approver's
    own request) is linked to its receipt: it must be exactly the receipt's
    credit as stored (credit_operation_problem: row, refs, posting
    ownership and lines), and the ONLY issuance, in any asset, that used
    the receipt's funding reference (version 6 allowed reuse across
    assets)."""
    op = conn.execute(
        "SELECT * FROM operations WHERE operation_id = ?", (operation_id,),
    ).fetchone()
    posting = None if op is None or op["posting_id"] is None else conn.execute(
        "SELECT * FROM postings WHERE posting_id = ?", (op["posting_id"],),
    ).fetchone()
    lines = [] if posting is None else conn.execute(
        "SELECT * FROM posting_lines WHERE posting_id = ?", (posting["posting_id"],),
    ).fetchall()
    event = conn.execute(
        "SELECT event_type, payload FROM audit_outbox WHERE event_id = ?",
        (outbox.event_id_for(operation_id),),
    ).fetchone()
    problem = credit_operation_problem(
        op, posting, lines, receipt_id=receipt_id, mapping_id=mapping_id,
        asset_code=asset_code, recipient_account_id=recipient_account_id, amount=amount,
        event=event,
    )
    if problem is not None:
        raise LedgerInvariantError(f"external {problem}")
    issued = [r[0] for r in conn.execute(
        "SELECT operation_id FROM operations WHERE op_type = 'issue' AND funding_ref = ?",
        (funding_ref_for(receipt_id),),
    )]
    if issued != [operation_id]:
        raise DuplicateFunding("this receipt's funding reference was used by another issuance")


def check_external_credit(
    conn: sqlite3.Connection, *, receipt_id: str, mapping_id: str, asset_code: str,
    to_account_id: str, amount: int,
) -> None:
    """The last gate before an external-income issuance is written, in its
    transaction, whoever calls the issuance plan: a confirmed receipt not
    under review, supported by its evidence; exactly its active mapping's
    asset, recipient wallet and exact conversion of the confirmed net
    amount; no report that may be of its movement linked to another receipt
    (check_unambiguous); and its funding reference never used by any
    issuance in ANY asset (DuplicateFunding)."""
    rec = conn.execute(
        "SELECT * FROM external_receipts WHERE receipt_id = ?", (receipt_id,)
    ).fetchone()
    if rec is None or (rec["status"], rec["review_required"]) != ("confirmed", 0):
        raise LedgerInvariantError("external credit without a confirmed receipt")
    check_receipt_evidence(conn, rec)
    check_unambiguous(conn, rec)
    mapping = conn.execute(
        "SELECT * FROM external_asset_mappings WHERE source_id = ? AND currency = ? "
        "AND retired_at IS NULL", (rec["source_id"], rec["currency"]),
    ).fetchone()
    asset = conn.execute(
        "SELECT precision FROM assets WHERE asset_code = ?", (asset_code,)
    ).fetchone()
    recipient = conn.execute(
        "SELECT asset_code, kind FROM accounts WHERE account_id = ?", (to_account_id,)
    ).fetchone()
    if (
        mapping is None or asset is None or recipient is None
        or (mapping["mapping_id"], mapping["asset_code"], mapping["recipient_account_id"])
        != (mapping_id, asset_code, to_account_id)
        or recipient["asset_code"] != asset_code or recipient["kind"] not in ("agent", "system")
    ):
        raise LedgerInvariantError("external credit does not follow the receipt's active mapping")
    try:
        expected = convert_exact(
            rec["net_minor"], currency_exponent=mapping["currency_exponent"],
            units_num=mapping["units_num"], units_den=mapping["units_den"],
            precision=asset["precision"],
        )
    except BalanceError:
        raise LedgerInvariantError(
            "external credit is not an exact conversion of the confirmed net amount"
        ) from None
    if expected != amount:
        raise LedgerInvariantError("external credit is not the confirmed net amount converted")
    if conn.execute(
        "SELECT 1 FROM operations WHERE op_type = 'issue' AND funding_ref = ? LIMIT 1",
        (funding_ref_for(receipt_id),),
    ).fetchone():
        raise DuplicateFunding("this receipt's funding reference was already used, in some asset")


def link_credit(
    conn: sqlite3.Connection, receipt_id: str, *, mapping_id: str, asset_code: str,
    recipient_account_id: str, amount: int, operation_id: str, approved_by: str, now: str,
) -> None:
    """Mark the receipt credited by its issuance, in the issuance's
    transaction (the credit gate trigger checks the operation matches)."""
    cursor = conn.execute(
        "UPDATE external_receipts SET status = 'credited', mapping_id = ?, asset_code = ?, "
        "recipient_account_id = ?, credited_amount = ?, operation_id = ?, approved_by = ?, "
        "credited_at = ?, updated_at = ? "
        "WHERE receipt_id = ? AND status = 'confirmed' AND review_required = 0",
        (mapping_id, asset_code, recipient_account_id, amount, operation_id, approved_by,
         now, now, receipt_id),
    )
    if cursor.rowcount != 1:
        raise LedgerInvariantError("external receipt changed while crediting")


def _check_credit(rec: Mapping[str, Any], operations: Mapping[str, Mapping[str, Any]],
                  postings: Mapping[str, Mapping[str, Any]],
                  lines_by_posting: Mapping[str, list[Mapping[str, Any]]],
                  mappings: Mapping[str, Mapping[str, Any]],
                  assets: Mapping[str, Mapping[str, Any]],
                  accounts: Mapping[str, Mapping[str, Any]],
                  funding_uses: Mapping[str, int],
                  events: Mapping[str, Mapping[str, Any]]) -> str | None:
    """`funding_uses`: how many issuances used each funding reference
    (counted once per verification, not once per credit)."""
    rid = rec["receipt_id"]
    op = operations.get(rec["operation_id"])
    posting_id = None if op is None else op["posting_id"]
    problem = credit_operation_problem(
        op, None if posting_id is None else postings.get(posting_id),
        lines_by_posting.get(posting_id, []) if posting_id is not None else [],
        receipt_id=rid, mapping_id=rec["mapping_id"], asset_code=rec["asset_code"],
        recipient_account_id=rec["recipient_account_id"], amount=rec["credited_amount"],
        event=None if op is None else events.get(outbox.event_id_for(op["operation_id"])),
    )
    if problem is not None:
        return problem
    # Exactly one issuance, in ANY asset, may use the receipt's funding
    # reference (version 6 allowed reuse across assets; such a historic
    # issuance is not exempt once a receipt claims that reference).
    if funding_uses.get(funding_ref_for(rid), 0) != 1:
        return "credit's funding reference was used by more than one issuance"
    mapping = mappings.get(rec["mapping_id"])
    asset = assets.get(rec["asset_code"])
    recipient = accounts.get(rec["recipient_account_id"])
    if mapping is None or asset is None or recipient is None or (
        mapping["source_id"], mapping["currency"], mapping["asset_code"],
        mapping["recipient_account_id"],
    ) != (rec["source_id"], rec["currency"], rec["asset_code"], rec["recipient_account_id"]):
        return "credit does not match its mapping"
    if recipient["asset_code"] != rec["asset_code"] or recipient["kind"] not in ("agent", "system"):
        return "credit recipient is not a wallet of the mapped asset"
    try:
        expected = convert_exact(
            rec["net_minor"], currency_exponent=mapping["currency_exponent"],
            units_num=mapping["units_num"], units_den=mapping["units_den"],
            precision=asset["precision"],
        )
    except BalanceError:
        return "credit is not an exact conversion of the confirmed net amount"
    if expected != rec["credited_amount"]:
        return "credited amount is not the confirmed net amount converted exactly"
    return None


def verify_external_records(
    *,
    assets: Mapping[str, Mapping[str, Any]],
    accounts: Mapping[str, Mapping[str, Any]],
    operations: Mapping[str, Mapping[str, Any]],
    postings: Mapping[str, Mapping[str, Any]],
    lines_by_posting: Mapping[str, list[Mapping[str, Any]]],
    events: Mapping[str, Mapping[str, Any]],
    sources: Mapping[str, Mapping[str, Any]],
    bindings: Mapping[str, Mapping[str, Any]],
    mappings: Mapping[str, Mapping[str, Any]],
    receipts: Mapping[str, Mapping[str, Any]],
    observations: list[Mapping[str, Any]],
    held: Mapping[str, Mapping[str, Any]],
    legacy_max_seq: int | None,
    low_rowid_tables: Iterable[str] = (),
) -> list[str]:
    """Recompute the external receipt records from their evidence and check
    them against the ledger and the outbox:

    * every observation and held observation has the id its content digest
      gives, belongs to its channel binding and (through its source's
      namespace, or as the same native reference reported through a linked
      namespace) to its receipt, and has exactly its event;
    * each receipt's identity is its canonical digest (in full), its first
      observation registered it with the same facts, and replaying its
      observations in order gives exactly the stored outcomes, statuses and
      review flag;
    * a credited receipt has exactly one matching external-income issuance
      (row, refs, and a posting owned by that operation with exactly its
      two lines), under a mapping that converts its confirmed net amount exactly to the
      credited amount; no operation after the version 7 migration uses the
      external-income reservation without such a receipt (operations legal
      under version 6 are not flagged); no external event exists without
      its record.
    """
    problems: list[str] = [f"{table}: a row is stored below rowid 1"
                           for table in low_rowid_tables]
    expected: dict[str, tuple[str, str, str, str, dict[str, Any]]] = {}

    for review_id, row in held.items():
        label = f"external held observation {review_id}"
        digest = evidence_digest(row, linked=False)
        if row["evidence_digest"] != digest or review_id != review_id_for(digest):
            problems.append(f"{label}: evidence digest does not match")
        expected[outbox.event_id_for(held_source_id(review_id))] = (
            label, EXTERNAL_OBSERVATION_HELD, row["actor"], row["created_at"], held_payload(row),
        )

    by_receipt: dict[str, list[Mapping[str, Any]]] = {}
    for obs in observations:
        oid = obs["observation_id"]
        label = f"external observation {oid}"
        by_receipt.setdefault(obs["receipt_id"], []).append(obs)
        expected[outbox.event_id_for(recorded_source_id(oid))] = (
            label, EXTERNAL_OBSERVATION_RECORDED, obs["actor"], obs["created_at"],
            recorded_payload(obs),
        )
    linked = linked_namespaces(bindings.values(), sources)
    routed: set[str] = set()
    for rid, history in by_receipt.items():
        rec = receipts.get(rid)
        if rec is not None:
            routed |= _routed_observations(history, sources, rec, linked)
    for obs in observations:
        problems.extend(
            f"external observation {obs['observation_id']}: {p}"
            for p in observation_problems(obs, sources, bindings,
                                          routed=obs["observation_id"] in routed)
        )

    funding_uses: dict[str, int] = {}
    for o in operations.values():
        if o["op_type"] == "issue" and o["funding_ref"] is not None:
            funding_uses[o["funding_ref"]] = funding_uses.get(o["funding_ref"], 0) + 1

    credited_ops: dict[str, str] = {}
    rebound = rebound_bindings(bindings.values(), sources)
    for rid, rec in receipts.items():
        label = f"external receipt {rid}"
        history = by_receipt.pop(rid, [])
        problems.extend(f"{label}: {p}"
                        for p in receipt_history_problems(rec, history, sources, linked,
                                                          rebound))

        if rec["status"] == "credited":
            credited_ops[rec["operation_id"]] = rid
            problem = _check_credit(rec, operations, postings, lines_by_posting, mappings,
                                    assets, accounts, funding_uses, events)
            if problem is not None:
                problems.append(f"{label}: {problem}")

    for rid in by_receipt:
        problems.append(f"external receipt {rid}: observations without a receipt")

    if legacy_max_seq is None:
        problems.append("external reservation floor is missing")
        legacy_max_seq = 0
    hold_ops = {op["hold_id"]: op for op in operations.values() if op["op_type"] == "hold"}
    for op_id, op in operations.items():
        if (
            uses_external_reservation(op) and op_id not in credited_ops
            and not _predates_reservation(op, hold_ops, legacy_max_seq)
        ):
            problems.append(
                f"operation {op_id}: uses the external-income reservation "
                f"without a credited receipt"
            )

    for event_id, (label, event_type, actor, occurred_at, payload) in expected.items():
        event = events.get(event_id)
        if event is None:
            problems.append(f"{label}: no event")
            continue
        try:
            stored = json.loads(event["payload"])
        except (TypeError, ValueError):
            stored = None
        if (
            event["event_type"] != event_type
            or event["actor"] != actor
            or event["occurred_at"] != occurred_at
            or not isinstance(stored, dict)
            or set(stored) != set(payload)
            or any(stored[k] != v or type(stored[k]) is not type(v) for k, v in payload.items())
        ):
            problems.append(f"{label}: event does not match")
    for event_id, event in events.items():
        if event["event_type"] in EXTERNAL_EVENT_TYPES and event_id not in expected:
            problems.append(f"event {event_id}: no external receipt record")
    return problems
