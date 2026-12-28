"""External receipt evidence -> verified, approved, exactly-once issuance.

Everything is synthetic: invented principals, fictional asset codes,
provider namespaces, account labels and transaction references. No provider,
no network, no real funds or credentials. Caller contexts are synthetic
TrustedCaller values; the store trusts them by design, so these tests show
the store's own scoping rules, not external service authentication.
"""

from __future__ import annotations

import dataclasses
import json
import re
import sqlite3
import threading
from decimal import Decimal

import pytest

from common.dbutil import transaction
from common.external_receipt_events import (
    EXTERNAL_EVENT_TYPES,
    EXTERNAL_OBSERVATION_HELD,
    EXTERNAL_OBSERVATION_RECORDED,
    InvalidExternalEvent,
    check_external_event,
)
from common.sockrpc import CallContext, RpcError
from common.config import Role
from services.balance_service import outbox as balance_outbox
from services.balance_service.amounts import SQLITE_INT_MAX
from services.balance_service.delivery import (
    REJECT_MALFORMED,
    BalanceLogDelivery,
    prepare_check,
)
from services.balance_service.errors import (
    AmountError,
    ApprovalMismatch,
    DuplicateFunding,
    IdempotencyConflict,
    InvalidRequest,
    LedgerInvariantError,
    NotAuthorized,
    NotFound,
    ReceiptNotCreditable,
    SchemaError,
    SetupConflict,
    SupplyLimitExceeded,
    UnsupportedMapping,
)
from services.balance_service.external_receipts import (
    approve_external_issuance,
    bind_external_channel,
    define_external_mapping,
    get_external_receipt,
    list_external_review,
    record_external_observation,
    register_external_source,
    retire_external_binding,
    retire_external_mapping,
)
from services.balance_service.external_schema import (
    EXTERNAL_INCOME_CATEGORY,
    EXTERNAL_REF_MAPPING,
    EXTERNAL_REF_RECEIPT,
    EXTERNAL_TABLES,
    EXTERNAL_TRIGGERS,
    EXTERNAL_VIEWS,
    GUARDED_TABLES,
    ambiguous_reports,
    convert_exact,
    funding_ref_for,
    held_source_id,
    link_credit,
    linked_namespaces,
    native_ref_digest,
    native_ref_fingerprint,
    receipt_id_for,
    recorded_source_id,
    request_id_for,
)
from services.balance_service.store import (
    CAP_CORRECT,
    CAP_EXTERNAL_APPROVE,
    CAP_EXTERNAL_OBSERVE,
    CAP_ISSUE,
    CAP_SETUP,
    CAP_SYSTEM,
    SCHEMA_VERSION,
    BalanceStore,
    TrustedCaller,
)
from services.log_service.service import BALANCE_EVENT_TYPES, LogService

ASSET = "SYNTH"
ASSET_B = "SYNTHB"
CAPPED = "CAPPED"
CAPPED_MAX = 50 * 10**7          # 0.5 units at precision 9

OWNER = TrustedCaller(
    "synthetic-owner",
    capabilities=frozenset({CAP_SETUP, CAP_ISSUE, CAP_CORRECT, CAP_SYSTEM, CAP_EXTERNAL_APPROVE}),
)
#: An adapter channel's trusted observer (no other capability).
ADAPTER = TrustedCaller("synthetic-adapter", capabilities=frozenset({CAP_EXTERNAL_OBSERVE}))
#: The owner entering a movement manually, through the manual channel.
MANUAL = TrustedCaller(
    "synthetic-owner-console", actor="synthetic-owner",
    capabilities=frozenset({CAP_EXTERNAL_OBSERVE}),
)
APPROVER = TrustedCaller(
    "synthetic-approver", actor="synthetic-owner",
    capabilities=frozenset({CAP_ISSUE, CAP_EXTERNAL_APPROVE}),
)
APPROVER2 = TrustedCaller(
    "synthetic-approver-2", actor="synthetic-owner",
    capabilities=frozenset({CAP_ISSUE, CAP_EXTERNAL_APPROVE}),
)
ALICE = TrustedCaller("agent-alice")

#: Raw external data. Must never be stored or published as such.
NATIVE = "pi.synthetic.000123"
ACCOUNT_A = "acct-label-A1"
ACCOUNT_MANUAL = "main-account"
RAW_VALUES = (NATIVE, ACCOUNT_A, ACCOUNT_MANUAL)

GROSS, FEE, NET = 10_000, 300, 9_700       # USD cents
CREDIT = NET * 10**7                        # 97 units at precision 9 (1 unit = 1 USD)


# --------------------------------------------------------------------------
# World
# --------------------------------------------------------------------------


def setup_world(store: BalanceStore) -> None:
    setup_ledger(store)
    setup_external(store)


def setup_ledger(store: BalanceStore) -> None:
    for code, kwargs in ((ASSET, {}), (ASSET_B, {}), (CAPPED, {"max_supply": CAPPED_MAX})):
        store.define_asset(OWNER, code, **kwargs)
    for account_id, asset, owner, kind in (
        ("wallet-alice", ASSET, "agent-alice", "agent"),
        ("wallet-bob", ASSET, "agent-bob", "agent"),
        ("treasury", ASSET, "synthetic-treasury", "system"),
        ("wallet-alice-b", ASSET_B, "agent-alice", "agent"),
        ("capped-wallet", CAPPED, "synthetic-treasury", "system"),
    ):
        store.open_account(OWNER, account_id, asset_code=asset, owner_ref=owner, kind=kind)


def setup_external(store: BalanceStore) -> None:
    for source_id, namespace in (
        ("src-main", "synthbank"), ("src-other", "synthbank"),
        ("src-elsewhere", "otherbank"), ("src-capped", "cappedbank"),
    ):
        register_external_source(store, OWNER, source_id, namespace=namespace)
    for binding_id, channel, observer, account_ref, source in (
        ("bind-adapter-main", "adapter-synthbank", ADAPTER, ACCOUNT_A, "src-main"),
        ("bind-manual-main", "manual", MANUAL, ACCOUNT_MANUAL, "src-main"),
        ("bind-adapter-other", "adapter-synthbank", ADAPTER, "acct-label-B2", "src-other"),
        ("bind-adapter-elsewhere", "adapter-otherbank", ADAPTER, "acct-label-C3",
         "src-elsewhere"),
        ("bind-adapter-capped", "adapter-cappedbank", ADAPTER, "acct-label-D4", "src-capped"),
    ):
        bind_external_channel(store, OWNER, binding_id, channel_id=channel,
                              observer=observer.principal, account_ref=account_ref,
                              source_id=source)
    for mapping_id, source, currency, asset, recipient in (
        ("map-main-usd", "src-main", "USD", ASSET, "wallet-alice"),
        ("map-main-eur", "src-main", "EUR", ASSET_B, "wallet-alice-b"),
        ("map-other-usd", "src-other", "USD", ASSET, "treasury"),
        ("map-elsewhere-usd", "src-elsewhere", "USD", ASSET, "treasury"),
        ("map-capped-usd", "src-capped", "USD", CAPPED, "capped-wallet"),
    ):
        define_external_mapping(store, OWNER, mapping_id, source_id=source, currency=currency,
                                currency_exponent=2, asset_code=asset,
                                recipient_account_id=recipient, units_num=1, units_den=1)


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "balance" / "balance.db"


@pytest.fixture
def store(db_path):
    s = BalanceStore(db_path)
    setup_world(s)
    yield s
    s.close()


def observe(store, caller=ADAPTER, *, channel="adapter-synthbank", account=ACCOUNT_A,
            native=NATIVE, status="pending", currency="USD", gross=GROSS, fee=FEE, net=NET):
    return record_external_observation(
        store, caller, channel_id=channel, account_ref=account, native_ref=native,
        status=status, currency=currency, gross_minor=gross, fee_minor=fee, net_minor=net,
    )


def manual(store, *, status="confirmed", **kwargs):
    return observe(store, MANUAL, channel="manual", account=ACCOUNT_MANUAL, status=status,
                   **kwargs)


def approve(store, receipt_id, caller=APPROVER, *, mapping="map-main-usd", asset=ASSET,
            to="wallet-alice", amount=CREDIT):
    return approve_external_issuance(store, caller, receipt_id, mapping_id=mapping,
                                     asset_code=asset, to_account_id=to, amount=amount)


def confirmed_receipt(store, **kwargs) -> str:
    rid = observe(store, **kwargs)["receipt"]["receipt_id"]
    assert manual(store, **kwargs)["receipt"]["status"] == "confirmed"
    return rid


def bal(store, account):
    return store.get_balance(OWNER, account)["posted"]


def external_ops(store):
    return [dict(r) for r in store.db.execute(
        "SELECT * FROM operations WHERE category = ? ORDER BY seq", (EXTERNAL_INCOME_CATEGORY,))]


def count(store, table, where="1", args=()):
    return store.db.execute(f"SELECT COUNT(*) FROM {table} WHERE {where}", args).fetchone()[0]


def outbox_of(store, event_type):
    return [dict(r) for r in store.db.execute(
        "SELECT * FROM audit_outbox WHERE event_type = ? ORDER BY stream_seq", (event_type,))]


def assert_verified(store):
    report = store.verify()
    assert report["ok"], report["problems"]
    for totals in report["assets"].values():
        assert totals["net"] == 0 and totals["supply"] == totals["circulating"]
    return report


SNAPSHOT_TABLES = (
    "operations", "postings", "posting_lines", "audit_outbox", "balances",
    "external_receipts", "external_observations", "external_held_observations",
)


def snapshot(store):
    return {t: [tuple(r) for r in store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
            for t in SNAPSHOT_TABLES}


# --------------------------------------------------------------------------
# The happy path: pending -> confirmed -> explicit approval -> one posting
# --------------------------------------------------------------------------


def test_pending_then_confirmed_then_explicit_approval_issues_once(store):
    first = observe(store, status="pending")
    rid = first["receipt"]["receipt_id"]
    assert (first["outcome"], first["status_before"], first["status_after"]) == (
        "registered", None, "pending",
    )
    assert first["receipt"]["review_required"] is False
    assert external_ops(store) == []
    with pytest.raises(ReceiptNotCreditable):
        approve(store, rid)

    # Settlement verified: confirmed, still nothing issued.
    second = manual(store, status="confirmed")
    assert second["receipt"]["receipt_id"] == rid
    assert (second["outcome"], second["status_before"], second["status_after"]) == (
        "confirmed", "pending", "confirmed",
    )
    assert external_ops(store) == [] and bal(store, "wallet-alice") == 0
    supply_before = assert_verified(store)["assets"][ASSET]["supply"]

    result = approve(store, rid)
    assert result["replayed"] is False
    receipt, op = result["receipt"], result["operation"]
    assert (receipt["status"], receipt["credited_amount"], receipt["operation_id"]) == (
        "credited", CREDIT, op["operation_id"],
    )
    assert (receipt["mapping_id"], receipt["asset_code"], receipt["recipient_account_id"]) == (
        "map-main-usd", ASSET, "wallet-alice",
    )
    # Exactly one balanced issuance, of the confirmed NET amount, converted exactly.
    [stored] = external_ops(store)
    assert stored["operation_id"] == op["operation_id"]
    assert (op["op_type"], op["category"], op["funding_ref"], op["amount"]) == (
        "issue", EXTERNAL_INCOME_CATEGORY, funding_ref_for(rid), CREDIT,
    )
    assert op["refs"] == {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-main-usd"}
    lines = store.db.execute(
        "SELECT account_id, side, amount FROM posting_lines WHERE posting_id = ? ORDER BY line_id",
        (op["posting_id"],)).fetchall()
    assert [tuple(l) for l in lines] == [
        (f"issuance:{ASSET}", "debit", CREDIT), ("wallet-alice", "credit", CREDIT),
    ]
    assert bal(store, "wallet-alice") == CREDIT
    # Its durable event, written with it.
    [issued] = [e for e in outbox_of(store, "balance.issued")
                if json.loads(e["payload"])["operation_id"] == op["operation_id"]]
    assert issued["event_id"] == op["event_id"]
    assert len(outbox_of(store, EXTERNAL_OBSERVATION_RECORDED)) == 2
    report = assert_verified(store)
    assert report["assets"][ASSET]["supply"] == supply_before + CREDIT
    assert report["external_receipts"] == 1


def test_one_internal_unit_per_usd_is_configuration_not_policy():
    # The same receipt under another configured fraction converts differently.
    assert convert_exact(NET, currency_exponent=2, units_num=1, units_den=1,
                         precision=9) == CREDIT
    assert convert_exact(NET, currency_exponent=2, units_num=2, units_den=1,
                         precision=9) == 2 * CREDIT
    assert convert_exact(NET, currency_exponent=2, units_num=1, units_den=1,
                         precision=2) == NET
    with pytest.raises(UnsupportedMapping):
        convert_exact(NET, currency_exponent=2, units_num=1, units_den=3, precision=9)
    with pytest.raises(UnsupportedMapping):
        convert_exact(1, currency_exponent=3, units_num=1, units_den=1, precision=2)
    with pytest.raises(AmountError):
        convert_exact(SQLITE_INT_MAX, currency_exponent=2, units_num=1, units_den=1,
                      precision=9)
    for bad in (1.0, True, Decimal("1"), "1"):
        with pytest.raises(UnsupportedMapping):
            convert_exact(bad, currency_exponent=2, units_num=1, units_den=1, precision=9)


# --------------------------------------------------------------------------
# Not creditable: pending, failed, unresolved, net zero
# --------------------------------------------------------------------------


def test_failed_unresolved_and_empty_receipts_never_issue(store):
    # Reported failed first: failed; a later "confirmed" contradicts it.
    failed = observe(store, native="pi.synthetic.f1", status="failed")
    rid_f = failed["receipt"]["receipt_id"]
    assert (failed["outcome"], failed["receipt"]["status"]) == ("registered", "failed")
    with pytest.raises(ReceiptNotCreditable):
        approve(store, rid_f)
    contra = manual(store, native="pi.synthetic.f1", status="confirmed")
    assert (contra["outcome"], contra["receipt"]["status"],
            contra["receipt"]["review_required"]) == ("conflict", "unresolved", True)
    with pytest.raises(ReceiptNotCreditable):
        approve(store, rid_f)

    # Pending -> failed is a legitimate transition, and final for crediting.
    observe(store, native="pi.synthetic.f2", status="pending")
    went = manual(store, native="pi.synthetic.f2", status="failed")
    assert (went["outcome"], went["receipt"]["status"]) == ("failed", "failed")
    assert manual(store, native="pi.synthetic.f2", status="pending")["outcome"] == "stale"
    with pytest.raises(ReceiptNotCreditable):
        approve(store, went["receipt"]["receipt_id"])

    # Confirmed, then reported failed before approval: unresolved.
    rid_c = confirmed_receipt(store, native="pi.synthetic.f3")
    reversed_ = observe(store, native="pi.synthetic.f3", status="failed")
    assert (reversed_["outcome"], reversed_["receipt"]["status"]) == ("conflict", "unresolved")
    assert observe(store, native="pi.synthetic.f3", status="confirmed")["outcome"] == "under_review"
    with pytest.raises(ReceiptNotCreditable):
        approve(store, rid_c)

    # Nothing received net of fees: recorded, never credited.
    rid_z = confirmed_receipt(store, native="pi.synthetic.z1", gross=300, fee=300, net=0)
    with pytest.raises(ReceiptNotCreditable):
        approve(store, rid_z, amount=1)

    assert external_ops(store) == []
    review = list_external_review(store, OWNER)
    assert {r["receipt_id"]: r["status"] for r in review["receipts"]} == {
        rid_f: "unresolved", went["receipt"]["receipt_id"]: "failed",
        rid_c: "unresolved", rid_z: "confirmed",
    }
    assert_verified(store)


def test_unlinked_account_is_held_for_review_not_a_receipt(store):
    held = observe(store, account="acct-unknown-9", status="confirmed")
    assert (held["outcome"], held["receipt"], held["replayed"]) == (
        "held_unlinked", None, False,
    )
    again = observe(store, account="acct-unknown-9", status="confirmed")
    assert (again["review_id"], again["replayed"]) == (held["review_id"], True)
    assert count(store, "external_receipts") == 0
    assert count(store, "external_held_observations") == 1
    assert len(outbox_of(store, EXTERNAL_OBSERVATION_HELD)) == 1
    assert [h["review_id"] for h in list_external_review(store, OWNER)["held"]] == [
        held["review_id"],
    ]
    assert_verified(store)

    # Once the owner links that account, the same evidence becomes a receipt.
    bind_external_channel(store, OWNER, "bind-adapter-late", channel_id="adapter-synthbank",
                          observer=ADAPTER.principal, account_ref="acct-unknown-9",
                          source_id="src-main")
    linked = observe(store, account="acct-unknown-9", status="confirmed")
    assert (linked["outcome"], linked["receipt"]["status"]) == ("registered", "confirmed")

    # A retired binding links nothing new.
    assert retire_external_binding(store, OWNER, "bind-adapter-main") is True
    assert retire_external_binding(store, OWNER, "bind-adapter-main") is False
    late = observe(store, native="pi.synthetic.after-retire", status="pending")
    assert late["outcome"] == "held_unlinked"
    assert_verified(store)


# --------------------------------------------------------------------------
# Authorization: trusted, non-agent callers only
# --------------------------------------------------------------------------


def test_missing_authorization_and_agent_assertions_are_refused(store):
    rid = confirmed_receipt(store)
    before = snapshot(store)

    for caller in (
        ALICE,                                                            # no capability
        TrustedCaller("synthetic-approver", capabilities=frozenset({CAP_ISSUE})),
        TrustedCaller("agent-alice", capabilities=frozenset({CAP_EXTERNAL_OBSERVE})),
        TrustedCaller("synthetic-adapter", actor="agent-alice",
                      capabilities=frozenset({CAP_EXTERNAL_OBSERVE})),
        # observe-capable, but not the observer bound to this channel
        TrustedCaller("synthetic-other-adapter", capabilities=frozenset({CAP_EXTERNAL_OBSERVE})),
    ):
        with pytest.raises(NotAuthorized):
            observe(store, caller, native="pi.synthetic.agent-claim", status="confirmed")

    for caller in (
        ALICE,
        TrustedCaller("synthetic-funder", capabilities=frozenset({CAP_ISSUE})),
        TrustedCaller("synthetic-approver", capabilities=frozenset({CAP_EXTERNAL_APPROVE})),
        ADAPTER,
        TrustedCaller("agent-alice", capabilities=frozenset({CAP_ISSUE, CAP_EXTERNAL_APPROVE})),
        TrustedCaller("synthetic-approver", actor="agent-alice",
                      capabilities=frozenset({CAP_ISSUE, CAP_EXTERNAL_APPROVE})),
    ):
        with pytest.raises(NotAuthorized):
            approve(store, rid, caller)

    # Configuration is the owner's; no agent can be made an observer.
    with pytest.raises(NotAuthorized):
        register_external_source(store, ADAPTER, "src-x", namespace="xbank")
    with pytest.raises(NotAuthorized):
        define_external_mapping(store, APPROVER, "map-x", source_id="src-main", currency="GBP",
                                currency_exponent=2, asset_code=ASSET,
                                recipient_account_id="wallet-bob", units_num=1, units_den=1)
    with pytest.raises(NotAuthorized):
        bind_external_channel(store, OWNER, "bind-agent", channel_id="agent-channel",
                              observer="agent-alice", account_ref="acct-x", source_id="src-main")
    # Agents cannot read external receipts either.
    for reader in (ALICE, ADAPTER):
        with pytest.raises(NotAuthorized):
            get_external_receipt(store, reader, rid)
        with pytest.raises(NotAuthorized):
            list_external_review(store, reader)

    assert snapshot(store) == before
    assert approve(store, rid)["receipt"]["status"] == "credited"
    assert_verified(store)


def test_setup_is_idempotent_and_immutable(store):
    assert register_external_source(store, OWNER, "src-main",
                                    namespace="synthbank")["created"] is False
    with pytest.raises(SetupConflict):
        register_external_source(store, OWNER, "src-main", namespace="otherbank")
    with pytest.raises(SetupConflict):
        bind_external_channel(store, OWNER, "bind-adapter-main", channel_id="adapter-synthbank",
                              observer=ADAPTER.principal, account_ref="acct-label-ZZ",
                              source_id="src-main")
    # One active binding per channel account reference; one active mapping
    # per source and currency.
    with pytest.raises(SetupConflict):
        bind_external_channel(store, OWNER, "bind-dup", channel_id="adapter-synthbank",
                              observer=ADAPTER.principal, account_ref=ACCOUNT_A,
                              source_id="src-other")
    with pytest.raises(SetupConflict):
        define_external_mapping(store, OWNER, "map-dup", source_id="src-main", currency="USD",
                                currency_exponent=2, asset_code=ASSET,
                                recipient_account_id="wallet-bob", units_num=1, units_den=1)
    for kwargs in ({"recipient_account_id": "wallet-alice-b"},          # other asset
                   {"recipient_account_id": f"issuance:{ASSET}"}):     # contra account
        with pytest.raises(InvalidRequest):
            define_external_mapping(store, OWNER, "map-bad", **{
                "source_id": "src-main", "currency": "GBP", "currency_exponent": 2,
                "asset_code": ASSET, "recipient_account_id": "wallet-bob",
                "units_num": 1, "units_den": 1, **kwargs})
    for bad in ({"units_num": 0}, {"units_den": -1}, {"units_num": 1.0},
                {"currency_exponent": 19}, {"currency": "usd"}):
        with pytest.raises(InvalidRequest):
            define_external_mapping(store, OWNER, "map-bad", **{
                "source_id": "src-main", "currency": "GBP", "currency_exponent": 2,
                "asset_code": ASSET, "recipient_account_id": "wallet-bob",
                "units_num": 1, "units_den": 1, **bad})
    with pytest.raises(NotFound):
        define_external_mapping(store, OWNER, "map-x", source_id="src-none", currency="GBP",
                                currency_exponent=2, asset_code=ASSET,
                                recipient_account_id="wallet-bob", units_num=1, units_den=1)
    assert_verified(store)


# --------------------------------------------------------------------------
# Mapping and approval terms
# --------------------------------------------------------------------------


def test_approval_must_match_the_verified_mapping_exactly(store):
    rid = confirmed_receipt(store)
    before = snapshot(store)
    for kwargs in (
        {"to": "wallet-bob"},                                 # another recipient
        {"to": "treasury"},
        {"asset": ASSET_B, "to": "wallet-alice-b"},           # another asset
        {"mapping": "map-main-eur", "asset": ASSET_B, "to": "wallet-alice-b"},
        {"mapping": "map-other-usd", "to": "treasury"},       # another source's mapping
        {"amount": GROSS * 10**7},                            # the gross, not the net
        {"amount": CREDIT + 1},
        {"amount": CREDIT - 1},
    ):
        with pytest.raises(ApprovalMismatch):
            approve(store, rid, **kwargs)
    with pytest.raises(NotFound):
        approve(store, "xr_" + "0" * 32)
    for bad in ("xr_x", "pi.synthetic.000123", 5):
        with pytest.raises(InvalidRequest):
            approve(store, bad)
    assert snapshot(store) == before

    # No configured mapping for the currency: unsupported, nothing issued.
    rid_gbp = confirmed_receipt(store, native="pi.synthetic.gbp", currency="GBP")
    with pytest.raises(UnsupportedMapping):
        approve(store, rid_gbp)
    # A retired mapping stops new credits; a new mapping (another recipient)
    # takes over only through an explicit approval naming it.
    assert retire_external_mapping(store, OWNER, "map-main-usd") is True
    with pytest.raises(UnsupportedMapping):
        approve(store, rid)
    define_external_mapping(store, OWNER, "map-main-usd-2", source_id="src-main",
                            currency="USD", currency_exponent=2, asset_code=ASSET,
                            recipient_account_id="treasury", units_num=1, units_den=1)
    with pytest.raises(ApprovalMismatch):
        approve(store, rid)
    done = approve(store, rid, mapping="map-main-usd-2", to="treasury")
    assert done["receipt"]["recipient_account_id"] == "treasury"
    assert bal(store, "treasury") == CREDIT and bal(store, "wallet-alice") == 0
    assert_verified(store)


def test_conversion_must_be_exact(store):
    register_external_source(store, OWNER, "src-thirds", namespace="thirdsbank")
    bind_external_channel(store, OWNER, "bind-thirds", channel_id="adapter-thirds",
                          observer=ADAPTER.principal, account_ref="acct-thirds",
                          source_id="src-thirds")
    define_external_mapping(store, OWNER, "map-thirds", source_id="src-thirds", currency="USD",
                            currency_exponent=2, asset_code=ASSET,
                            recipient_account_id="treasury", units_num=1, units_den=3)
    kwargs = {"channel": "adapter-thirds", "account": "acct-thirds", "status": "confirmed"}
    inexact = observe(store, native="pi.synthetic.t1", **kwargs)["receipt"]["receipt_id"]
    with pytest.raises(UnsupportedMapping):
        approve(store, inexact, mapping="map-thirds", to="treasury", amount=1)
    exact = observe(store, native="pi.synthetic.t2", gross=300, fee=0, net=300,
                    **kwargs)["receipt"]["receipt_id"]
    assert approve(store, exact, mapping="map-thirds", to="treasury",
                   amount=10**9)["operation"]["amount"] == 10**9     # $3 / 3 = 1 unit
    assert [o["operation_id"] for o in external_ops(store)] == [
        get_external_receipt(store, OWNER, exact)["operation_id"],
    ]
    assert_verified(store)


@pytest.mark.parametrize("gross,fee,net", [
    (GROSS, FEE, NET - 1),               # arithmetic does not add up
    (GROSS, FEE, NET + 1),
    (100, 200, 0),                       # fee above gross
    (GROSS, GROSS + 1, -1),
    (0, 0, 0),
    (float(GROSS), FEE, NET),
    (GROSS, float(FEE), NET),
    (True, 0, 1),
    (GROSS, FEE, str(NET)),
    (Decimal(GROSS), FEE, NET),
    (2**63, 0, 2**63),                   # beyond the exact integer range
    (None, FEE, NET),
])
def test_inexact_or_inconsistent_amounts_are_refused_unrecorded(store, gross, fee, net):
    before = snapshot(store)
    with pytest.raises(AmountError):
        observe(store, gross=gross, fee=fee, net=net)
    assert snapshot(store) == before


def test_malformed_observations_are_refused_unrecorded(store):
    before = snapshot(store)
    for kwargs in ({"currency": "usd"}, {"currency": "U"}, {"status": "settled"},
                   {"status": "credited"}, {"native": ""}, {"native": " pi.1"},
                   {"native": "x" * 200}, {"account": "acct label"}, {"channel": "bad channel"}):
        with pytest.raises(InvalidRequest):
            observe(store, **kwargs)
    assert snapshot(store) == before


def test_supply_limit_and_overflow_refuse_without_side_effects(store):
    capped = {"channel": "adapter-cappedbank", "account": "acct-label-D4", "status": "confirmed"}
    big = observe(store, native="pi.synthetic.c1", **capped)["receipt"]["receipt_id"]
    before = snapshot(store)
    with pytest.raises(SupplyLimitExceeded):
        approve(store, big, mapping="map-capped-usd", asset=CAPPED, to="capped-wallet")
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, big)["status"] == "confirmed"
    # Exactly up to the limit is fine; one more minor unit is not.
    fits = observe(store, native="pi.synthetic.c2", gross=50, fee=0, net=50,
                   **capped)["receipt"]["receipt_id"]
    approve(store, fits, mapping="map-capped-usd", asset=CAPPED, to="capped-wallet",
            amount=CAPPED_MAX)
    one = observe(store, native="pi.synthetic.c3", gross=1, fee=0, net=1,
                  **capped)["receipt"]["receipt_id"]
    with pytest.raises(SupplyLimitExceeded):
        approve(store, one, mapping="map-capped-usd", asset=CAPPED, to="capped-wallet",
                amount=10**7)

    # The largest external amount is recorded exactly; its conversion would
    # overflow the ledger range and is refused.
    huge = confirmed_receipt(store, native="pi.synthetic.huge", gross=SQLITE_INT_MAX, fee=0,
                             net=SQLITE_INT_MAX)
    assert get_external_receipt(store, OWNER, huge)["gross_minor"] == SQLITE_INT_MAX
    before = snapshot(store)
    with pytest.raises(AmountError):
        approve(store, huge, amount=1)
    assert snapshot(store) == before
    assert_verified(store)


# --------------------------------------------------------------------------
# The ordinary interfaces cannot bypass the external-evidence gate
# --------------------------------------------------------------------------


def test_ordinary_issuance_cannot_use_the_external_reservation(store):
    rid = observe(store)["receipt"]["receipt_id"]
    before = snapshot(store)
    base = {"asset_code": ASSET, "amount": CREDIT, "to_account_id": "wallet-alice",
            "funding_ref": "owner-funding-x"}
    for kwargs in (
        {"category": EXTERNAL_INCOME_CATEGORY},
        {"category": f"{EXTERNAL_INCOME_CATEGORY}.sales"},
        {"funding_ref": funding_ref_for(rid)},
        {"funding_ref": "external:anything"},
        {"refs": {EXTERNAL_REF_RECEIPT: rid}},
        {"refs": {EXTERNAL_REF_MAPPING: "map-main-usd"}},
    ):
        for caller in (OWNER, APPROVER):
            with pytest.raises(NotAuthorized):
                store.issue(caller, "bypass-1", **{**base, **kwargs})
    with pytest.raises(NotAuthorized):
        store.transfer(ALICE, "t-1", from_account_id="wallet-alice", to_account_id="wallet-bob",
                       amount=1, category=EXTERNAL_INCOME_CATEGORY)
    with pytest.raises(NotAuthorized):
        store.hold(ALICE, "h-1", from_account_id="wallet-alice", payee_account_id="treasury",
                   amount=1, refs={EXTERNAL_REF_RECEIPT: rid})

    # Even the internal plan refuses a receipt that is not confirmed, or a
    # funding reference that is not the receipt's own.
    def internal(receipt_id, funding_ref):
        return store._run(APPROVER, *store._issue_plan(
            APPROVER, request_id_for(receipt_id), asset_code=ASSET, amount=CREDIT,
            to_account_id="wallet-alice", funding_ref=funding_ref,
            category=EXTERNAL_INCOME_CATEGORY,
            refs={EXTERNAL_REF_RECEIPT: receipt_id, EXTERNAL_REF_MAPPING: "map-main-usd"},
            external=True,
        ))
    with pytest.raises(LedgerInvariantError):
        internal(rid, funding_ref_for(rid))                  # pending
    with pytest.raises(LedgerInvariantError):
        internal(rid, "external:xr_" + "0" * 32)
    assert snapshot(store) == before

    # Existing authorized owner funding is unchanged.
    funded = store.issue(OWNER, "own-1", asset_code=ASSET, amount=5, to_account_id="wallet-bob",
                         funding_ref="owner-funding-1")
    assert (funded["category"], bal(store, "wallet-bob")) == ("funding", 5)
    assert store.issue(OWNER, "own-1", asset_code=ASSET, amount=5, to_account_id="wallet-bob",
                       funding_ref="owner-funding-1") == funded
    assert external_ops(store) == []
    assert_verified(store)


def unlinked_external_issue(store, caller, rid, *, asset=ASSET, to="wallet-alice",
                            mapping="map-main-usd", amount=CREDIT, payer=None, lines=None,
                            stored_refs=None):
    """Simulate faulty in-process code that posts the plan's exact reserved
    issuance request while skipping the plan's credit gate and receipt link
    (only the database's own guards still apply). `payer` simulates code
    that also pays it from another account than the issuance account;
    `lines` code whose posting does not match the operation row;
    `stored_refs` code that stores other refs than the request's."""
    payer = payer or f"issuance:{asset}"
    posted = [(payer, "debit", amount), (to, "credit", amount)] if lines is None else lines
    op_type, request_id, body, _gated = store._issue_plan(
        caller, request_id_for(rid), asset_code=asset, amount=amount, to_account_id=to,
        funding_ref=funding_ref_for(rid), category=EXTERNAL_INCOME_CATEGORY,
        refs={EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: mapping}, external=True,
    )

    def raw(conn, request_id, digest):
        return store._commit_operation(
            conn, caller=caller, request_id=request_id, digest=digest, op_type=op_type,
            category=body["category"], asset_code=asset, amount=amount,
            payer=payer, payee=to, refs=body["refs"] if stored_refs is None else stored_refs,
            funding_ref=body["funding_ref"],
            lines=posted,
        )

    return store._run(caller, op_type, request_id, body, raw)


def test_verification_flags_a_reserved_issuance_without_its_receipt_link(store):
    rid = confirmed_receipt(store)
    # Simulate code that posts the reserved issuance without linking the
    # receipt (the database lets it through: the receipt is confirmed).
    op = unlinked_external_issue(store, APPROVER, rid)
    assert store.verify()["problems"] == [
        f"operation {op['operation_id']}: uses the external-income reservation "
        f"without a credited receipt",
    ]
    # Another approver cannot issue it a second time...
    with pytest.raises(DuplicateFunding):
        approve(store, rid, APPROVER2)
    # ...and the same approval adopts that one issuance: still exactly one.
    done = approve(store, rid)
    assert done["operation"]["operation_id"] == op["operation_id"]
    assert len(external_ops(store)) == 1 and bal(store, "wallet-alice") == CREDIT
    assert_verified(store)


def internal_credit(store, rid, caller=APPROVER, *, asset=ASSET, to="wallet-alice",
                    mapping="map-main-usd", amount=CREDIT):
    return store._run(caller, *store._issue_plan(
        caller, request_id_for(rid), asset_code=asset, amount=amount, to_account_id=to,
        funding_ref=funding_ref_for(rid), category=EXTERNAL_INCOME_CATEGORY,
        refs={EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: mapping}, external=True,
    ))


def test_the_internal_credit_plan_is_gated_and_links_atomically(store):
    """The issuance plan's external mode is the credit gate itself, not only
    approve_external_issuance: called directly, it still issues exactly the
    mapped credit and links the receipt in the same transaction."""
    rid = confirmed_receipt(store)
    before = snapshot(store)
    for kwargs in (
        {"amount": CREDIT + 1},
        {"amount": 10**18},
        {"to": "wallet-bob"},
        {"to": "treasury"},
        {"mapping": "map-other-usd"},
        {"mapping": "map-other-usd", "to": "treasury"},
        {"mapping": "map-main-eur", "asset": ASSET_B, "to": "wallet-alice-b"},
    ):
        with pytest.raises(LedgerInvariantError):
            internal_credit(store, rid, **kwargs)
    # The mapping reference is required, and nothing else may ride along.
    for refs in ({EXTERNAL_REF_RECEIPT: rid},
                 {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-main-usd", "x": "y"}):
        with pytest.raises(LedgerInvariantError):
            store._issue_plan(APPROVER, request_id_for(rid), asset_code=ASSET, amount=CREDIT,
                              to_account_id="wallet-alice", funding_ref=funding_ref_for(rid),
                              category=EXTERNAL_INCOME_CATEGORY, refs=refs, external=True)
    assert snapshot(store) == before

    op = internal_credit(store, rid)
    receipt = get_external_receipt(store, OWNER, rid)
    assert (receipt["status"], receipt["operation_id"], receipt["credited_amount"],
            receipt["recipient_account_id"]) == ("credited", op["operation_id"], CREDIT,
                                                 "wallet-alice")
    assert [o["operation_id"] for o in external_ops(store)] == [op["operation_id"]]
    replay = approve(store, rid)
    assert (replay["replayed"], replay["operation"]) == (True, op)
    assert_verified(store)


def test_the_internal_credit_plan_enforces_the_approval_authorization(store):
    """Called directly, the plan's external mode needs what an approval
    needs: `external_approve` with `issue`, by no agent principal or actor."""
    rid = confirmed_receipt(store)
    before = snapshot(store)
    for caller in (
        TrustedCaller("synthetic-funder", capabilities=frozenset({CAP_ISSUE})),
        TrustedCaller("synthetic-owner",
                      capabilities=frozenset({CAP_SETUP, CAP_ISSUE, CAP_CORRECT, CAP_SYSTEM})),
        TrustedCaller("agent-alice", capabilities=frozenset({CAP_ISSUE, CAP_EXTERNAL_APPROVE})),
        TrustedCaller("synthetic-approver", actor="agent-alice",
                      capabilities=frozenset({CAP_ISSUE, CAP_EXTERNAL_APPROVE})),
    ):
        with pytest.raises(NotAuthorized):
            internal_credit(store, rid, caller)
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"
    assert internal_credit(store, rid)["amount"] == CREDIT
    assert_verified(store)


ISSUE_ONLY = TrustedCaller("synthetic-funder", capabilities=frozenset({CAP_ISSUE}))


def _external_plan(store, rid, caller, external):
    return store._issue_plan(
        caller, request_id_for(rid), asset_code=ASSET, amount=CREDIT,
        to_account_id="wallet-alice", funding_ref=funding_ref_for(rid),
        category=EXTERNAL_INCOME_CATEGORY,
        refs={EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-main-usd"},
        external=external,
    )


@pytest.mark.parametrize("external", [[], [1], 1, 0, "yes", "", None])
def test_the_internal_credit_plan_requires_a_real_bool(store, external):
    """`external` selects the credit path: anything but True/False is
    refused at planning, so a mutable value cannot flip it after the gates
    were decided (e.g. an empty list filled in before apply)."""
    rid = confirmed_receipt(store)
    before = snapshot(store)
    for caller in (ISSUE_ONLY, APPROVER):
        with pytest.raises(InvalidRequest):
            _external_plan(store, rid, caller, external)
    assert snapshot(store) == before


@pytest.mark.parametrize("caller", [
    ISSUE_ONLY,
    TrustedCaller("agent-alice", capabilities=frozenset({CAP_ISSUE})),
    TrustedCaller("synthetic-funder", actor="agent-alice", capabilities=frozenset({CAP_ISSUE})),
], ids=["issue-only", "agent-principal", "agent-actor"])
def test_a_late_switched_plan_cannot_credit_without_approval_authority(store, caller):
    """Non-boolean external mode validation: plan with an empty list (falsy: no approval
    check), fill it, then apply. Refused at planning; and even a plan
    whose apply runs for an approver-less caller cannot credit or link."""
    rid = confirmed_receipt(store)
    before = snapshot(store)
    flag: list = []
    with pytest.raises(InvalidRequest):
        _external_plan(store, rid, caller, flag)
    # Reserved terms through the ordinary path stay refused for them.
    with pytest.raises((NotAuthorized, LedgerInvariantError)):
        store._run(caller, *_external_plan(store, rid, caller, False))
    with pytest.raises(NotAuthorized):
        store._run(caller, *_external_plan(store, rid, caller, True))
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"


def test_the_plan_enforces_approval_authority_where_it_writes(store, monkeypatch):
    """The capability check is repeated in apply: a plan built for an
    approver cannot be applied for a caller that has lost that authority
    (simulated by revoking `can` after planning)."""
    rid = confirmed_receipt(store)
    op_type, request_id, body, apply = _external_plan(store, rid, APPROVER, True)
    before = snapshot(store)
    monkeypatch.setattr(TrustedCaller, "can",
                        lambda self, cap: cap != CAP_EXTERNAL_APPROVE)
    with pytest.raises(NotAuthorized):
        store._run(APPROVER, op_type, request_id, body, apply)
    monkeypatch.undo()
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"


@pytest.mark.parametrize("external", [True, False])
def test_the_issuance_plan_writes_nothing_outside_a_transaction(store, external):
    """apply() on an autocommit connection, with the correct digest, would
    commit each write on its own; it is refused before any write."""
    from services.balance_service.store import OP_ISSUE, _digest
    rid = confirmed_receipt(store)
    if external:
        _op, request_id, body, apply = _external_plan(store, rid, APPROVER, True)
        caller = APPROVER
    else:
        caller = OWNER
        _op, request_id, body, apply = store._issue_plan(
            caller, "plain-issue", asset_code=ASSET, amount=5, to_account_id="wallet-bob",
            funding_ref="owner-funding-plain")
    digest = _digest(OP_ISSUE, {**body, "actor": caller.acting})
    assert not store.db.in_transaction
    before = snapshot(store)
    with pytest.raises(LedgerInvariantError):
        apply(store.db, request_id, digest)
    # The shared write path of every operation refuses the same way.
    with pytest.raises(LedgerInvariantError):
        store._commit_operation(
            store.db, caller=OWNER, request_id="raw-transfer", digest=digest,
            op_type="transfer", category="transfer", asset_code=ASSET, amount=1,
            payer="treasury", payee="wallet-bob", refs={},
            lines=[("treasury", "debit", 1), ("wallet-bob", "credit", 1)])
    assert not store.db.in_transaction
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"
    assert_verified(store)


def test_extra_receipt_fields_cannot_override_the_operation(store):
    """The stored receipt and its event state exactly the operation row:
    `extra` may only add fields."""
    rid = confirmed_receipt(store)
    _op, request_id, body, _apply = _external_plan(store, rid, APPROVER, True)
    before = snapshot(store)
    for extra in ({"refs": {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-other-usd"}},
                  {"funding_ref": "elsewhere"}, {"amount": 1}, {"event_id": "x"}):
        def raw(conn, request_id, digest, extra=extra):
            return store._commit_operation(
                conn, caller=APPROVER, request_id=request_id, digest=digest, op_type="issue",
                category=body["category"], asset_code=ASSET, amount=CREDIT,
                payer=f"issuance:{ASSET}", payee="wallet-alice", refs=body["refs"],
                funding_ref=body["funding_ref"],
                lines=[(f"issuance:{ASSET}", "debit", CREDIT), ("wallet-alice", "credit", CREDIT)],
                extra=extra,
            )
        with pytest.raises(LedgerInvariantError):
            store._run(APPROVER, "issue", request_id, body, raw)
    assert snapshot(store) == before


@pytest.mark.parametrize("where", ["receipt", "event", "both"])
def test_an_adopted_credit_must_persist_exactly_the_receipts_refs(store, where):
    """Row, refs column and posting all match, but the operation's stored
    receipt or its issuance event names another mapping (simulated damage
    in this disposable database): not adopted, and verification flags a
    link made anyway."""
    rid = confirmed_receipt(store)
    op = unlinked_external_issue(store, APPROVER, rid)
    wrong = {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-other-usd"}
    with transaction(store.db) as conn:
        if where in ("receipt", "both"):
            conn.execute("DROP TRIGGER operations_no_update")
            stored = json.loads(conn.execute(
                "SELECT receipt FROM operations WHERE operation_id = ?",
                (op["operation_id"],)).fetchone()[0])
            conn.execute("UPDATE operations SET receipt = ? WHERE operation_id = ?",
                         (balance_outbox.canonical({**stored, "refs": wrong}),
                          op["operation_id"]))
        if where in ("event", "both"):
            conn.execute("DROP TRIGGER audit_outbox_content_immutable")
            event_id = balance_outbox.event_id_for(op["operation_id"])
            payload = json.loads(conn.execute(
                "SELECT payload FROM audit_outbox WHERE event_id = ?",
                (event_id,)).fetchone()[0])
            conn.execute("UPDATE audit_outbox SET payload = ? WHERE event_id = ?",
                         (balance_outbox.canonical({**payload, "refs": wrong}), event_id))
    before = snapshot(store)
    with pytest.raises(LedgerInvariantError):
        approve(store, rid)
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"
    # Verification flags such a link too (credit gate removed to simulate it).
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER external_receipts_credit_gate")
        link_credit(conn, rid, mapping_id="map-main-usd", asset_code=ASSET,
                    recipient_account_id="wallet-alice", amount=CREDIT,
                    operation_id=op["operation_id"], approved_by="x", now="t")
    assert (f"external receipt {rid}: credit's stored receipt or event does not match "
            f"its operation") in store.verify()["problems"]


def test_agents_cannot_read_external_receipts_whatever_their_capabilities(store):
    rid = confirmed_receipt(store)
    observe(store, account="acct-unknown-9")                           # held
    for caller in (
        TrustedCaller("agent-alice", capabilities=frozenset({CAP_SETUP})),
        TrustedCaller("agent-bob", capabilities=frozenset({CAP_EXTERNAL_APPROVE})),
        TrustedCaller("agent-alice",
                      capabilities=frozenset({CAP_SETUP, CAP_ISSUE, CAP_EXTERNAL_APPROVE})),
        TrustedCaller("synthetic-owner", actor="agent-bob", capabilities=frozenset({CAP_SETUP})),
        TrustedCaller("synthetic-approver", actor="agent-alice",
                      capabilities=frozenset({CAP_EXTERNAL_APPROVE})),
    ):
        with pytest.raises(NotAuthorized):
            get_external_receipt(store, caller, rid)
        with pytest.raises(NotAuthorized):
            list_external_review(store, caller)
    # The owner still reads both.
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"
    review = list_external_review(store, OWNER)
    assert [r["receipt_id"] for r in review["receipts"]] == [rid]
    assert len(review["held"]) == 1


CONFIG_TABLES = ("external_sources", "external_channel_bindings", "external_asset_mappings")


def config_snapshot(store):
    return {t: [tuple(r) for r in store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
            for t in CONFIG_TABLES}


@pytest.mark.parametrize("caller", [
    TrustedCaller("agent-alice", capabilities=frozenset({CAP_SETUP})),
    TrustedCaller("agent-bob", capabilities=frozenset({CAP_SETUP, CAP_ISSUE,
                                                       CAP_EXTERNAL_APPROVE})),
    TrustedCaller("synthetic-owner", actor="agent-alice", capabilities=frozenset({CAP_SETUP})),
], ids=["agent-principal", "agent-principal-all-capabilities", "agent-actor"])
def test_agents_cannot_configure_external_funds_whatever_their_capabilities(store, caller):
    """`setup` alone does not make an agent the owner: it could otherwise
    retire a mapping and point a replacement at its own wallet."""
    rid = confirmed_receipt(store)
    before, config_before = snapshot(store), config_snapshot(store)
    attempts = (
        lambda: register_external_source(store, caller, "src-agent", namespace="agentbank"),
        lambda: register_external_source(store, caller, "src-main", namespace="synthbank"),
        lambda: bind_external_channel(store, caller, "bind-agent", channel_id="adapter-agent",
                                      observer=ADAPTER.principal, account_ref="acct-agent",
                                      source_id="src-main"),
        lambda: retire_external_binding(store, caller, "bind-adapter-main"),
        lambda: retire_external_mapping(store, caller, "map-main-usd"),
        lambda: define_external_mapping(store, caller, "map-agent", source_id="src-main",
                                        currency="GBP", currency_exponent=2, asset_code=ASSET,
                                        recipient_account_id="wallet-alice", units_num=1,
                                        units_den=1),
    )
    for attempt in attempts:
        with pytest.raises(NotAuthorized):
            attempt()
    assert (snapshot(store), config_snapshot(store)) == (before, config_before)
    # The owner's configuration still decides the credit.
    done = approve(store, rid)
    assert (done["receipt"]["mapping_id"], done["receipt"]["recipient_account_id"]) == (
        "map-main-usd", "wallet-alice",
    )
    assert_verified(store)


def _replace(conn, table, row, **changes):
    row = {**row, **changes}
    conn.execute(f"INSERT OR REPLACE INTO {table} ({', '.join(row)}) "
                 f"VALUES ({','.join('?' for _ in row)})", tuple(row.values()))


def test_immutable_external_records_cannot_be_replaced(store):
    """INSERT OR REPLACE deletes a conflicting row without firing delete
    triggers (unless recursive triggers are on): every table refuses it."""
    rid = confirmed_receipt(store)
    approve(store, rid)
    observe(store, account="acct-unknown-9")                           # held

    def first(table, where="1", args=()):
        return dict(store.db.execute(f"SELECT * FROM {table} WHERE {where} LIMIT 1",
                                     args).fetchone())

    source = first("external_sources", "source_id = 'src-main'")
    binding = first("external_channel_bindings", "binding_id = 'bind-adapter-main'")
    mapping = first("external_asset_mappings", "mapping_id = 'map-main-usd'")
    receipt = first("external_receipts", "receipt_id = ?", (rid,))
    obs = first("external_observations", "receipt_id = ?", (rid,))
    held = first("external_held_observations")
    floor = first("external_reservation_floor")
    no_seq = {k: v for k, v in obs.items() if k != "seq"}
    attempts = (
        ("external_sources", source, {"namespace": "otherbank"}),
        ("external_channel_bindings", binding, {"observer": "synthetic-other-adapter"}),
        # A new id that collides only with the active-binding index.
        ("external_channel_bindings", binding, {"binding_id": "bind-replacing",
                                                "observer": "synthetic-other-adapter"}),
        ("external_asset_mappings", mapping, {"recipient_account_id": "wallet-bob"}),
        # A new id that collides only with the active-mapping index.
        ("external_asset_mappings", mapping, {"mapping_id": "map-replacing",
                                              "recipient_account_id": "wallet-bob"}),
        # A credited receipt replaced by a fresh, creditable one.
        ("external_receipts", receipt, {
            "status": "confirmed", "review_required": 0, "mapping_id": None,
            "asset_code": None, "recipient_account_id": None, "credited_amount": None,
            "operation_id": None, "approved_by": None, "credited_at": None,
        }),
        ("external_receipts", receipt, {
            "receipt_id": "xr_" + "7" * 32, "status": "pending", "review_required": 0,
            "mapping_id": None, "asset_code": None, "recipient_account_id": None,
            "credited_amount": None, "operation_id": None, "approved_by": None,
            "credited_at": None,
        }),
        ("external_observations", obs, {"actor": "synthetic-forger"}),
        ("external_observations", no_seq, {"observation_id": "xo_" + "7" * 32}),
        ("external_observations", obs, {"seq": obs["seq"], "observation_id": "xo_" + "8" * 32,
                                        "evidence_digest": "8" * 64}),
        ("external_held_observations", held, {"actor": "synthetic-forger"}),
        ("external_reservation_floor", floor, {"legacy_max_seq": 10**9}),
    )
    tables = ("external_sources", "external_channel_bindings", "external_asset_mappings",
              "external_receipts", "external_observations", "external_held_observations",
              "external_reservation_floor")

    def rows():
        return {t: [tuple(r) for r in store.db.execute(f"SELECT * FROM {t} ORDER BY rowid")]
                for t in tables}

    before = rows()
    for table, row, changes in attempts:
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(store.db) as conn:
                _replace(conn, table, row, **changes)
        assert rows() == before, (table, changes)
    # Plain duplicate inserts still fail as before (no silent change either).
    with pytest.raises(sqlite3.IntegrityError):
        with transaction(store.db) as conn:
            conn.execute("INSERT INTO external_sources (source_id, namespace, created_at, "
                         "created_by) VALUES ('src-main', 'synthbank', 't', 'x')")
    assert rows() == before
    assert_verified(store)


def test_immutable_external_records_cannot_be_replaced_through_their_rowid(store):
    """A table with a TEXT primary key still has an implicit rowid. A REPLACE
    naming an existing row's rowid with otherwise new keys, or an UPDATE OR
    REPLACE moving a row onto another's rowid, would delete that row without
    its delete guard."""
    rid = confirmed_receipt(store)
    approve(store, rid)
    pending = observe(store, native="pi.synthetic.r2")["receipt"]["receipt_id"]
    observe(store, account="acct-unknown-9")                           # held
    tables = ("external_sources", "external_channel_bindings", "external_asset_mappings",
              "external_receipts", "external_observations", "external_held_observations",
              "external_reservation_floor")

    def rows():
        return {t: [tuple(r) for r in store.db.execute(f"SELECT rowid, * FROM {t} ORDER BY rowid")]
                for t in tables}

    def with_rowid(table, where, args=()):
        row = store.db.execute(f"SELECT rowid AS rid_, * FROM {table} WHERE {where}",
                               args).fetchone()
        values = dict(row)
        return values.pop("rid_"), values

    fresh = {"created_at": "t"}
    attempts = []
    for table, where, args, changes in (
        ("external_sources", "source_id = 'src-main'", (), {"source_id": "src-forged"}),
        ("external_channel_bindings", "binding_id = 'bind-adapter-main'", (),
         {"binding_id": "bind-forged", "retired_at": "t"}),
        ("external_asset_mappings", "mapping_id = 'map-main-usd'", (),
         {"mapping_id": "map-forged", "retired_at": "t"}),
        # A credited receipt's rowid taken by a fresh, creditable receipt.
        ("external_receipts", "receipt_id = ?", (rid,), {
            "receipt_id": "xr_" + "7" * 32, "native_ref_digest": "7" * 64, "status": "pending",
            "review_required": 0, "mapping_id": None, "asset_code": None,
            "recipient_account_id": None, "credited_amount": None, "operation_id": None,
            "approved_by": None, "credited_at": None,
        }),
        ("external_observations", "receipt_id = ?", (rid,),
         {"observation_id": "xo_" + "7" * 32, "evidence_digest": "7" * 64}),
        # Held observation identity validation.
        ("external_held_observations", "1", (),
         {"review_id": "xh_" + "7" * 32, "evidence_digest": "7" * 64}),
        ("external_reservation_floor", "1", (), {"legacy_max_seq": 10**9}),
    ):
        rowid, row = with_rowid(table, where, args)
        # Rowid aliases (INTEGER PRIMARY KEY) are set through `rowid` below.
        row.pop("seq", None)
        row.pop("singleton", None)
        attempts.append((table, rowid, {**row, **fresh, **changes}))

    before = rows()
    for table, rowid, row in attempts:
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(store.db) as conn:
                conn.execute(f"INSERT OR REPLACE INTO {table} (rowid, {', '.join(row)}) "
                             f"VALUES (?, {','.join('?' for _ in row)})",
                             (rowid, *row.values()))
        assert rows() == before, table

    # UPDATE OR REPLACE onto another row's rowid (the rows that may change).
    for table, key, mover, victim in (
        ("external_channel_bindings", "binding_id", "bind-adapter-main", "bind-manual-main"),
        ("external_asset_mappings", "mapping_id", "map-main-usd", "map-main-eur"),
        ("external_receipts", "receipt_id", pending, rid),
    ):
        victim_rowid = with_rowid(table, f"{key} = ?", (victim,))[0]
        retire = ", retired_at = 't'" if table != "external_receipts" else ""
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(store.db) as conn:
                conn.execute(f"UPDATE OR REPLACE {table} SET rowid = ?{retire} WHERE {key} = ?",
                             (victim_rowid, mover))
        assert rows() == before, table
    assert_verified(store)
    # Ordinary use is unaffected.
    assert retire_external_binding(store, OWNER, "bind-adapter-other") is True
    assert observe(store, native="pi.synthetic.r2", status="confirmed")["outcome"] == "confirmed"
    assert_verified(store)


@pytest.mark.parametrize("rowid", [-1, 0, -2])
def test_no_external_row_is_stored_below_rowid_1(store, rowid):
    """SQLite accepts an explicit rowid of -1 (or 0, or below). An insert
    that does not set its rowid sees NEW.rowid = -1 before it is assigned,
    so a row stored at -1 would make every later ordinary insert look like a
    replacement of it, blocking ingestion and configuration for good. No
    external table stores a row below rowid 1, through its rowid or its
    INTEGER PRIMARY KEY alias."""
    rid = confirmed_receipt(store)
    observe(store, account="acct-unknown-9")                           # held
    tables = ("external_sources", "external_channel_bindings", "external_asset_mappings",
              "external_receipts", "external_observations", "external_held_observations",
              "external_reservation_floor")

    def rows():
        return {t: [tuple(r) for r in store.db.execute(f"SELECT rowid, * FROM {t} ORDER BY rowid")]
                for t in tables}

    def template(table, where, args=()):
        values = dict(store.db.execute(f"SELECT * FROM {table} WHERE {where}", args).fetchone())
        values.pop("seq", None)                       # the rowid alias, set below
        return values

    attempts = (
        ("external_sources", template("external_sources", "source_id = 'src-main'"),
         {"source_id": "src-forged"}),
        ("external_channel_bindings",
         template("external_channel_bindings", "binding_id = 'bind-adapter-main'"),
         {"binding_id": "bind-forged", "retired_at": "t"}),
        ("external_asset_mappings",
         template("external_asset_mappings", "mapping_id = 'map-main-usd'"),
         {"mapping_id": "map-forged", "retired_at": "t"}),
        ("external_receipts", template("external_receipts", "receipt_id = ?", (rid,)),
         {"receipt_id": "xr_" + "7" * 32, "native_ref_digest": "7" * 64, "status": "pending"}),
        ("external_observations", template("external_observations", "receipt_id = ?", (rid,)),
         {"observation_id": "xo_" + "7" * 32, "evidence_digest": "7" * 64}),
        ("external_held_observations", template("external_held_observations", "1"),
         {"review_id": "xh_" + "7" * 32, "evidence_digest": "7" * 64}),
    )
    before = rows()
    for table, row, changes in attempts:
        row = {**row, **changes}
        for verb in ("INSERT", "INSERT OR REPLACE"):
            with pytest.raises(sqlite3.DatabaseError):
                with transaction(store.db) as conn:
                    conn.execute(f"{verb} INTO {table} (rowid, {', '.join(row)}) "
                                 f"VALUES (?, {','.join('?' for _ in row)})",
                                 (rowid, *row.values()))
            assert rows() == before, (table, verb)

    # Ordinary ingestion and configuration still work, in every table.
    register_external_source(store, OWNER, "src-new", namespace="newbank")
    bind_external_channel(store, OWNER, "bind-new", channel_id="adapter-newbank",
                          observer=ADAPTER.principal, account_ref="acct-new", source_id="src-new")
    define_external_mapping(store, OWNER, "map-new-usd", source_id="src-new", currency="USD",
                            currency_exponent=2, asset_code=ASSET,
                            recipient_account_id="treasury", units_num=1, units_den=1)
    fresh = observe(store, channel="adapter-newbank", account="acct-new",
                    native="pi.synthetic.r5", status="confirmed")
    assert fresh["outcome"] == "registered"
    assert observe(store, account="acct-unknown-10")["outcome"] == "held_unlinked"
    approve(store, fresh["receipt"]["receipt_id"], mapping="map-new-usd", to="treasury")
    approve(store, rid)
    assert (bal(store, "wallet-alice"), bal(store, "treasury")) == (CREDIT, CREDIT)
    assert all(r[0] >= 1 for t in tables
               for r in store.db.execute(f"SELECT rowid FROM {t}"))
    assert_verified(store)


def _as_earlier_version_7_build(store):
    """Give this version 7 database the guards an earlier version 7 build
    created (`IF NOT EXISTS` never replaced them): replacement guards that
    ignore the implicit rowid, no `*_rowid_positive`, no `*_rowid_fixed`.
    Simulated in this disposable database only."""
    with transaction(store.db) as conn:
        for table in GUARDED_TABLES:
            conn.execute(f"DROP TRIGGER IF EXISTS {table}_rowid_positive")
            conn.execute(f"DROP TRIGGER IF EXISTS {table}_rowid_fixed")
            sql = conn.execute("SELECT sql FROM sqlite_master WHERE type = 'trigger' AND name = ?",
                               (f"{table}_no_replace",)).fetchone()[0]
            assert "rowid = NEW.rowid OR " in sql, table
            conn.execute(f"DROP TRIGGER {table}_no_replace")
            conn.execute(sql.replace("rowid = NEW.rowid OR ", ""))


def _guarded_rows(store):
    return {t: [tuple(r) for r in store.db.execute(f"SELECT rowid, * FROM {t} ORDER BY rowid")]
            for t in GUARDED_TABLES}


def _external_triggers(db):
    names = {name for name, _ in EXTERNAL_TRIGGERS}
    return {name: sql for name, sql in db.execute(
        "SELECT name, sql FROM sqlite_master WHERE type = 'trigger'") if name in names}


def test_an_earlier_version_7_database_gets_the_current_guards(tmp_path, db_path, store):
    """Compatibility with databases created before the current guards:
    its guards let a REPLACE that reuses a held observation's rowid (new
    review id and digest) erase that evidence. Opening it installs the
    current guards, which refuse that; a current database is not rewritten."""
    rid = confirmed_receipt(store)
    approve(store, rid)
    observe(store, account="acct-unknown-9")                           # held
    _as_earlier_version_7_build(store)
    held = store.db.execute("SELECT rowid AS rid_, * FROM external_held_observations").fetchone()
    original = {k: held[k] for k in held.keys() if k != "rid_"}
    forged = {**original, "review_id": "xh_" + "7" * 32, "evidence_digest": "7" * 64}

    def replace(conn):
        conn.execute(f"INSERT OR REPLACE INTO external_held_observations (rowid, "
                     f"{', '.join(forged)}) VALUES (?, {','.join('?' for _ in forged)})",
                     (held["rid_"], *forged.values()))

    # The defect under those guards (recursive triggers off, the default).
    assert store.db.execute("PRAGMA recursive_triggers").fetchone()[0] == 0
    with pytest.raises(RuntimeError):
        with transaction(store.db) as conn:
            replace(conn)
            assert conn.execute("SELECT COUNT(*) FROM external_held_observations "
                                "WHERE review_id = ?", (original["review_id"],)).fetchone()[0] == 0
            raise RuntimeError("undo the demonstration")
    store.close()

    fresh = BalanceStore(tmp_path / "fresh.db")
    try:
        expected = _external_triggers(fresh.db)
    finally:
        fresh.close()
    assert set(expected) == {name for name, _ in EXTERNAL_TRIGGERS}

    reopened = BalanceStore(db_path)
    try:
        assert _external_triggers(reopened.db) == expected
        before = _guarded_rows(reopened)
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(reopened.db) as conn:
                replace(conn)
        assert _guarded_rows(reopened) == before
        assert_verified(reopened)
        schema_version = reopened.db.execute("PRAGMA schema_version").fetchone()[0]
    finally:
        reopened.close()

    # Opening a database whose guards are current writes no schema change.
    again = BalanceStore(db_path)
    try:
        assert again.db.execute("PRAGMA schema_version").fetchone()[0] == schema_version
        assert _external_triggers(again.db) == expected
        assert observe(again, native="pi.synthetic.r7")["outcome"] == "registered"
        assert_verified(again)
    finally:
        again.close()


@pytest.mark.parametrize("table", ["external_sources", "external_held_observations"])
def test_an_earlier_version_7_database_storing_a_row_below_rowid_1_is_refused(db_path, store,
                                                                              table):
    """An earlier version 7 build let a row be stored at rowid -1. Under the
    current guards it would make every ordinary insert into its table look
    like a replacement of it; the immutable row cannot be moved or removed
    on open. Opening for writing is refused and changes nothing;
    verification (read-only) names the table."""
    observe(store, account="acct-unknown-9")                           # held
    _as_earlier_version_7_build(store)
    template = dict(store.db.execute(f"SELECT * FROM {table} LIMIT 1").fetchone())
    row = {**template, **{
        "external_sources": {"source_id": "src-sentinel"},
        "external_held_observations": {"review_id": "xh_" + "7" * 32,
                                       "evidence_digest": "7" * 64},
    }[table]}
    # Accepted by the earlier guards.
    with transaction(store.db) as conn:
        conn.execute(f"INSERT INTO {table} (rowid, {', '.join(row)}) "
                     f"VALUES (-1, {','.join('?' for _ in row)})", tuple(row.values()))
    store.close()

    with pytest.raises(SchemaError):
        BalanceStore(db_path)
    reader = BalanceStore.open_read_only(db_path)
    try:
        assert reader.db.execute(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'trigger' "
            "AND name GLOB '*_rowid_positive'").fetchone()[0] == 0     # nothing written
        assert reader.db.execute(
            f"SELECT COUNT(*) FROM {table} WHERE rowid = -1").fetchone()[0] == 1
        assert f"{table}: a row is stored below rowid 1" in reader.verify()["problems"]
    finally:
        reader.close()


def test_an_external_credit_must_issue_new_supply_not_move_funds(store):
    rid = confirmed_receipt(store)
    store.issue(OWNER, "fund-bob", asset_code=ASSET, amount=CREDIT, to_account_id="wallet-bob",
                funding_ref="owner-funding-bob")
    # Faulty code posts the receipt's exact reserved request, but pays it
    # from an ordinary wallet instead of the asset's issuance account.
    op = unlinked_external_issue(store, APPROVER, rid, payer="wallet-bob")
    before = snapshot(store)
    # The approval (same approver, so the request replays) does not adopt it.
    with pytest.raises(LedgerInvariantError):
        approve(store, rid)
    assert snapshot(store) == before
    # Nor does the database's credit gate let anything link it.
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(store.db) as conn:
            link_credit(conn, rid, mapping_id="map-main-usd", asset_code=ASSET,
                        recipient_account_id="wallet-alice", amount=CREDIT,
                        operation_id=op["operation_id"], approved_by="x", now="t")
    assert snapshot(store) == before
    assert store.verify()["problems"] == [
        f"operation {op['operation_id']}: uses the external-income reservation "
        f"without a credited receipt",
    ]
    # Verification also flags the link if that guard is gone (simulated
    # damage in this disposable database only).
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER external_receipts_credit_gate")
        link_credit(conn, rid, mapping_id="map-main-usd", asset_code=ASSET,
                    recipient_account_id="wallet-alice", amount=CREDIT,
                    operation_id=op["operation_id"], approved_by="x", now="t")
    assert store.verify()["problems"] == [
        f"external receipt {rid}: credit does not match its ledger operation",
    ]


@pytest.mark.parametrize("name", ["missing", "misdirected", "split"])
def test_an_adopted_credit_must_post_exactly_to_the_mapped_recipient(store, name):
    """The operation row of a replayed request can match while its posting
    does not: adoption checks the posting's exact lines, not only the row."""
    rid = confirmed_receipt(store)
    issuance = f"issuance:{ASSET}"
    lines = {
        "missing": [],
        "misdirected": [(issuance, "debit", CREDIT), ("wallet-bob", "credit", CREDIT)],
        "split": [(issuance, "debit", CREDIT), ("wallet-alice", "credit", CREDIT - 1),
                  ("wallet-bob", "credit", 1)],
    }[name]
    # Faulty code: the row names wallet-alice and the issuance account, the
    # posting does not credit wallet-alice exactly.
    op = unlinked_external_issue(store, APPROVER, rid, lines=lines)
    assert (op["payer_account_id"], op["payee_account_id"], op["amount"]) == (
        issuance, "wallet-alice", CREDIT,
    )
    before = snapshot(store)
    # The same approver's request replays to it; it is not adopted.
    with pytest.raises(LedgerInvariantError):
        approve(store, rid)
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"
    problems = store.verify()["problems"]
    assert f"operation {op['operation_id']}: posting does not match" in problems
    assert (f"operation {op['operation_id']}: uses the external-income reservation "
            f"without a credited receipt") in problems


@pytest.mark.parametrize("name", ["other-mapping", "other-receipt", "extra-ref", "no-refs"])
def test_an_adopted_credit_must_store_exactly_the_receipts_refs(store, name):
    """The replayed request matches, its row and posting match, but the refs
    it stored do not name exactly this receipt and mapping: adoption uses
    the same check as verification, so it is not linked."""
    rid = confirmed_receipt(store)
    other = observe(store, native="pi.synthetic.r2")["receipt"]["receipt_id"]
    stored = {
        "other-mapping": {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-other-usd"},
        "other-receipt": {EXTERNAL_REF_RECEIPT: other, EXTERNAL_REF_MAPPING: "map-main-usd"},
        "extra-ref": {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-main-usd",
                      "note": "x"},
        "no-refs": {},
    }[name]
    op = unlinked_external_issue(store, APPROVER, rid, stored_refs=stored)
    assert json.loads(store.db.execute(
        "SELECT refs FROM operations WHERE operation_id = ?", (op["operation_id"],)
    ).fetchone()[0]) == stored
    before = snapshot(store)
    with pytest.raises(LedgerInvariantError):
        approve(store, rid)
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"
    # Verification flags such a link too (simulating code that links it;
    # the database's credit gate does not read refs).
    with transaction(store.db) as conn:
        link_credit(conn, rid, mapping_id="map-main-usd", asset_code=ASSET,
                    recipient_account_id="wallet-alice", amount=CREDIT,
                    operation_id=op["operation_id"], approved_by="x", now="t")
    assert store.verify()["problems"] == [
        f"external receipt {rid}: credit does not match its ledger operation",
    ]


def _issue_without_posting(store, caller, request_id, *, category, funding_ref, refs):
    """Faulty code: an issuance row of CREDIT to wallet-alice with no posting."""
    def raw(conn, request_id, digest):
        return store._commit_operation(
            conn, caller=caller, request_id=request_id, digest=digest, op_type="issue",
            category=category, asset_code=ASSET, amount=CREDIT, payer=f"issuance:{ASSET}",
            payee="wallet-alice", refs=refs, funding_ref=funding_ref, lines=[],
        )
    return raw


def _claim_posting(store, operation_id, posting_id):
    # Damage simulated by dropping a guard in this disposable database only.
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER IF EXISTS operations_no_update")
        conn.execute("UPDATE operations SET posting_id = ? WHERE operation_id = ?",
                     (posting_id, operation_id))


def test_two_operations_cannot_claim_one_posting(store):
    """operations.posting_id is not unique. Two issuances with identical
    amounts and counterparties referencing ONE posting must not pass as two
    credits (or as two ordinary issuances)."""
    first = confirmed_receipt(store)
    credited = approve(store, first)["operation"]
    shared = credited["posting_id"]
    second = confirmed_receipt(store, native="pi.synthetic.r2")

    # Faulty code: the second receipt's exact reserved request, without a
    # posting of its own, then pointed at the first credit's posting.
    op_type, request_id, body, _gated = store._issue_plan(
        APPROVER, request_id_for(second), asset_code=ASSET, amount=CREDIT,
        to_account_id="wallet-alice", funding_ref=funding_ref_for(second),
        category=EXTERNAL_INCOME_CATEGORY,
        refs={EXTERNAL_REF_RECEIPT: second, EXTERNAL_REF_MAPPING: "map-main-usd"},
        external=True,
    )
    op = store._run(APPROVER, op_type, request_id, body, _issue_without_posting(
        store, APPROVER, request_id, category=EXTERNAL_INCOME_CATEGORY,
        funding_ref=funding_ref_for(second), refs=body["refs"]))
    _claim_posting(store, op["operation_id"], shared)

    before = snapshot(store)
    with pytest.raises(LedgerInvariantError):
        approve(store, second)                 # replays to it; not adopted
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, second)["status"] == "confirmed"
    problems = store.verify()["problems"]
    assert f"operation {op['operation_id']}: posting does not match" in problems
    assert f"operation {credited['operation_id']}: posting does not match" not in problems

    # Linked anyway (the database's credit gate reads only the row): the
    # external credit verification flags it on its own.
    with transaction(store.db) as conn:
        link_credit(conn, second, mapping_id="map-main-usd", asset_code=ASSET,
                    recipient_account_id="wallet-alice", amount=CREDIT,
                    operation_id=op["operation_id"], approved_by="x", now="t")
    problems = store.verify()["problems"]
    assert (f"external receipt {second}: credit's posting does not issue it to the recipient"
            in problems)
    assert not [p for p in problems if p.startswith(f"external receipt {first}")]

    # The same invariant for an ordinary issuance (the ledger's own check).
    ordinary = store._run(OWNER, "issue", "dup-posting", {"x": 1}, _issue_without_posting(
        store, OWNER, "dup-posting", category="funding", funding_ref="owner-dup", refs={}))
    _claim_posting(store, ordinary["operation_id"], shared)
    assert (f"operation {ordinary['operation_id']}: posting does not match"
            in store.verify()["problems"])


@pytest.mark.parametrize("name", [
    "receipt-ref", "mapping-ref", "extra-ref", "amount", "recipient", "funding-ref", "category",
])
def test_an_issuance_plan_changed_after_planning_is_refused(store, name):
    """The plan's gates are decided on the values it was built with. A plan
    whose returned body is changed before it is applied writes nothing: the
    ledger row and event could otherwise disagree with the receipt link."""
    rid = confirmed_receipt(store)
    other = confirmed_receipt(store, native="pi.synthetic.r2")
    plan = store._issue_plan(
        APPROVER, request_id_for(rid), asset_code=ASSET, amount=CREDIT,
        to_account_id="wallet-alice", funding_ref=funding_ref_for(rid),
        category=EXTERNAL_INCOME_CATEGORY,
        refs={EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-main-usd"}, external=True,
    )
    body = plan[2]
    {
        "receipt-ref": lambda: body["refs"].__setitem__(EXTERNAL_REF_RECEIPT, other),
        "mapping-ref": lambda: body["refs"].__setitem__(EXTERNAL_REF_MAPPING, "map-other-usd"),
        "extra-ref": lambda: body["refs"].__setitem__("note", "x"),
        "amount": lambda: body.__setitem__("amount", CREDIT - 1),
        "recipient": lambda: body.__setitem__("to", "wallet-bob"),
        "funding-ref": lambda: body.__setitem__("funding_ref", funding_ref_for(other)),
        "category": lambda: body.__setitem__("category", "funding"),
    }[name]()
    before = snapshot(store)
    with pytest.raises(LedgerInvariantError):
        store._run(APPROVER, *plan)
    assert snapshot(store) == before
    for receipt_id in (rid, other):
        assert get_external_receipt(store, OWNER, receipt_id)["status"] == "confirmed"

    # An ordinary issuance plan is held to the same rule.
    ordinary = store._issue_plan(OWNER, "own-plan", asset_code=ASSET, amount=5,
                                 to_account_id="wallet-bob", funding_ref="owner-plan",
                                 refs={"order": "o-1"})
    ordinary[2]["refs"]["order"] = "o-2"
    with pytest.raises(LedgerInvariantError):
        store._run(OWNER, *ordinary)
    assert snapshot(store) == before

    # The caller's own refs object is copied: changing it afterwards changes
    # nothing, and the unchanged plan credits exactly what was checked.
    refs = {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-main-usd"}
    plan = store._issue_plan(
        APPROVER, request_id_for(rid), asset_code=ASSET, amount=CREDIT,
        to_account_id="wallet-alice", funding_ref=funding_ref_for(rid),
        category=EXTERNAL_INCOME_CATEGORY, refs=refs, external=True,
    )
    refs[EXTERNAL_REF_RECEIPT] = other
    op = store._run(APPROVER, *plan)
    assert op["refs"] == {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-main-usd"}
    assert get_external_receipt(store, OWNER, rid)["operation_id"] == op["operation_id"]
    assert get_external_receipt(store, OWNER, other)["status"] == "confirmed"
    assert_verified(store)


def _finish_historical_fixture(store):
    """Model an already current ledger with pre-reservation operations."""
    from common.dbutil import utc_now
    from services.balance_service.external_schema import EXTERNAL_SCHEMA_STATEMENTS, record_reservation_floor

    with transaction(store.db) as conn:
        for statement in EXTERNAL_SCHEMA_STATEMENTS:
            conn.execute(statement)
        record_reservation_floor(conn, utc_now())


def test_a_historic_issuance_sharing_the_funding_reference_blocks_adoption(tmp_path,
                                                                           monkeypatch):
    """Version 6 allowed one funding reference per asset. If two historic
    issuances share a receipt's funding reference in different assets, the
    approval must not adopt either: the receipt would otherwise fund two."""
    from services.balance_service import store as store_module

    path = tmp_path / "balance.db"
    store = BalanceStore(path)
    setup_ledger(store)
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER operations_external_credit_gate")
        conn.execute("DROP TRIGGER operations_seq_above_floor")
        conn.execute("DROP TABLE external_reservation_floor")
    rid = receipt_id_for(native_ref_digest("synthbank", native_ref_fingerprint(NATIVE)))
    # Version 6 code did not refuse these names.
    monkeypatch.setattr(store_module, "_refuse_external_reservation", lambda **kwargs: None)
    # Exactly the request the approval later makes (so it replays)...
    adoptable = store.issue(APPROVER, request_id_for(rid), asset_code=ASSET, amount=CREDIT,
                            to_account_id="wallet-alice", funding_ref=funding_ref_for(rid),
                            category=EXTERNAL_INCOME_CATEGORY,
                            refs={EXTERNAL_REF_RECEIPT: rid,
                                  EXTERNAL_REF_MAPPING: "map-main-usd"})
    # ...and another issuance under the same funding reference, other asset.
    store.issue(OWNER, "legacy-b", asset_code=ASSET_B, amount=CREDIT,
                to_account_id="wallet-alice-b", funding_ref=funding_ref_for(rid))
    monkeypatch.undo()
    _finish_historical_fixture(store)
    store.close()

    upgraded = BalanceStore(path)
    try:
        assert upgraded.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
        setup_external(upgraded)
        assert_verified(upgraded)            # both predate the reservation
        assert confirmed_receipt(upgraded) == rid
        before = snapshot(upgraded)
        with pytest.raises(DuplicateFunding):
            approve(upgraded, rid)
        assert snapshot(upgraded) == before
        assert get_external_receipt(upgraded, OWNER, rid)["status"] == "confirmed"
        assert_verified(upgraded)
        # Verification flags such a link too (simulating code that links it).
        with transaction(upgraded.db) as conn:
            link_credit(conn, rid, mapping_id="map-main-usd", asset_code=ASSET,
                        recipient_account_id="wallet-alice", amount=CREDIT,
                        operation_id=adoptable["operation_id"], approved_by="x", now="t")
        assert upgraded.verify()["problems"] == [
            f"external receipt {rid}: credit's funding reference was used by more than one "
            f"issuance",
        ]
    finally:
        upgraded.close()


def test_a_receipt_funds_at_most_one_issuance_in_any_asset(store):
    rid = confirmed_receipt(store)
    stray = unlinked_external_issue(store, OWNER, rid)          # in ASSET, not linked
    # The owner re-maps the source's USD to another asset.
    assert retire_external_mapping(store, OWNER, "map-main-usd") is True
    define_external_mapping(store, OWNER, "map-main-usd-b", source_id="src-main",
                            currency="USD", currency_exponent=2, asset_code=ASSET_B,
                            recipient_account_id="wallet-alice-b", units_num=1, units_den=1)
    before = snapshot(store)
    with pytest.raises(DuplicateFunding):
        approve(store, rid, mapping="map-main-usd-b", asset=ASSET_B, to="wallet-alice-b")
    # Code that skips every Python check is refused by the database itself.
    with pytest.raises(sqlite3.DatabaseError):
        unlinked_external_issue(store, APPROVER2, rid, asset=ASSET_B, to="wallet-alice-b",
                                mapping="map-main-usd-b")
    assert snapshot(store) == before
    assert bal(store, "wallet-alice-b") == 0
    assert [o["operation_id"] for o in external_ops(store)] == [stray["operation_id"]]
    assert store.verify()["problems"] == [
        f"operation {stray['operation_id']}: uses the external-income reservation "
        f"without a credited receipt",
    ]


def test_approval_needs_the_evidence_not_only_the_stored_status(store):
    """No agent-facing or RPC path can set a receipt's status. This guards
    against in-process code or a damaged database: a status the triggers
    allow but the receipt's own observation history does not give."""
    pending = observe(store)["receipt"]["receipt_id"]
    with transaction(store.db) as conn:
        conn.execute("UPDATE external_receipts SET status = 'confirmed' WHERE receipt_id = ?",
                     (pending,))
    assert get_external_receipt(store, OWNER, pending)["status"] == "confirmed"
    before = snapshot(store)
    for caller in (APPROVER, APPROVER2):
        with pytest.raises(LedgerInvariantError):
            approve(store, pending, caller)
    with pytest.raises(LedgerInvariantError):
        internal_credit(store, pending)
    with pytest.raises(sqlite3.DatabaseError):
        # Not a defence against a party writing the database freely: only
        # the credit link stays guarded (by the credit gate trigger).
        with transaction(store.db) as conn:
            conn.execute(
                "UPDATE external_receipts SET status = 'credited', mapping_id = 'map-main-usd', "
                "asset_code = ?, recipient_account_id = 'wallet-alice', credited_amount = ?, "
                "operation_id = 'op_none', approved_by = 'x', credited_at = 't' "
                "WHERE receipt_id = ?", (ASSET, CREDIT, pending))
    assert snapshot(store) == before
    assert external_ops(store) == [] and bal(store, "wallet-alice") == 0


def test_the_full_native_digest_is_verified_not_only_the_receipt_id(store):
    rid = confirmed_receipt(store)
    stored = store.db.execute(
        "SELECT native_ref_digest FROM external_receipts WHERE receipt_id = ?", (rid,)
    ).fetchone()[0]
    # Same first 32 hex digits (so the same receipt id), different digest.
    forged = stored[:32] + ("0" if stored[32] != "0" else "1") + stored[33:]
    # Damage simulated by dropping a guard in this disposable database only.
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER external_receipts_facts_immutable")
        conn.execute("UPDATE external_receipts SET native_ref_digest = ? WHERE receipt_id = ?",
                     (forged, rid))
    oids = [r[0] for r in store.db.execute(
        "SELECT observation_id FROM external_observations WHERE receipt_id = ? ORDER BY seq",
        (rid,))]
    assert len(oids) == 2
    assert store.verify()["problems"] == [
        f"external receipt {rid}: observation {oid} is not of the receipt's native transaction"
        for oid in oids
    ]
    before = snapshot(store)
    with pytest.raises(LedgerInvariantError):
        approve(store, rid)
    assert snapshot(store) == before and external_ops(store) == []


# --------------------------------------------------------------------------
# Duplicates, conflicts, channels
# --------------------------------------------------------------------------


def test_identical_evidence_and_approval_replay_the_original(store):
    first = observe(store)
    before = snapshot(store)
    again = observe(store)
    assert again["replayed"] is True
    assert (again["observation_id"], again["outcome"]) == (first["observation_id"], "registered")
    assert snapshot(store) == before

    rid = first["receipt"]["receipt_id"]
    manual(store)
    done = approve(store, rid)
    before = snapshot(store)
    for caller in (APPROVER, APPROVER2):
        replay = approve(store, rid, caller)
        assert replay["replayed"] is True
        assert replay["operation"] == done["operation"]
        assert replay["receipt"] == done["receipt"]
    # The original observation, replayed after the credit, reports the
    # original outcome and the current durable status.
    late = observe(store)
    assert (late["replayed"], late["outcome"], late["receipt"]["status"]) == (
        True, "registered", "credited",
    )
    assert snapshot(store) == before
    # Different terms for a credited receipt are refused, not re-issued.
    with pytest.raises(IdempotencyConflict):
        approve(store, rid, to="treasury")
    with pytest.raises(IdempotencyConflict):
        approve(store, rid, amount=CREDIT - 1)
    assert snapshot(store) == before
    assert_verified(store)


CONFLICTS = {
    "amount": {"gross": GROSS + 100, "net": NET + 100},
    "fee": {"fee": FEE + 100, "net": NET - 100},
    # The same transaction reported in another currency (mapped to another
    # asset): cross-asset replay.
    "currency": {"currency": "EUR"},
    # The same transaction reported on another account of the same provider:
    # cross-account replay.
    "account": {"account": "acct-label-B2"},
}


@pytest.mark.parametrize("name", sorted(CONFLICTS))
@pytest.mark.parametrize("stage", ["pending", "confirmed"])
def test_conflicting_evidence_is_held_never_overwritten_or_credited(store, name, stage):
    first = observe(store)
    rid = first["receipt"]["receipt_id"]
    if stage == "confirmed":
        manual(store)
    original = get_external_receipt(store, OWNER, rid)

    clash = observe(store, status="confirmed", **CONFLICTS[name])
    assert clash["receipt"]["receipt_id"] == rid
    assert (clash["outcome"], clash["status_before"], clash["status_after"]) == (
        "conflict", stage, "unresolved",
    )
    now = get_external_receipt(store, OWNER, rid)
    assert (now["status"], now["review_required"]) == ("unresolved", True)
    # The receipt's facts are those of its first observation, unchanged.
    for key in ("source_id", "currency", "gross_minor", "fee_minor", "net_minor"):
        assert now[key] == original[key]
    for kwargs in ({}, {"mapping": "map-main-eur", "asset": ASSET_B, "to": "wallet-alice-b"},
                   {"mapping": "map-other-usd", "to": "treasury"}):
        with pytest.raises(ReceiptNotCreditable):
            approve(store, rid, **kwargs)
    # Consistent evidence afterwards does not clear the review.
    assert manual(store)["receipt"]["status"] == "unresolved"
    assert external_ops(store) == [] and count(store, "external_receipts") == 1
    assert_verified(store)


def test_same_transaction_from_two_channels_is_credited_once(store):
    # Adapter sees it pending; the owner enters it manually as settled.
    via_adapter = observe(store, status="pending")
    via_manual = manual(store, status="confirmed")
    rid = via_adapter["receipt"]["receipt_id"]
    assert via_manual["receipt"]["receipt_id"] == rid
    assert via_adapter["observation_id"] != via_manual["observation_id"]
    approve(store, rid)

    # The adapter later confirms it too; the manual pending entry is stale.
    assert observe(store, status="confirmed")["outcome"] == "corroborated"
    assert manual(store, status="pending")["outcome"] == "stale"
    # Approvals from either channel's perspective, by either approver.
    for caller in (APPROVER, APPROVER2):
        assert approve(store, rid, caller)["replayed"] is True

    assert len(external_ops(store)) == 1
    assert bal(store, "wallet-alice") == CREDIT
    assert count(store, "external_receipts") == 1
    assert count(store, "external_observations", "receipt_id = ?", (rid,)) == 4
    assert_verified(store)


def test_unrelated_identifiers_are_not_deduplicated(store):
    """Same native reference under a provider namespace with no verified
    mapping to the first: a different canonical transaction. And a different
    native reference on the same account is a different transaction."""
    rid = confirmed_receipt(store)
    other = observe(store, channel="adapter-otherbank", account="acct-label-C3",
                    status="confirmed")
    assert other["outcome"] == "registered" and other["receipt"]["receipt_id"] != rid
    renamed = observe(store, native=NATIVE + "-copy", status="confirmed")
    assert renamed["outcome"] == "registered"
    assert len({rid, other["receipt"]["receipt_id"], renamed["receipt"]["receipt_id"]}) == 3
    assert_verified(store)


def test_replays_never_reach_past_a_retired_or_changed_binding(store):
    first = observe(store, status="confirmed")
    rid = first["receipt"]["receipt_id"]
    assert observe(store, status="confirmed")["replayed"] is True

    # Revoked: the binding is retired. The same evidence is held, and the
    # receipt is not reported back through the retired binding.
    assert retire_external_binding(store, OWNER, "bind-adapter-main") is True
    revoked = observe(store, status="confirmed")
    assert (revoked["outcome"], revoked["receipt"], revoked["replayed"]) == (
        "held_unlinked", None, False,
    )

    # Changed observer: the old observer is refused outright, not replayed.
    adapter2 = TrustedCaller("synthetic-adapter-2", capabilities=frozenset({CAP_EXTERNAL_OBSERVE}))
    bind_external_channel(store, OWNER, "bind-adapter-main-2", channel_id="adapter-synthbank",
                          observer=adapter2.principal, account_ref=ACCOUNT_A,
                          source_id="src-main")
    before = snapshot(store)
    with pytest.raises(NotAuthorized):
        observe(store, status="confirmed")
    assert snapshot(store) == before
    new = observe(store, adapter2, status="confirmed")
    assert (new["replayed"], new["outcome"], new["receipt"]["receipt_id"]) == (
        False, "corroborated", rid,
    )

    # Changed source: the account is re-bound to a source of another
    # namespace. Identical evidence is not a replay of the old record, nor
    # a new receipt: it is the same movement, linked to its first receipt
    # under another source, so a conflict held for review.
    assert retire_external_binding(store, OWNER, "bind-adapter-main-2") is True
    bind_external_channel(store, OWNER, "bind-adapter-moved", channel_id="adapter-synthbank",
                          observer=ADAPTER.principal, account_ref=ACCOUNT_A,
                          source_id="src-elsewhere")
    moved = observe(store, status="confirmed")
    assert (moved["replayed"], moved["outcome"]) == (False, "conflict")
    assert moved["receipt"]["receipt_id"] == rid
    assert (moved["receipt"]["status"], moved["receipt"]["review_required"]) == (
        "unresolved", True,
    )
    assert observe(store, status="confirmed")["replayed"] is True
    assert count(store, "external_observations", "receipt_id = ?", (rid,)) == 3
    assert count(store, "external_receipts") == 1
    assert_verified(store)


def test_a_rebinding_never_turns_a_delayed_report_into_a_second_credit(store):
    credited = confirmed_receipt(store)
    approve(store, credited)
    waiting = confirmed_receipt(store, native="pi.synthetic.r2")
    ops_before = external_ops(store)

    # The account is re-bound to a source of another namespace; the adapter's
    # delayed reports of both movements arrive afterwards.
    assert retire_external_binding(store, OWNER, "bind-adapter-main") is True
    bind_external_channel(store, OWNER, "bind-adapter-moved", channel_id="adapter-synthbank",
                          observer=ADAPTER.principal, account_ref=ACCOUNT_A,
                          source_id="src-elsewhere")
    for status in ("pending", "confirmed"):
        late = observe(store, status=status)
        assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", credited)
        assert (late["receipt"]["status"], late["receipt"]["review_required"]) == (
            "credited", True,
        )
        late = observe(store, native="pi.synthetic.r2", status=status)
        assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", waiting)
        assert (late["receipt"]["status"], late["receipt"]["review_required"]) == (
            "unresolved", True,
        )
    assert count(store, "external_receipts") == 2

    # Neither movement can be credited a second time, under either namespace.
    for native in (NATIVE, "pi.synthetic.r2"):
        moved_id = receipt_id_for(native_ref_digest("otherbank", native_ref_fingerprint(native)))
        for caller in (APPROVER, APPROVER2):
            with pytest.raises(NotFound):
                approve(store, moved_id, caller, mapping="map-elsewhere-usd", to="treasury")
    for caller in (APPROVER, APPROVER2):
        assert approve(store, credited, caller)["replayed"] is True
        with pytest.raises(ReceiptNotCreditable):
            approve(store, waiting, caller)
    assert external_ops(store) == ops_before
    assert (bal(store, "wallet-alice"), bal(store, "treasury")) == (CREDIT, 0)
    assert_verified(store)

    # A new movement through the re-bound account is the new source's receipt.
    fresh = observe(store, native="pi.synthetic.r3", status="confirmed")
    assert fresh["outcome"] == "registered"
    assert fresh["receipt"]["receipt_id"] == receipt_id_for(
        native_ref_digest("otherbank", native_ref_fingerprint("pi.synthetic.r3")))
    approve(store, fresh["receipt"]["receipt_id"], mapping="map-elsewhere-usd", to="treasury")
    assert bal(store, "treasury") == CREDIT
    assert_verified(store)


def _rebind_adapter_elsewhere(store):
    """The adapter's view of ACCOUNT_A, bound to a source of `synthbank`, is
    re-bound to a source of `otherbank`: the two namespaces are now linked."""
    assert retire_external_binding(store, OWNER, "bind-adapter-main") is True
    bind_external_channel(store, OWNER, "bind-adapter-moved", channel_id="adapter-synthbank",
                          observer=ADAPTER.principal, account_ref=ACCOUNT_A,
                          source_id="src-elsewhere")


def _moved_id(native):
    return receipt_id_for(native_ref_digest("otherbank", native_ref_fingerprint(native)))


@pytest.mark.parametrize("status", ["pending", "confirmed", "failed"])
@pytest.mark.parametrize("credited", [True, False], ids=["credited", "confirmed"])
def test_a_delayed_first_report_after_rebinding_is_never_a_second_receipt(store, status,
                                                                          credited):
    """Only the MANUAL channel recorded the movement before the adapter's
    account was re-bound to another namespace; the adapter's first ever
    report of it arrives afterwards. It is linked to the existing receipt
    (a conflict for review), never registered as a second creditable one."""
    rid = manual(store, status="confirmed")["receipt"]["receipt_id"]
    if credited:
        approve(store, rid)
    ops_before = external_ops(store)
    _rebind_adapter_elsewhere(store)

    late = observe(store, status=status)
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", rid)
    assert (late["receipt"]["status"], late["receipt"]["review_required"]) == (
        "credited" if credited else "unresolved", True,
    )
    assert observe(store, status=status)["replayed"] is True
    assert count(store, "external_receipts") == 1
    for caller in (APPROVER, APPROVER2):
        with pytest.raises(NotFound):
            approve(store, _moved_id(NATIVE), caller, mapping="map-elsewhere-usd", to="treasury")
        if credited:
            assert approve(store, rid, caller)["replayed"] is True
        else:
            with pytest.raises(ReceiptNotCreditable):
                approve(store, rid, caller)
    assert external_ops(store) == ops_before
    assert bal(store, "treasury") == 0
    assert_verified(store)


@pytest.mark.parametrize("credited", [True, False], ids=["credited", "confirmed"])
def test_a_report_through_a_linked_namespace_is_never_a_second_receipt(store, credited):
    """The reverse order: after the re-binding the adapter registers a
    movement under the new namespace first; the manual channel (never
    re-bound) then reports the same native reference under the old one.
    The namespaces are linked, so it is the existing receipt (a conflict)."""
    _rebind_adapter_elsewhere(store)
    native = "pi.synthetic.r4"
    moved = observe(store, native=native, status="confirmed")
    rid = moved["receipt"]["receipt_id"]
    assert (moved["outcome"], rid) == ("registered", _moved_id(native))
    if credited:
        approve(store, rid, mapping="map-elsewhere-usd", to="treasury")
    ops_before = external_ops(store)

    late = manual(store, native=native, status="confirmed")
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", rid)
    assert late["receipt"]["review_required"] is True
    assert count(store, "external_receipts") == 1
    synthbank_id = receipt_id_for(native_ref_digest("synthbank", native_ref_fingerprint(native)))
    for caller in (APPROVER, APPROVER2):
        with pytest.raises(NotFound):
            approve(store, synthbank_id, caller)
    assert external_ops(store) == ops_before
    assert bal(store, "wallet-alice") == 0
    assert_verified(store)

    # Namespaces that no binding links are still separate (unchanged).
    other = observe(store, channel="adapter-cappedbank", account="acct-label-D4",
                    native=native, status="confirmed")
    assert other["outcome"] == "registered" and other["receipt"]["receipt_id"] != rid
    assert_verified(store)


@pytest.mark.parametrize("late_status", ["pending", "confirmed"])
@pytest.mark.parametrize("order", ["synthbank_first", "otherbank_first"])
@pytest.mark.parametrize("credited", [True, False], ids=["credited", "confirmed"])
def test_an_ambiguous_report_never_settles_the_new_namespaces_receipt(store, late_status,
                                                                      order, credited):
    """`otherbank` independently has a pending receipt with the same native
    reference and amounts as a `synthbank` movement. The adapter's account
    is then re-bound from `synthbank` to `otherbank`, and its delayed report
    of the synthbank movement arrives. It could be either movement: it is a
    conflict on the synthbank receipt and never settles the otherbank one,
    so the movement is never credited a second time."""
    def independent():
        got = observe(store, channel="adapter-otherbank", account="acct-label-C3")
        assert got["outcome"] == "registered"
        return got["receipt"]["receipt_id"]

    if order == "otherbank_first":
        pending = independent()
    rid = confirmed_receipt(store)
    if credited:
        approve(store, rid)
    if order == "synthbank_first":
        pending = independent()
    assert pending == _moved_id(NATIVE) != rid
    ops_before = external_ops(store)
    _rebind_adapter_elsewhere(store)

    late = observe(store, status=late_status)
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", rid)
    assert (late["receipt"]["status"], late["receipt"]["review_required"]) == (
        "credited" if credited else "unresolved", True,
    )
    assert observe(store, status=late_status)["replayed"] is True
    untouched = get_external_receipt(store, OWNER, pending)
    assert (untouched["status"], untouched["review_required"]) == ("pending", False)
    assert count(store, "external_observations", "receipt_id = ?", (pending,)) == 1
    for caller in (APPROVER, APPROVER2):
        with pytest.raises(ReceiptNotCreditable):
            approve(store, pending, caller, mapping="map-elsewhere-usd", to="treasury")
        if credited:
            assert approve(store, rid, caller)["replayed"] is True
        else:
            with pytest.raises(ReceiptNotCreditable):
                approve(store, rid, caller)
    assert external_ops(store) == ops_before
    assert (bal(store, "wallet-alice"), bal(store, "treasury")) == (CREDIT if credited else 0, 0)
    assert count(store, "external_receipts") == 2
    assert_verified(store)


@pytest.mark.parametrize("late_status", ["failed", "pending", "confirmed"])
@pytest.mark.parametrize("rebound", ["to_otherbank", "to_synthbank"])
def test_an_ambiguous_report_holds_every_receipt_it_may_concern(store, rebound, late_status):
    """`synthbank` and `otherbank` independently have CONFIRMED receipts for
    the same native reference. One view is then re-bound from one namespace
    to the other, and reports that reference (e.g. a failure). It is linked
    to the OTHER namespace's receipt (a conflict there), so the receipt of
    its own namespace is not contradicted by its own history. It may still
    be the movement reported: it is held against issuance, through the
    approval and through the issuance plan itself, whichever way the view
    was re-bound and whatever the report says. Other movements are not."""
    synth = confirmed_receipt(store)
    independent = observe(store, channel="adapter-otherbank", account="acct-label-C3",
                          status="confirmed")
    assert independent["outcome"] == "registered"
    other = independent["receipt"]["receipt_id"]
    assert other == _moved_id(NATIVE) != synth

    if rebound == "to_otherbank":
        # Observation through the re-bound view.
        _rebind_adapter_elsewhere(store)
        view = {"channel": "adapter-synthbank", "account": ACCOUNT_A}
        routed_to, held = synth, other
        terms = {"mapping": "map-elsewhere-usd", "to": "treasury"}
    else:
        assert retire_external_binding(store, OWNER, "bind-adapter-elsewhere") is True
        bind_external_channel(store, OWNER, "bind-elsewhere-moved", channel_id="adapter-otherbank",
                              observer=ADAPTER.principal, account_ref="acct-label-C3",
                              source_id="src-main")
        view = {"channel": "adapter-otherbank", "account": "acct-label-C3"}
        routed_to, held = other, synth
        terms = {"mapping": "map-main-usd", "to": "wallet-alice"}

    late = observe(store, status=late_status, **view)
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", routed_to)
    assert (late["receipt"]["status"], late["receipt"]["review_required"]) == (
        "unresolved", True,
    )
    # The held receipt's own history is unchanged (nothing to replay)...
    unchanged = get_external_receipt(store, OWNER, held)
    assert (unchanged["status"], unchanged["review_required"]) == ("confirmed", False)
    assert count(store, "external_observations", "receipt_id = ?", (held,)) == (
        2 if held == synth else 1
    )
    assert_verified(store)

    # ...but it is not creditable while that report exists.
    before = snapshot(store)
    for caller in (APPROVER, APPROVER2):
        with pytest.raises(ReceiptNotCreditable):
            approve(store, held, caller, **terms)
        with pytest.raises(ReceiptNotCreditable):
            approve(store, routed_to, caller,
                    **({"mapping": "map-main-usd", "to": "wallet-alice"}
                       if routed_to == synth else
                       {"mapping": "map-elsewhere-usd", "to": "treasury"}))
        with pytest.raises(ReceiptNotCreditable):
            internal_credit(store, held, caller, **terms)
    assert snapshot(store) == before
    assert external_ops(store) == []
    assert (bal(store, "wallet-alice"), bal(store, "treasury")) == (0, 0)

    # A different movement through the same views is unaffected.
    fresh = observe(store, native="pi.synthetic.r6", status="confirmed", **view)
    assert fresh["outcome"] == "registered"
    approve(store, fresh["receipt"]["receipt_id"], **terms)
    assert len(external_ops(store)) == 1
    assert_verified(store)


def _db_ambiguous(store, receipt_id):
    return sorted(r[0] for r in store.db.execute(
        "SELECT observation_id FROM external_ambiguous_reports WHERE receipt_id = ?",
        (receipt_id,)))


def _assert_db_hold_matches(store):
    """The database's ambiguity hold (the view the credit triggers read) is
    exactly the Python definition (ambiguous_reports), for every receipt."""
    for rec in store.db.execute("SELECT * FROM external_receipts").fetchall():
        assert _db_ambiguous(store, rec["receipt_id"]) == sorted(
            ambiguous_reports(store.db, dict(rec))), rec["receipt_id"]


def _ambiguous_world(store, rebound, late_status, *, issue_first=False):
    """`synthbank` and `otherbank` independently have CONFIRMED receipts for
    one native reference; a view is re-bound from one namespace to the
    other and reports it (linked to the other namespace's receipt). Returns
    the receipt that report leaves confirmed but held, its credit terms,
    and (`issue_first`) a reserved issuance faulty code posted for it,
    unlinked, while it was still unambiguous."""
    synth = confirmed_receipt(store)
    other = observe(store, channel="adapter-otherbank", account="acct-label-C3",
                    status="confirmed")["receipt"]["receipt_id"]
    if rebound == "to_otherbank":
        held, terms = other, {"mapping": "map-elsewhere-usd", "to": "treasury"}
        view = {"channel": "adapter-synthbank", "account": ACCOUNT_A}
    else:
        held, terms = synth, {"mapping": "map-main-usd", "to": "wallet-alice"}
        view = {"channel": "adapter-otherbank", "account": "acct-label-C3"}
    op = unlinked_external_issue(store, APPROVER, held, **terms) if issue_first else None
    if rebound == "to_otherbank":
        _rebind_adapter_elsewhere(store)
    else:
        assert retire_external_binding(store, OWNER, "bind-adapter-elsewhere") is True
        bind_external_channel(store, OWNER, "bind-elsewhere-moved", channel_id="adapter-otherbank",
                              observer=ADAPTER.principal, account_ref="acct-label-C3",
                              source_id="src-main")
    late = observe(store, status=late_status, **view)
    assert late["outcome"] == "conflict"
    assert late["receipt"]["receipt_id"] == (synth if held == other else other)
    unchanged = get_external_receipt(store, OWNER, held)
    assert (unchanged["status"], unchanged["review_required"]) == ("confirmed", False)
    assert _db_ambiguous(store, held) == [late["observation_id"]]
    _assert_db_hold_matches(store)
    return held, terms, op


@pytest.mark.parametrize("late_status", ["failed", "pending", "confirmed"])
@pytest.mark.parametrize("rebound", ["to_otherbank", "to_synthbank"])
def test_the_database_refuses_an_issuance_for_an_ambiguous_receipt(store, rebound, late_status):
    """Database-level ambiguity validation: the held receipt is
    still `confirmed` and not flagged, so the issuance trigger alone used to
    accept a reserved issuance posted by code that skips the Python checks.
    The trigger now reads the same ambiguity hold and refuses it."""
    held, terms, _ = _ambiguous_world(store, rebound, late_status)
    before = snapshot(store)
    for caller in (APPROVER, APPROVER2):
        with pytest.raises(sqlite3.DatabaseError):
            unlinked_external_issue(store, caller, held, **terms)
        with pytest.raises(ReceiptNotCreditable):
            approve(store, held, caller, **terms)
    assert snapshot(store) == before
    assert external_ops(store) == []
    assert (bal(store, "wallet-alice"), bal(store, "treasury")) == (0, 0)
    assert_verified(store)


@pytest.mark.parametrize("late_status", ["failed", "confirmed"])
@pytest.mark.parametrize("rebound", ["to_otherbank", "to_synthbank"])
def test_the_database_refuses_to_link_a_credit_to_an_ambiguous_receipt(store, rebound,
                                                                       late_status):
    """A matching reserved issuance was posted (unlinked) while the receipt
    was unambiguous; the ambiguous report arrives before it is linked. The
    credit-link trigger refuses to link it, and the approval does not adopt
    it: the receipt stays confirmed and verification keeps flagging the
    stray issuance."""
    held, terms, op = _ambiguous_world(store, rebound, late_status, issue_first=True)
    before = snapshot(store)
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(store.db) as conn:
            link_credit(conn, held, mapping_id=terms["mapping"], asset_code=ASSET,
                        recipient_account_id=terms["to"], amount=CREDIT,
                        operation_id=op["operation_id"], approved_by=APPROVER.acting,
                        now="2026-01-01T00:00:00Z")
    for caller in (APPROVER, APPROVER2):
        with pytest.raises(ReceiptNotCreditable):
            approve(store, held, caller, **terms)
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, held)["status"] == "confirmed"
    assert store.verify()["problems"] == [
        f"operation {op['operation_id']}: uses the external-income reservation "
        f"without a credited receipt",
    ]


@pytest.mark.parametrize("via", ["adapter", "manual"])
def test_the_database_hold_follows_transitive_namespace_links(store, via):
    """`otherbank` and `thirdbank` are linked only through `synthbank` (no
    view was ever bound to both). Each independently has a confirmed receipt
    of one native reference; a report through a re-bound view is linked to
    one of them, and the database holds the other, as the Python check does.
    A namespace no binding links is not held."""
    register_external_source(store, OWNER, "src-third", namespace="thirdbank")
    define_external_mapping(store, OWNER, "map-third-usd", source_id="src-third", currency="USD",
                            currency_exponent=2, asset_code=ASSET,
                            recipient_account_id="treasury", units_num=1, units_den=1)
    bind_external_channel(store, OWNER, "bind-adapter-third", channel_id="adapter-thirdbank",
                          observer=ADAPTER.principal, account_ref="acct-label-T1",
                          source_id="src-third")
    third = observe(store, channel="adapter-thirdbank", account="acct-label-T1",
                    status="confirmed")
    other = observe(store, channel="adapter-otherbank", account="acct-label-C3",
                    status="confirmed")
    assert (third["outcome"], other["outcome"]) == ("registered", "registered")
    third, other = third["receipt"]["receipt_id"], other["receipt"]["receipt_id"]
    _rebind_adapter_elsewhere(store)                              # synthbank -> otherbank
    assert retire_external_binding(store, OWNER, "bind-manual-main") is True
    bind_external_channel(store, OWNER, "bind-manual-moved", channel_id="manual",
                          observer=MANUAL.principal, account_ref=ACCOUNT_MANUAL,
                          source_id="src-third")                  # synthbank -> thirdbank
    assert {r[0] for r in store.db.execute(
        "SELECT linked FROM external_namespace_links WHERE namespace = 'otherbank'")} == {
        "otherbank", "synthbank", "thirdbank"}

    if via == "adapter":                                          # through otherbank
        late = observe(store, status="failed")
        routed_to, held = third, other
        terms = {"mapping": "map-elsewhere-usd", "to": "treasury"}
    else:                                                         # through thirdbank
        late = manual(store, status="failed")
        routed_to, held = other, third
        terms = {"mapping": "map-third-usd", "to": "treasury"}
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", routed_to)
    unchanged = get_external_receipt(store, OWNER, held)
    assert (unchanged["status"], unchanged["review_required"]) == ("confirmed", False)
    assert _db_ambiguous(store, held) == [late["observation_id"]]
    _assert_db_hold_matches(store)

    before = snapshot(store)
    with pytest.raises(sqlite3.DatabaseError):
        unlinked_external_issue(store, APPROVER, held, **terms)
    with pytest.raises(ReceiptNotCreditable):
        approve(store, held, **terms)
    assert snapshot(store) == before
    assert external_ops(store) == []
    assert_verified(store)

    # The same native reference in a namespace no binding links: not held.
    capped = observe(store, channel="adapter-cappedbank", account="acct-label-D4",
                     status="confirmed", gross=50, fee=0, net=50)
    assert capped["outcome"] == "registered"
    assert _db_ambiguous(store, capped["receipt"]["receipt_id"]) == []
    _assert_db_hold_matches(store)
    approve(store, capped["receipt"]["receipt_id"], mapping="map-capped-usd", asset=CAPPED,
            to="capped-wallet", amount=CAPPED_MAX)
    assert len(external_ops(store)) == 1
    assert_verified(store)


_AMBIGUITY_CLAUSE = re.compile(
    r"OR EXISTS \(SELECT 1 FROM external_ambiguous_reports\s+WHERE receipt_id = "
    r"(?:OLD\.receipt_id|substr\(NEW\.funding_ref, 10\))\)"
)


def test_an_earlier_version_7_database_gets_the_ambiguity_hold(tmp_path, db_path, store):
    """A version 7 database from a build before the database ambiguity hold
    (no views, credit triggers without the hold, no native-reference index)
    gets them when opened for writing, and then refuses the credit."""
    held, terms, _ = _ambiguous_world(store, "to_otherbank", "failed")
    with transaction(store.db) as conn:
        for name, _statement in EXTERNAL_VIEWS:
            conn.execute(f"DROP VIEW {name}")
        replaced = 0
        for name, statement in EXTERNAL_TRIGGERS:
            older, n = _AMBIGUITY_CLAUSE.subn("", statement)
            if n:
                replaced += n
                conn.execute(f"DROP TRIGGER {name}")
                conn.execute(older)
        assert replaced == 2
        conn.execute("DROP INDEX ix_external_observations_native_ref")
    store.close()

    fresh = BalanceStore(tmp_path / "fresh.db")
    try:
        expected = {(r[0], r[1]): r[2] for r in fresh.db.execute(
            "SELECT type, name, sql FROM sqlite_master WHERE type IN ('trigger', 'view', 'index')")}
    finally:
        fresh.close()

    reopened = BalanceStore(db_path)
    try:
        assert {(r[0], r[1]): r[2] for r in reopened.db.execute(
            "SELECT type, name, sql FROM sqlite_master "
            "WHERE type IN ('trigger', 'view', 'index')")} == expected
        before = snapshot(reopened)
        with pytest.raises(sqlite3.DatabaseError):
            unlinked_external_issue(reopened, APPROVER, held, **terms)
        assert snapshot(reopened) == before
        assert external_ops(reopened) == []
        assert_verified(reopened)
    finally:
        reopened.close()


def test_namespace_links_are_transitive():
    sources = {source: {"namespace": namespace} for source, namespace in (
        ("a", "alpha"), ("b", "beta"), ("c", "gamma"), ("d", "delta"),
    )}
    bindings = [{"channel_id": channel, "account_ref_digest": account, "source_id": source}
                for channel, account, source in (
                    ("one", "x", "a"), ("one", "x", "b"),      # alpha -> beta
                    ("two", "y", "a"), ("two", "y", "c"),      # alpha -> gamma
                    ("three", "z", "d"),
                )]
    linked = linked_namespaces(bindings, sources)
    assert linked["alpha"] == {"beta", "gamma"}
    assert linked["beta"] == {"alpha", "gamma"}
    assert linked["gamma"] == {"alpha", "beta"}
    assert linked["delta"] == frozenset()


@pytest.mark.parametrize("status", ["pending", "confirmed"])
@pytest.mark.parametrize("first", ["adapter", "manual"])
def test_views_rebound_apart_never_register_one_movement_twice(store, first, status):
    """Two channels' views of an account, both bound to `synthbank`, are
    re-bound separately (one to `otherbank`, one to `thirdbank`) before
    either reports a synthbank movement. Their first reports of it arrive
    afterwards. `otherbank` and `thirdbank` are linked through `synthbank`:
    the second report is a conflict on the first's receipt, never a second
    creditable receipt, whichever order they arrive in."""
    register_external_source(store, OWNER, "src-third", namespace="thirdbank")
    define_external_mapping(store, OWNER, "map-third-usd", source_id="src-third", currency="USD",
                            currency_exponent=2, asset_code=ASSET,
                            recipient_account_id="treasury", units_num=1, units_den=1)
    _rebind_adapter_elsewhere(store)
    assert retire_external_binding(store, OWNER, "bind-manual-main") is True
    bind_external_channel(store, OWNER, "bind-manual-moved", channel_id="manual",
                          observer=MANUAL.principal, account_ref=ACCOUNT_MANUAL,
                          source_id="src-third")

    reports = {"adapter": lambda: observe(store, status=status),
               "manual": lambda: manual(store, status=status)}
    registered = reports[first]()
    rid = registered["receipt"]["receipt_id"]
    assert registered["outcome"] == "registered"
    late = reports["manual" if first == "adapter" else "adapter"]()
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", rid)
    assert (late["receipt"]["status"], late["receipt"]["review_required"]) == (
        "unresolved", True,
    )
    # A view still bound to `synthbank` reports it too: the same receipt.
    still = observe(store, account="acct-label-B2", status=status)
    assert (still["outcome"], still["receipt"]["receipt_id"]) == ("conflict", rid)
    assert count(store, "external_receipts") == 1

    for namespace, mapping, to in (("synthbank", "map-main-usd", "wallet-alice"),
                                   ("otherbank", "map-elsewhere-usd", "treasury"),
                                   ("thirdbank", "map-third-usd", "treasury")):
        candidate = receipt_id_for(native_ref_digest(namespace, native_ref_fingerprint(NATIVE)))
        for caller in (APPROVER, APPROVER2):
            with pytest.raises(ReceiptNotCreditable if candidate == rid else NotFound):
                approve(store, candidate, caller, mapping=mapping, to=to)
    assert external_ops(store) == []
    assert (bal(store, "wallet-alice"), bal(store, "treasury")) == (0, 0)
    assert_verified(store)


def _independent_otherbank(store, status="pending"):
    """`otherbank`'s own (never re-bound) view registers the native reference."""
    got = observe(store, channel="adapter-otherbank", account="acct-label-C3", status=status)
    assert got["outcome"] == "registered"
    return got["receipt"]["receipt_id"]


ELSEWHERE = {"mapping": "map-elsewhere-usd", "to": "treasury"}


@pytest.mark.parametrize("late_status", ["pending", "confirmed", "failed"])
@pytest.mark.parametrize("own_state", ["pending", "confirmed", "credited"])
def test_a_delayed_report_through_a_rebound_view_never_settles_another_receipt(
        store, late_status, own_state):
    """`synthbank` never recorded the movement; `otherbank` independently
    has a receipt of the same native reference. The adapter's view is then
    re-bound from synthbank to otherbank and its delayed (first) report of
    the synthbank movement arrives. It names otherbank's receipt but may be
    the other movement: it is a conflict there (held or flagged), never a
    settlement, so otherbank's recipient is never credited on it."""
    pending = _independent_otherbank(store, "confirmed" if own_state != "pending" else "pending")
    if own_state == "credited":
        approve(store, pending, **ELSEWHERE)
    ops_before = external_ops(store)
    _rebind_adapter_elsewhere(store)
    assert count(store, "external_receipts") == 1          # synthbank has none

    late = observe(store, status=late_status)
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", pending)
    assert (late["receipt"]["status"], late["receipt"]["review_required"]) == (
        "credited" if own_state == "credited" else "unresolved", True,
    )
    assert observe(store, status=late_status)["replayed"] is True
    for caller in (APPROVER, APPROVER2):
        if own_state == "credited":
            assert approve(store, pending, caller, **ELSEWHERE)["replayed"] is True
        else:
            with pytest.raises(ReceiptNotCreditable):
                approve(store, pending, caller, **ELSEWHERE)
            with pytest.raises((ReceiptNotCreditable, LedgerInvariantError)):
                internal_credit(store, pending, caller, **ELSEWHERE)
    assert external_ops(store) == ops_before
    assert count(store, "external_receipts") == 1
    assert_verified(store)


def test_a_receipt_registered_through_a_rebound_view_still_settles_through_it(store):
    """The hold is only for reports that may be of another movement: a new
    movement first reported through the re-bound view settles through that
    same binding as usual, and is credited once."""
    _rebind_adapter_elsewhere(store)
    native = "pi.synthetic.r7"
    first = observe(store, native=native, status="pending")
    rid = first["receipt"]["receipt_id"]
    assert (first["outcome"], rid) == ("registered", _moved_id(native))
    settled = observe(store, native=native, status="confirmed")
    assert (settled["outcome"], settled["receipt"]["status"]) == ("confirmed", "confirmed")
    approve(store, rid, **ELSEWHERE)
    assert bal(store, "treasury") == CREDIT and len(external_ops(store)) == 1
    assert_verified(store)


def test_verification_replays_an_ambiguous_report_through_a_rebound_view(store, monkeypatch):
    """Code that settles another receipt with a re-bound view's report (as
    an earlier build did) is not supported by the receipt's evidence: the
    replay requires a conflict, and the receipt cannot be credited."""
    from services.balance_service import external_receipts as module

    pending = _independent_otherbank(store)
    _rebind_adapter_elsewhere(store)
    monkeypatch.setattr(module, "ambiguous_own_report", lambda *args: False)
    late = observe(store, status="confirmed")
    monkeypatch.undo()
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("confirmed", pending)
    assert (f"external receipt {pending}: observation {late['observation_id']} does not "
            f"replay") in store.verify()["problems"]
    with pytest.raises(LedgerInvariantError):
        approve(store, pending, **ELSEWHERE)
    assert external_ops(store) == []


def _earlier_build_duplicate(store, monkeypatch, *, credit_first):
    """What an earlier version 7 build could store: the adapter's view
    reports a movement under `synthbank`, is re-bound to `otherbank`, and
    the same report is registered as a SECOND receipt there (that build
    routed every report to its own namespace's receipt)."""
    from services.balance_service import external_receipts as module

    synth = confirmed_receipt(store)
    if credit_first:
        approve(store, synth)
    _rebind_adapter_elsewhere(store)
    monkeypatch.setattr(
        module, "receipt_for_report",
        lambda conn, namespace, fp, **view: receipt_id_for(native_ref_digest(namespace, fp)))
    registered = observe(store, status="pending")
    settled = observe(store, status="confirmed")
    monkeypatch.undo()
    other = registered["receipt"]["receipt_id"]
    assert (registered["outcome"], settled["outcome"]) == ("registered", "confirmed")
    assert other == _moved_id(NATIVE) != synth
    return synth, other


@pytest.mark.parametrize("credit_first", [False, True], ids=["confirmed", "credited"])
def test_existing_duplicate_receipts_of_one_movement_are_held(store, monkeypatch,
                                                              credit_first):
    """Both receipts of such a history are held at the approval, the
    issuance plan and the database's own credit boundary; a credited one is
    in the owner's review queue. Nothing is credited a second time."""
    synth, other = _earlier_build_duplicate(store, monkeypatch, credit_first=credit_first)
    _assert_db_hold_matches(store)
    assert _db_ambiguous(store, other) and _db_ambiguous(store, synth)
    ops_before = external_ops(store)
    before = snapshot(store)
    for caller in (APPROVER, APPROVER2):
        with pytest.raises(ReceiptNotCreditable):
            approve(store, other, caller, **ELSEWHERE)
        with pytest.raises(ReceiptNotCreditable):
            internal_credit(store, other, caller, **ELSEWHERE)
        with pytest.raises(sqlite3.DatabaseError):
            unlinked_external_issue(store, caller, other, **ELSEWHERE)
        if credit_first:
            assert approve(store, synth, caller)["replayed"] is True
        else:
            with pytest.raises(ReceiptNotCreditable):
                approve(store, synth, caller)
            with pytest.raises(sqlite3.DatabaseError):
                unlinked_external_issue(store, caller, synth)
    assert snapshot(store) == before
    assert external_ops(store) == ops_before
    assert bal(store, "treasury") == 0
    review = {r["receipt_id"]: r for r in list_external_review(store, OWNER)["receipts"]}
    assert set(review) == {synth, other}
    assert review[synth]["ambiguity_hold"] and review[other]["ambiguity_hold"]
    assert review[synth]["status"] == ("credited" if credit_first else "confirmed")
    assert get_external_receipt(store, OWNER, synth)["ambiguity_hold"] is True
    assert_verified(store)


def test_a_credited_receipt_an_ambiguous_report_concerns_is_reviewed(store):
    """Two namespaces have receipts of one native reference, one credited;
    a re-bound view reports a failure, linked to the other. The credited
    receipt is not flagged by its own history, but it is in the review
    queue and its reads show the hold. Unrelated credits are not."""
    unrelated = confirmed_receipt(store, native="pi.synthetic.r8")
    approve(store, unrelated)
    synth = confirmed_receipt(store)
    approve(store, synth)
    other = _independent_otherbank(store, "confirmed")
    assert retire_external_binding(store, OWNER, "bind-adapter-elsewhere") is True
    bind_external_channel(store, OWNER, "bind-elsewhere-moved", channel_id="adapter-otherbank",
                          observer=ADAPTER.principal, account_ref="acct-label-C3",
                          source_id="src-main")
    late = observe(store, channel="adapter-otherbank", account="acct-label-C3", status="failed")
    assert (late["outcome"], late["receipt"]["receipt_id"]) == ("conflict", other)
    credited = get_external_receipt(store, OWNER, synth)
    assert (credited["status"], credited["review_required"], credited["ambiguity_hold"]) == (
        "credited", False, True)
    assert get_external_receipt(store, OWNER, unrelated)["ambiguity_hold"] is False
    review = {r["receipt_id"]: r for r in list_external_review(store, OWNER)["receipts"]}
    assert set(review) == {synth, other}
    assert review[synth]["ambiguity_hold"] is True
    _assert_db_hold_matches(store)
    assert_verified(store)


def test_verification_refuses_a_report_routed_without_a_namespace_link(store, monkeypatch):
    """Linking a report to another namespace's receipt is only valid along a
    real re-binding link: code that routes one without it is flagged, and
    the receipt cannot be credited."""
    from services.balance_service import external_receipts as module

    rid = confirmed_receipt(store)
    # `otherbank` and `synthbank` are not linked by any binding here.
    monkeypatch.setattr(module, "receipt_for_report", lambda conn, namespace, fp, **view: rid)
    stray = observe(store, channel="adapter-otherbank", account="acct-label-C3",
                    status="confirmed")
    monkeypatch.undo()
    assert stray["receipt"]["receipt_id"] == rid
    problems = store.verify()["problems"]
    assert (f"external observation {stray['observation_id']}: does not identify its receipt"
            in problems)
    assert (f"external receipt {rid}: observation {stray['observation_id']} is not of the "
            f"receipt's native transaction") in problems
    with pytest.raises((LedgerInvariantError, ReceiptNotCreditable)):
        approve(store, rid)
    assert external_ops(store) == []


def test_an_observer_never_sees_the_owners_receipt_details(store):
    # Another adapter, bound to another source of the same provider namespace.
    adapter_b = TrustedCaller("synthetic-adapter-b",
                              capabilities=frozenset({CAP_EXTERNAL_OBSERVE}))
    bind_external_channel(store, OWNER, "bind-adapter-b", channel_id="adapter-synthbank-b",
                          observer=adapter_b.principal, account_ref="acct-label-E5",
                          source_id="src-other")
    rid = confirmed_receipt(store)
    approve(store, rid)
    owner_view = get_external_receipt(store, OWNER, rid)
    hidden = {owner_view[k] for k in ("source_id", "mapping_id", "asset_code",
                                      "recipient_account_id", "operation_id",
                                      "credited_amount", "gross_minor", "fee_minor",
                                      "net_minor")}

    def b(**kwargs):
        return observe(store, adapter_b, channel="adapter-synthbank-b", account="acct-label-E5",
                       status="confirmed", gross=123_456, fee=0, net=123_456, **kwargs)

    clash = b()
    assert (clash["outcome"], clash["receipt"]["receipt_id"]) == ("conflict", rid)
    for result in (clash, b(), observe(store), manual(store)):
        assert set(result["receipt"]) == {"receipt_id", "status", "review_required"}
        values = [v for k, v in result.items() if k != "receipt"]
        values += list(result["receipt"].values())
        assert not hidden & set(values), result
    # A caller with owner read authority that also observes sees it all.
    reviewing_console = TrustedCaller(
        MANUAL.principal, actor=MANUAL.actor,
        capabilities=frozenset({CAP_EXTERNAL_OBSERVE, CAP_EXTERNAL_APPROVE}),
    )
    full = observe(store, reviewing_console, channel="manual", account=ACCOUNT_MANUAL,
                   status="confirmed")
    assert full["replayed"] is True
    assert full["receipt"] == get_external_receipt(store, OWNER, rid)
    assert_verified(store)


def test_reversal_reported_after_credit_is_flagged_never_debited(store):
    rid = confirmed_receipt(store)
    approve(store, rid)
    before = {t: snapshot(store)[t] for t in ("operations", "postings", "balances")}
    flagged = observe(store, status="failed")
    assert (flagged["outcome"], flagged["receipt"]["status"],
            flagged["receipt"]["review_required"]) == ("conflict", "credited", True)
    changed = observe(store, status="confirmed", gross=GROSS * 2, net=GROSS * 2 - FEE)
    assert changed["outcome"] == "conflict"
    # No debit, no negative balance, no automatic resolution.
    assert {t: snapshot(store)[t] for t in before} == before
    assert bal(store, "wallet-alice") == CREDIT
    assert [r["receipt_id"] for r in list_external_review(store, OWNER)["receipts"]] == [rid]
    assert_verified(store)


# --------------------------------------------------------------------------
# Concurrency, rollback, restart
# --------------------------------------------------------------------------


def run_concurrently(db_path, fn, callers):
    barrier = threading.Barrier(len(callers))
    results, errors = [], []

    def worker(caller):
        s = BalanceStore(db_path)
        try:
            barrier.wait()
            results.append(fn(s, caller))
        except Exception as exc:   # collected and asserted below
            errors.append(exc)
        finally:
            s.close()

    threads = [threading.Thread(target=worker, args=(c,)) for c in callers]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert errors == []
    return results


def test_concurrent_observations_and_approvals_take_effect_once(store, db_path):
    results = run_concurrently(db_path, lambda s, c: observe(s, c), [ADAPTER] * 4)
    assert sorted(r["replayed"] for r in results) == [False, True, True, True]
    assert len({r["observation_id"] for r in results}) == 1
    rid = results[0]["receipt"]["receipt_id"]
    manual(store)

    results = run_concurrently(db_path, lambda s, c: approve(s, rid, c),
                               [APPROVER, APPROVER2, APPROVER, APPROVER2])
    assert sorted(r["replayed"] for r in results) == [False, True, True, True]
    assert len({r["operation"]["operation_id"] for r in results}) == 1
    assert len(external_ops(store)) == 1 and bal(store, "wallet-alice") == CREDIT
    assert_verified(store)


def test_a_failure_while_crediting_rolls_everything_back(store, monkeypatch):
    rid = confirmed_receipt(store)
    before = snapshot(store)
    # The link fails after the posting and its event were written.
    with transaction(store.db) as conn:
        conn.execute(
            "CREATE TRIGGER test_fail_credit BEFORE UPDATE OF operation_id ON external_receipts "
            "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END")
    with pytest.raises(sqlite3.DatabaseError):
        approve(store, rid)
    assert snapshot(store) == before
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER test_fail_credit")

    # An interruption while writing the event: same.
    def interrupted(*args, **kwargs):
        raise KeyboardInterrupt
    monkeypatch.setattr(balance_outbox, "enqueue", interrupted)
    with pytest.raises(KeyboardInterrupt):
        approve(store, rid)
    monkeypatch.undo()
    assert snapshot(store) == before
    assert get_external_receipt(store, OWNER, rid)["status"] == "confirmed"

    # An observation whose event cannot be written is not recorded at all.
    monkeypatch.setattr(balance_outbox, "enqueue", interrupted)
    with pytest.raises(KeyboardInterrupt):
        observe(store, native="pi.synthetic.r2")
    monkeypatch.undo()
    assert snapshot(store) == before

    assert approve(store, rid)["replayed"] is False
    assert len(external_ops(store)) == 1
    assert_verified(store)


def test_lost_replies_and_restarts_recover_the_durable_state(store, db_path):
    first = observe(store)
    rid = first["receipt"]["receipt_id"]
    store.close()

    reopened = BalanceStore(db_path)
    try:
        again = observe(reopened)
        assert (again["replayed"], again["observation_id"]) == (True, first["observation_id"])
        manual(reopened)
        approve(reopened, rid)            # the reply is lost
    finally:
        reopened.close()

    reopened = BalanceStore(db_path)
    try:
        receipt = get_external_receipt(reopened, OWNER, rid)
        assert receipt["status"] == "credited"
        replay = approve(reopened, rid)
        assert replay["replayed"] is True
        assert replay["operation"]["operation_id"] == receipt["operation_id"]
        # The ledger's own lost-response recovery finds the same operation.
        assert reopened.get_receipt(APPROVER, request_id_for(rid)) == replay["operation"]
        assert len(external_ops(reopened)) == 1
        assert_verified(reopened)
    finally:
        reopened.close()


# --------------------------------------------------------------------------
# Immutable history, privacy, verification
# --------------------------------------------------------------------------


def test_financial_history_is_immutable(store):
    rid = confirmed_receipt(store)
    approve(store, rid)
    pending = observe(store, native="pi.synthetic.p1")["receipt"]["receipt_id"]
    flagged = confirmed_receipt(store, native="pi.synthetic.p2")
    observe(store, native="pi.synthetic.p2", status="failed")          # unresolved
    observe(store, account="acct-unknown-9")                           # held
    for sql, args in (
        ("UPDATE external_observations SET outcome = 'confirmed'", ()),
        ("UPDATE external_observations SET net_minor = 1", ()),
        ("DELETE FROM external_observations", ()),
        ("UPDATE external_held_observations SET reason = 'unlinked_account'", ()),
        ("DELETE FROM external_held_observations", ()),
        ("UPDATE external_receipts SET gross_minor = 1, fee_minor = 0, net_minor = 1", ()),
        ("UPDATE external_receipts SET source_id = 'src-other'", ()),
        ("UPDATE external_receipts SET currency = 'EUR'", ()),
        ("UPDATE external_receipts SET first_observation_id = 'xo_x'", ()),
        ("UPDATE external_receipts SET status = 'confirmed' WHERE receipt_id = ?", (rid,)),
        ("UPDATE external_receipts SET credited_amount = credited_amount + 1 "
         "WHERE receipt_id = ?", (rid,)),
        ("UPDATE external_receipts SET recipient_account_id = 'wallet-bob' "
         "WHERE receipt_id = ?", (rid,)),
        ("UPDATE external_receipts SET status = 'credited' WHERE receipt_id = ?", (pending,)),
        ("UPDATE external_receipts SET status = 'pending' WHERE receipt_id = ?", (flagged,)),
        ("UPDATE external_receipts SET review_required = 0 WHERE receipt_id = ?", (flagged,)),
        ("DELETE FROM external_receipts", ()),
        ("UPDATE external_channel_bindings SET source_id = 'src-other'", ()),
        ("UPDATE external_channel_bindings SET observer = 'agent-alice'", ()),
        ("DELETE FROM external_channel_bindings", ()),
        ("UPDATE external_asset_mappings SET units_num = 2", ()),
        ("UPDATE external_asset_mappings SET recipient_account_id = 'wallet-bob'", ()),
        ("DELETE FROM external_asset_mappings", ()),
        ("UPDATE external_sources SET namespace = 'otherbank'", ()),
        ("DELETE FROM external_sources", ()),
        ("INSERT INTO external_receipts (receipt_id, namespace, native_ref_digest, source_id, "
         "currency, gross_minor, fee_minor, net_minor, status, first_observation_id, "
         "created_at, updated_at) VALUES ('xr_" + "9" * 32 + "', 'synthbank', 'd', "
         "'src-main', 'USD', 1, 0, 1, 'unresolved', 'xo_x', 't', 't')", ()),
    ):
        with pytest.raises(sqlite3.DatabaseError):
            with transaction(store.db) as conn:
                conn.execute(sql, args)
    # The credit gate: a receipt can only link its own matching issuance.
    op_id = get_external_receipt(store, OWNER, rid)["operation_id"]
    with pytest.raises(sqlite3.DatabaseError):
        with transaction(store.db) as conn:
            conn.execute(
                "UPDATE external_receipts SET status = 'credited', mapping_id = 'map-main-usd', "
                "asset_code = ?, recipient_account_id = 'wallet-alice', credited_amount = ?, "
                "operation_id = ?, approved_by = 'x', credited_at = 't' WHERE receipt_id = ?",
                (ASSET, CREDIT, op_id, pending))
    assert_verified(store)


def test_raw_external_data_is_never_stored_or_published(store):
    rid = confirmed_receipt(store)
    approve(store, rid)
    observe(store, account="acct-unknown-9")
    results = [observe(store), manual(store), approve(store, rid),
               list_external_review(store, OWNER), get_external_receipt(store, OWNER, rid)]

    # Not in any table of the Balance database (only digests are stored)...
    tables = [r[0] for r in store.db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")]
    for table in tables:
        for row in store.db.execute(f"SELECT * FROM {table}"):
            text = repr(tuple(row))
            for raw in RAW_VALUES + ("acct-unknown-9",):
                assert raw not in text, (table, raw)
    # ...nor in anything returned.
    for result in results:
        text = json.dumps(result)
        for raw in RAW_VALUES:
            assert raw not in text
    # The recipient agent sees its ordinary credit, referencing only ids.
    op = store.get_operation(ALICE, get_external_receipt(store, OWNER, rid)["operation_id"])
    assert op["refs"] == {EXTERNAL_REF_RECEIPT: rid, EXTERNAL_REF_MAPPING: "map-main-usd"}
    for row in store.db.execute("SELECT payload FROM audit_outbox"):
        check = json.loads(row["payload"])
        assert "native_ref" not in check and "account_ref" not in check
    for event in outbox_of(store, EXTERNAL_OBSERVATION_RECORDED) + outbox_of(
        store, EXTERNAL_OBSERVATION_HELD,
    ):
        check_external_event(event["event_type"], json.loads(event["payload"]))


def test_verification_detects_altered_or_missing_records(store):
    first = observe(store)
    rid, oid = first["receipt"]["receipt_id"], first["observation_id"]
    pending = observe(store, native="pi.synthetic.v2")["receipt"]["receipt_id"]
    manual(store)
    approve(store, rid)
    assert_verified(store)

    # A status the evidence does not support (a transition triggers allow).
    with transaction(store.db) as conn:
        conn.execute("UPDATE external_receipts SET status = 'confirmed' WHERE receipt_id = ?",
                     (pending,))
    assert store.verify()["problems"] == [
        f"external receipt {pending}: status does not match its evidence",
    ]

    # Damage below is simulated by dropping guards in this disposable
    # database only.
    event_id = balance_outbox.event_id_for(recorded_source_id(oid))
    payload = json.loads(store.db.execute(
        "SELECT payload FROM audit_outbox WHERE event_id = ?", (event_id,)).fetchone()[0])
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER audit_outbox_content_immutable")
        conn.execute("UPDATE audit_outbox SET payload = ? WHERE event_id = ?",
                     (balance_outbox.canonical({**payload, "outcome": "confirmed"}), event_id))
    assert f"external observation {oid}: event does not match" in store.verify()["problems"]
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER audit_outbox_no_delete")
        conn.execute("DELETE FROM audit_outbox WHERE event_id = ?", (event_id,))
    assert f"external observation {oid}: no event" in store.verify()["problems"]

    # A credit that no longer matches its ledger operation.
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER external_receipts_set_once")
        conn.execute("UPDATE external_receipts SET credited_amount = credited_amount - 1 "
                     "WHERE receipt_id = ?", (rid,))
    assert (f"external receipt {rid}: credit does not match its ledger operation"
            in store.verify()["problems"])

    # Evidence rewritten in place.
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER external_observations_no_update")
        conn.execute("UPDATE external_observations SET net_minor = net_minor - 1, "
                     "fee_minor = fee_minor + 1 WHERE observation_id = ?", (oid,))
    problems = store.verify()["problems"]
    assert f"external observation {oid}: evidence digest does not match" in problems
    assert f"external receipt {rid}: not registered by its first observation" in problems

    # An orphan external event.
    orphan_source = held_source_id("xh_" + "5" * 32)
    with transaction(store.db) as conn:
        balance_outbox.enqueue(conn, EXTERNAL_OBSERVATION_HELD, source_id=orphan_source,
                               actor="synthetic-adapter", occurred_at="t",
                               payload={"review_id": "xh_" + "5" * 32})
    orphan = balance_outbox.event_id_for(orphan_source)
    assert f"event {orphan}: no external receipt record" in store.verify()["problems"]


# --------------------------------------------------------------------------
# Events: strict shapes, delivery, Trusted Log policy
# --------------------------------------------------------------------------

# Ids are derived from the evidence digest ("xo_"/"xh_" + its first 32 hex).
GOOD_RECORDED = {
    "observation_id": "xo_" + "c" * 32, "receipt_id": "xr_" + "b" * 32,
    "source_id": "src-main", "channel_id": "adapter-synthbank", "reported_status": "confirmed",
    "outcome": "confirmed", "status_before": "pending", "status_after": "confirmed",
    "currency": "USD", "gross_minor": GROSS, "fee_minor": FEE, "net_minor": NET,
    "evidence_digest": "c" * 64,
}
GOOD_REGISTERED = {**GOOD_RECORDED, "outcome": "registered", "status_before": None,
                   "status_after": "pending", "reported_status": "pending"}
GOOD_HELD = {
    "review_id": "xh_" + "e" * 32, "channel_id": "adapter-synthbank",
    "reason": "unlinked_account", "reported_status": "pending", "currency": "USD",
    "gross_minor": GROSS, "fee_minor": FEE, "net_minor": NET, "evidence_digest": "e" * 64,
}
R, H = EXTERNAL_OBSERVATION_RECORDED, EXTERNAL_OBSERVATION_HELD
MALFORMED_EXTERNAL_EVENTS = {
    "raw_native_ref": (R, {**GOOD_RECORDED, "native_ref": NATIVE}),
    "raw_account_ref": (H, {**GOOD_HELD, "account_ref": ACCOUNT_A}),
    "no_digest": (R, {k: v for k, v in GOOD_RECORDED.items() if k != "evidence_digest"}),
    "digest_not_hex": (H, {**GOOD_HELD, "evidence_digest": NATIVE}),
    "gross_float": (R, {**GOOD_RECORDED, "gross_minor": float(GROSS)}),
    "fee_bool": (R, {**GOOD_RECORDED, "fee_minor": True}),
    "net_text": (H, {**GOOD_HELD, "net_minor": str(NET)}),
    "net_not_exact": (R, {**GOOD_RECORDED, "net_minor": NET + 1}),
    "fee_above_gross": (R, {**GOOD_RECORDED, "fee_minor": GROSS + 1, "net_minor": 0}),
    "currency_lowercase": (R, {**GOOD_RECORDED, "currency": "usd"}),
    "bad_receipt_id": (R, {**GOOD_RECORDED, "receipt_id": "xr_x"}),
    "bad_observation_id": (R, {**GOOD_RECORDED, "observation_id": NATIVE}),
    "unknown_outcome": (R, {**GOOD_RECORDED, "outcome": "credited_twice"}),
    "unknown_status": (R, {**GOOD_RECORDED, "status_after": "settled"}),
    "registration_with_before": (R, {**GOOD_REGISTERED, "status_before": "pending"}),
    "transition_without_before": (R, {**GOOD_RECORDED, "status_before": None}),
    # Impossible observation histories.
    "failed_registration_claims_credited": (R, {**GOOD_REGISTERED, "reported_status": "failed",
                                                "status_after": "credited"}),
    "registration_not_the_reported_status": (R, {**GOOD_REGISTERED,
                                                 "status_after": "confirmed"}),
    "observation_credits": (R, {**GOOD_RECORDED, "status_after": "credited"}),
    "failed_then_confirmed_without_conflict": (R, {**GOOD_RECORDED, "status_before": "failed"}),
    "conflict_stays_confirmed": (R, {**GOOD_RECORDED, "outcome": "conflict"}),
    "unresolved_reopened": (R, {**GOOD_RECORDED, "outcome": "under_review",
                                "status_before": "unresolved"}),
    "credited_uncredited": (R, {**GOOD_RECORDED, "outcome": "conflict",
                                "status_before": "credited", "status_after": "unresolved"}),
    # Matching facts of a credited receipt cannot have a zero net.
    "credited_corroborated_zero_net": (R, {**GOOD_RECORDED, "outcome": "corroborated",
                                           "status_before": "credited",
                                           "status_after": "credited",
                                           "fee_minor": GROSS, "net_minor": 0}),
    "credited_stale_pending_zero_net": (R, {**GOOD_RECORDED, "outcome": "stale",
                                            "reported_status": "pending",
                                            "status_before": "credited",
                                            "status_after": "credited",
                                            "fee_minor": GROSS, "net_minor": 0}),
    # Ids unrelated to the evidence digest.
    "observation_id_not_from_digest": (R, {**GOOD_RECORDED, "observation_id": "xo_" + "a" * 32}),
    "review_id_not_from_digest": (H, {**GOOD_HELD, "review_id": "xh_" + "d" * 32}),
    "unknown_reason": (H, {**GOOD_HELD, "reason": "agent said so"}),
    "held_with_receipt": (H, {**GOOD_HELD, "receipt_id": "xr_" + "b" * 32}),
    "wrong_type": ("balance.issued", GOOD_HELD),
}


def test_external_event_shapes_are_shared_and_exact():
    assert EXTERNAL_EVENT_TYPES <= BALANCE_EVENT_TYPES
    # Changed facts reported against a credited receipt (a conflict) may
    # carry any consistent amounts, including a zero net.
    credited_conflict_zero_net = {**GOOD_RECORDED, "outcome": "conflict",
                                  "status_before": "credited", "status_after": "credited",
                                  "fee_minor": GROSS, "net_minor": 0}
    for event_type, payload in ((R, GOOD_RECORDED), (R, GOOD_REGISTERED), (H, GOOD_HELD),
                                (R, credited_conflict_zero_net)):
        check_external_event(event_type, payload)
        assert prepare_check({"event_type": event_type, "actor": "synthetic-adapter",
                              "payload": balance_outbox.canonical(payload)}) is None
    for name, (event_type, payload) in MALFORMED_EXTERNAL_EVENTS.items():
        with pytest.raises(InvalidExternalEvent):
            check_external_event(event_type, payload)
        if event_type in EXTERNAL_EVENT_TYPES:
            assert prepare_check({"event_type": event_type, "actor": "synthetic-adapter",
                                  "payload": balance_outbox.canonical(payload)}) == (
                REJECT_MALFORMED), name


def distinct_uids() -> dict[Role, int]:
    return {role: 20_000 + i for i, role in enumerate(Role)}


def log_config(config):
    raw = {**config.raw, "balance": {"trusted_log_delivery": True}}
    return dataclasses.replace(config, service_uids=distinct_uids(), raw=raw)


def ctx(cfg, role: Role) -> CallContext:
    return CallContext(uid=cfg.uid(role), gid=None, pid=None)


class DirectLog:
    def __init__(self, log: LogService, caller: CallContext) -> None:
        self.log, self.caller = log, caller

    async def deliver(self, **kwargs):
        return await self.log.append(self.caller, {"producer": "balance_service", **kwargs})


NON_FINANCIAL_READERS = (Role.INFER, Role.FETCH, Role.CAP, Role.PKG, Role.AUTH, Role.KILLSWITCH)


async def test_external_records_reach_the_trusted_log_privately(config, store):
    cfg = log_config(config)
    log = LogService(cfg)
    try:
        delivery = BalanceLogDelivery(store, cfg, log_client=DirectLog(log, ctx(cfg, Role.BALANCE)))
        rid = observe(store)["receipt"]["receipt_id"]
        manual(store)
        observe(store, account="acct-unknown-9")
        approve(store, rid)
        result = await delivery.deliver_pending()
        assert (result["rejected"], result["failed"]) == (0, 0)
        assert count(store, "audit_outbox", "status != 'delivered'") == 0

        rows = [dict(r) for r in store.db.execute(
            "SELECT * FROM audit_outbox WHERE event_type IN (?, ?) ORDER BY stream_seq", (R, H))]
        events = [dict(e) for e in log.db.execute(
            "SELECT * FROM trusted_events WHERE event_type LIKE 'balance.external_%' "
            "ORDER BY seq")]
        assert [e["event_type"] for e in events] == [R, R, H]
        for row, event in zip(rows, events):
            stored = json.loads(event["payload"])
            assert stored["_event"]["id"] == row["event_id"]
            assert {k: v for k, v in stored.items() if k != "_event"} == json.loads(row["payload"])
            assert (event["producer"], event["actor"]) == ("balance", row["actor"])
            for raw in RAW_VALUES + ("acct-unknown-9",):
                assert raw not in event["payload"]
        [issued] = [json.loads(e["payload"]) for e in log.db.execute(
            "SELECT payload FROM trusted_events WHERE event_type = 'balance.issued'")]
        assert (issued["category"], issued["refs"][EXTERNAL_REF_RECEIPT]) == (
            EXTERNAL_INCOME_CATEGORY, rid,
        )

        # Private financial records: owner and operator only.
        for role in (Role.DASH, Role.LOG):
            seen = await log.query(ctx(cfg, role), {"event_type_prefix": "balance.external_"})
            assert sorted(r["event_type"] for r in seen) == sorted([R, R, H])
        for role in NON_FINANCIAL_READERS:
            for args in ({}, {"limit": 1000}, {"event_type": R},
                         {"event_type_prefix": "balance.external_"}):
                seen = await log.query(ctx(cfg, role), dict(args))
                assert not any(r["event_type"].startswith("balance.") for r in seen), role
        assert (await log.verify(ctx(cfg, Role.DASH), {"from_seq": 1}))["ok"] is True
        assert_verified(store)
    finally:
        log.db.close()


@pytest.mark.parametrize("name", sorted(
    n for n, (t, _p) in MALFORMED_EXTERNAL_EVENTS.items() if t in EXTERNAL_EVENT_TYPES
))
async def test_trusted_log_refuses_malformed_external_records(config, name):
    cfg = log_config(config)
    log = LogService(cfg)
    try:
        event_type, payload = MALFORMED_EXTERNAL_EVENTS[name]
        args = {"producer": "balance_service", "event_type": event_type,
                "actor": "synthetic-adapter", "payload": payload,
                "event_id": "evt_bal_" + "1" * 32,
                "occurred_at": "2026-12-15T10:00:00.000000+00:00", "event_version": 1}
        with pytest.raises(RpcError) as excinfo:
            await log.append(ctx(cfg, Role.BALANCE), args)
        assert excinfo.value.code == "bad_request"
        assert log.db.execute("SELECT COUNT(*) FROM trusted_events").fetchone()[0] == 0
        good = GOOD_RECORDED if event_type == R else GOOD_HELD
        assert (await log.append(ctx(cfg, Role.BALANCE), {**args, "payload": good}))["seq"] == 1
        # Only the Balance producer may write them at all.
        with pytest.raises(RpcError) as excinfo:
            await log.append(ctx(cfg, Role.DASH), {**args, "payload": good,
                                                   "event_id": "evt_bal_" + "2" * 32})
        assert excinfo.value.code == "denied"
    finally:
        log.db.close()


# --------------------------------------------------------------------------
# Schema
# --------------------------------------------------------------------------


def test_current_balance_keeps_external_receipt_guards_after_restart(tmp_path):
    path = tmp_path / "balance.db"
    store = BalanceStore(path)
    store.define_asset(OWNER, ASSET)
    store.open_account(OWNER, "wallet-x", asset_code=ASSET, owner_ref="someone")
    store.issue(OWNER, "fund-x", asset_code=ASSET, amount=7, to_account_id="wallet-x",
                funding_ref="funding-x")
    before = [tuple(r) for r in store.db.execute("SELECT * FROM operations ORDER BY seq")]
    store.close()

    reopened = BalanceStore(path)
    try:
        assert reopened.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 7
        for table in EXTERNAL_TABLES:
            assert reopened.db.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0] == 0
        triggers = {r[0] for r in reopened.db.execute(
            "SELECT name FROM sqlite_master WHERE type = 'trigger'")}
        for table in (*EXTERNAL_TABLES, "external_reservation_floor"):
            assert {f"{table}_no_replace", f"{table}_rowid_positive"} <= triggers, table
        assert [tuple(r) for r in reopened.db.execute(
            "SELECT * FROM operations ORDER BY seq")] == before
        assert reopened.verify()["ok"] is True
        register_external_source(reopened, OWNER, "src-main", namespace="synthbank")
    finally:
        reopened.close()
    reader = BalanceStore.open_read_only(path)
    try:
        with pytest.raises(NotAuthorized):
            register_external_source(reader, OWNER, "src-2", namespace="synthbank")
        with pytest.raises(NotAuthorized):
            observe(reader)
    finally:
        reader.close()


def test_operations_legal_before_version_7_stay_valid_and_replayable(tmp_path, monkeypatch):
    """Version 6 did not reserve the external-income names. Operations that
    used them then stay valid after the upgrade and replay idempotently;
    only new uses are refused."""
    from services.balance_service import store as store_module

    path = tmp_path / "balance.db"
    store = BalanceStore(path)
    store.define_asset(OWNER, ASSET)
    for account_id, owner in (("wallet-x", "someone"), ("wallet-y", "someone-else")):
        store.open_account(OWNER, account_id, asset_code=ASSET, owner_ref=owner)
    with transaction(store.db) as conn:
        conn.execute("DROP TRIGGER operations_external_credit_gate")
        conn.execute("DROP TRIGGER operations_seq_above_floor")
        conn.execute("DROP TABLE external_reservation_floor")
    someone = TrustedCaller("someone")

    def legacy_issue(s):
        return s.issue(OWNER, "legacy-issue", asset_code=ASSET, amount=100,
                       to_account_id="wallet-x", funding_ref="external:legacy-1",
                       category=EXTERNAL_INCOME_CATEGORY,
                       refs={EXTERNAL_REF_RECEIPT: "legacy-receipt-1"})

    def legacy_transfer(s):
        return s.transfer(someone, "legacy-transfer", from_account_id="wallet-x",
                          to_account_id="wallet-y", amount=10,
                          category=f"{EXTERNAL_INCOME_CATEGORY}.sales")

    def legacy_hold(s):
        return s.hold(someone, "legacy-hold", from_account_id="wallet-x",
                      payee_account_id="wallet-y", amount=20, category=EXTERNAL_INCOME_CATEGORY,
                      refs={EXTERNAL_REF_MAPPING: "legacy-map"})

    legacy = {"issue": legacy_issue, "transfer": legacy_transfer, "hold": legacy_hold}
    # Version 6 code did not refuse these names.
    monkeypatch.setattr(store_module, "_refuse_external_reservation", lambda **kwargs: None)
    originals = {name: call(store) for name, call in legacy.items()}
    monkeypatch.undo()
    _finish_historical_fixture(store)
    store.close()

    upgraded = BalanceStore(path)
    try:
        assert upgraded.db.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION == 7
        assert_verified(upgraded)
        # Lost replies of historic requests are recovered unchanged.
        for name, call in legacy.items():
            assert call(upgraded) == originals[name], name
        # A historic hold can still be settled; the capture keeps its category.
        captured = upgraded.capture(someone, "legacy-capture",
                                    hold_id=originals["hold"]["hold_id"], amount=5)
        assert captured["category"] == EXTERNAL_INCOME_CATEGORY
        assert_verified(upgraded)

        before = snapshot(upgraded)
        for call in (
            lambda: upgraded.issue(OWNER, "new-issue", asset_code=ASSET, amount=1,
                                   to_account_id="wallet-x", funding_ref="external:legacy-2"),
            lambda: upgraded.issue(OWNER, "new-issue", asset_code=ASSET, amount=1,
                                   to_account_id="wallet-x", funding_ref="funding-2",
                                   category=EXTERNAL_INCOME_CATEGORY),
            lambda: upgraded.transfer(someone, "new-transfer", from_account_id="wallet-x",
                                      to_account_id="wallet-y", amount=1,
                                      category=EXTERNAL_INCOME_CATEGORY),
            lambda: upgraded.hold(someone, "new-hold", from_account_id="wallet-x",
                                  payee_account_id="wallet-y", amount=1,
                                  refs={EXTERNAL_REF_RECEIPT: "x"}),
        ):
            with pytest.raises(NotAuthorized):
                call()
        # A different request under a historic id is a conflict, as before.
        with pytest.raises(IdempotencyConflict):
            upgraded.issue(OWNER, "legacy-issue", asset_code=ASSET, amount=101,
                           to_account_id="wallet-x", funding_ref="external:legacy-1",
                           category=EXTERNAL_INCOME_CATEGORY,
                           refs={EXTERNAL_REF_RECEIPT: "legacy-receipt-1"})
        assert snapshot(upgraded) == before

        # A reserved operation written after the upgrade (simulated by
        # bypassing the Python refusal) is flagged; a reserved issuance is
        # refused by the database itself.
        monkeypatch.setattr(store_module, "_refuse_external_reservation", lambda **kwargs: None)
        late = upgraded.transfer(someone, "late-transfer", from_account_id="wallet-x",
                                 to_account_id="wallet-y", amount=1,
                                 category=EXTERNAL_INCOME_CATEGORY)
        with pytest.raises(sqlite3.DatabaseError):
            upgraded.issue(OWNER, "late-issue", asset_code=ASSET, amount=1,
                           to_account_id="wallet-x", funding_ref="external:late",
                           category=EXTERNAL_INCOME_CATEGORY)
        monkeypatch.undo()
        assert upgraded.verify()["problems"] == [
            f"operation {late['operation_id']}: uses the external-income reservation "
            f"without a credited receipt",
        ]
        # Nor can a new reserved operation hide at or below the legacy floor
        # (here: the legacy operations' seqs) by choosing its seq.
        floor = upgraded.db.execute(
            "SELECT legacy_max_seq FROM external_reservation_floor").fetchone()[0]
        assert floor >= 3
        before = snapshot(upgraded)
        for seq in (floor, 1, 0, -1):
            with pytest.raises(sqlite3.DatabaseError):
                _forge_reserved_operation(upgraded, seq, late["operation_id"])
        assert snapshot(upgraded) == before
    finally:
        upgraded.close()


def _forge_reserved_operation(store, seq, like_operation_id):
    """Code that writes a reserved (non-issue) operation row directly, with
    an explicit seq (the transaction plans never choose one)."""
    with transaction(store.db) as conn:
        conn.execute(
            "INSERT INTO operations (seq, operation_id, initiator, request_id, request_digest, "
            "op_type, category, actor, asset_code, amount, payer_account_id, payee_account_id, "
            "hold_id, posting_id, funding_ref, compensates_operation_id, refs, created_at, "
            "receipt) SELECT ?, 'op_forged_' || ?, initiator, 'forged-' || ?, request_digest, "
            "op_type, ?, actor, asset_code, amount, payer_account_id, payee_account_id, "
            "hold_id, NULL, funding_ref, NULL, refs, created_at, receipt "
            "FROM operations WHERE operation_id = ?",
            (seq, str(seq), str(seq), EXTERNAL_INCOME_CATEGORY, like_operation_id),
        )


@pytest.mark.parametrize("seq", [0, -1, -(2**40)])
def test_a_new_operation_cannot_take_a_seq_at_or_below_the_floor(store, seq):
    """Verification exempts operations at or below the reservation floor as
    legacy; SQLite would accept an explicit zero or negative seq, so the
    database refuses any new operation stored there."""
    assert store.db.execute(
        "SELECT legacy_max_seq FROM external_reservation_floor").fetchone()[0] == 0
    op = store.issue(OWNER, "fund-bob", asset_code=ASSET, amount=5, to_account_id="wallet-bob",
                     funding_ref="owner-funding-bob")
    transfer = store.transfer(TrustedCaller("agent-bob"), "t-1", from_account_id="wallet-bob",
                              to_account_id="wallet-alice", amount=1)
    before = snapshot(store)
    with pytest.raises(sqlite3.DatabaseError):
        _forge_reserved_operation(store, seq, transfer["operation_id"])
    assert snapshot(store) == before
    assert op["operation_id"] != transfer["operation_id"]
    assert_verified(store)


def test_funding_reference_lookups_in_any_asset_use_an_index(store):
    """Every reserved credit looks its funding reference up in any asset,
    under the write lock: a non-unique partial index serves it (legacy
    cross-asset reuse stays representable)."""
    plan = " ".join(str(tuple(r)) for r in store.db.execute(
        "EXPLAIN QUERY PLAN SELECT 1 FROM operations WHERE op_type = 'issue' "
        "AND funding_ref = ? LIMIT 1", ("external:xr_" + "0" * 32,)))
    assert "ix_operations_issue_funding_ref" in plan
    unique = store.db.execute(
        "SELECT \"unique\" FROM pragma_index_list('operations') "
        "WHERE name = 'ix_operations_issue_funding_ref'").fetchone()
    assert unique is not None and unique[0] == 0
