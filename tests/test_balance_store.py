"""Balance & Transactions, Phase 1: local monetary store.

Everything is synthetic: generated ids, a fictional asset code, invented
principals. No network, no other service is started. Caller contexts are
synthetic TrustedCaller values; the store trusts them by design (verified
identity belongs to a future service boundary), so these tests show the
store's own scoping rules, not authentication.
"""

from __future__ import annotations

import json
import random
import sqlite3
import threading
from decimal import Decimal

import pytest

from common.dbutil import transaction
from services.balance_service import outbox
from services.balance_service.amounts import (
    DEFAULT_PRECISION,
    SQLITE_INT_MAX,
    check_amount,
    checked_add,
    format_subunits,
    to_subunits,
)
from services.balance_service.errors import (
    AmountError,
    CompensationRefused,
    DuplicateFunding,
    HoldNotOpen,
    IdempotencyConflict,
    InsufficientFunds,
    InvalidRequest,
    NotAuthorized,
    NotFound,
    SchemaError,
    SetupConflict,
    SupplyLimitExceeded,
)
from services.balance_service.store import (
    CAP_CORRECT,
    CAP_ISSUE,
    CAP_SETUP,
    CAP_SYSTEM,
    BalanceStore,
    TrustedCaller,
    issuance_account_id,
)

ASSET = "SYNTH"
UNIT = 10**9
ISSUANCE = issuance_account_id(ASSET)

ADMIN = TrustedCaller(
    "synthetic-owner",
    capabilities=frozenset({CAP_SETUP, CAP_ISSUE, CAP_CORRECT, CAP_SYSTEM}),
)
FUNDER = TrustedCaller(
    "synthetic-funding-system", actor="synthetic-owner", capabilities=frozenset({CAP_ISSUE}),
)
ALICE = TrustedCaller("agent-alice")
BOB = TrustedCaller("agent-bob")
SERVICE = TrustedCaller("synthetic-service")

BAD_AMOUNTS = [1.0, 0.5, True, False, Decimal("1"), "1", None, 0, -1, 2**63, 10**30]


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------


@pytest.fixture
def db_path(tmp_path):
    return tmp_path / "balance" / "balance.db"


@pytest.fixture
def store(db_path):
    s = BalanceStore(db_path)
    yield s
    s.close()


def setup_ledger(store: BalanceStore, *, max_supply: int = SQLITE_INT_MAX) -> None:
    store.define_asset(ADMIN, ASSET, max_supply=max_supply)
    store.open_account(ADMIN, "wallet-alice", asset_code=ASSET, owner_ref="agent-alice")
    store.open_account(ADMIN, "wallet-bob", asset_code=ASSET, owner_ref="agent-bob")
    store.open_account(
        ADMIN, "svc-revenue", asset_code=ASSET, owner_ref="synthetic-service", kind="system",
    )


@pytest.fixture
def ledger(store):
    setup_ledger(store)
    return store


def fund(store: BalanceStore, account: str, amount: int, ref: str) -> dict:
    return store.issue(
        FUNDER, f"fund-{ref}", asset_code=ASSET, amount=amount,
        to_account_id=account, funding_ref=ref,
    )


def bal(store: BalanceStore, account: str) -> tuple[int, int, int]:
    b = store.get_balance(ADMIN, account)
    return b["posted"], b["held"], b["available"]


TABLES = ("operations", "postings", "posting_lines", "holds", "audit_outbox")


def counts(store: BalanceStore) -> dict[str, int]:
    return {t: store.db.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0] for t in TABLES}


def state(store: BalanceStore) -> dict:
    """Everything that a failed operation must leave untouched."""
    return {
        "counts": counts(store),
        "balances": [
            tuple(r) for r in store.db.execute(
                "SELECT account_id, posted, held, last_operation_id FROM balances "
                "ORDER BY account_id"
            )
        ],
        "holds": [
            tuple(r) for r in store.db.execute(
                "SELECT hold_id, status, captured_amount, released_amount FROM holds "
                "ORDER BY hold_id"
            )
        ],
    }


def assert_verified(store: BalanceStore) -> dict:
    report = store.verify()
    assert report["ok"], report["problems"]
    return report


def assert_invariants(store: BalanceStore, expected_supply: int) -> None:
    circulating = 0
    for row in store.db.execute("SELECT account_id, kind, posted, held FROM balances"):
        assert type(row["posted"]) is int and type(row["held"]) is int
        if row["kind"] == "issuance":
            assert row["posted"] == -expected_supply and row["held"] == 0
        else:
            assert row["posted"] >= 0, row["account_id"]
            assert 0 <= row["held"] <= row["posted"], row["account_id"]
            circulating += row["posted"]
    assert circulating == expected_supply


def install(store: BalanceStore, *statements: str) -> None:
    with transaction(store.db) as conn:
        for statement in statements:
            conn.execute(statement)


# --------------------------------------------------------------------------
# Exact integer amounts and precision
# --------------------------------------------------------------------------


def test_default_precision_is_nine_decimal_places():
    assert DEFAULT_PRECISION == 9
    assert to_subunits("1", 9) == UNIT == 1_000_000_000
    assert to_subunits("0.000000001", 9) == 1
    assert to_subunits("12.5", 9) == 12_500_000_000
    assert to_subunits("1.000000000000", 9) == UNIT  # trailing zeros are exact
    assert format_subunits(1, 9) == "0.000000001"
    assert format_subunits(12_500_000_000, 9) == "12.500000000"
    assert format_subunits(-5, 0) == "-5"


@pytest.mark.parametrize(
    "text", ["0.0000000001", "1.0000000005", "-1", "1.", ".5", "", " 1", "1e3", "NaN", "01"],
)
def test_conversion_never_rounds_or_guesses(text):
    with pytest.raises(AmountError):
        to_subunits(text, 9)


def test_conversion_rejects_non_strings():
    for value in (1, 1.0, Decimal("1"), None):
        with pytest.raises(AmountError):
            to_subunits(value, 9)


@pytest.mark.parametrize("value", BAD_AMOUNTS)
def test_check_amount_rejects_anything_but_an_exact_positive_int64(value):
    with pytest.raises(AmountError):
        check_amount(value)


def test_check_amount_bounds_and_checked_arithmetic():
    assert check_amount(1) == 1
    assert check_amount(SQLITE_INT_MAX) == SQLITE_INT_MAX
    assert check_amount(0, allow_zero=True) == 0
    assert checked_add(SQLITE_INT_MAX - 1, 1) == SQLITE_INT_MAX
    with pytest.raises(AmountError):
        checked_add(SQLITE_INT_MAX, 1)
    with pytest.raises(AmountError):
        checked_add(-(2**63), -1)


def test_asset_precision_is_configurable_and_immutable(store, db_path):
    assert store.define_asset(ADMIN, ASSET)["precision"] == 9
    assert store.define_asset(ADMIN, "CENTS", precision=2)["precision"] == 2
    assert store.define_asset(ADMIN, ASSET)["created"] is False

    with pytest.raises(SetupConflict):
        store.define_asset(ADMIN, ASSET, precision=6)
    with pytest.raises(SetupConflict):
        store.define_asset(ADMIN, ASSET, max_supply=10)
    with pytest.raises(sqlite3.DatabaseError):
        install(store, "UPDATE assets SET precision = 2 WHERE asset_code = 'SYNTH'")
    for bad in (-1, 19, 9.0, True, "9"):
        with pytest.raises(AmountError):
            store.define_asset(ADMIN, "OTHER", precision=bad)

    six = BalanceStore(db_path.parent / "six.db", default_precision=6)
    try:
        assert six.define_asset(ADMIN, ASSET)["precision"] == 6
    finally:
        six.close()


# --------------------------------------------------------------------------
# Setup and zero opening balances
# --------------------------------------------------------------------------


def test_new_wallet_starts_at_zero_and_cannot_spend(ledger):
    assert bal(ledger, "wallet-alice") == (0, 0, 0)
    assert bal(ledger, ISSUANCE) == (0, 0, 0)
    before = state(ledger)

    with pytest.raises(InsufficientFunds):
        ledger.transfer(ALICE, "t-1", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=1)
    with pytest.raises(InsufficientFunds):
        ledger.hold(ALICE, "h-1", from_account_id="wallet-alice",
                    payee_account_id="svc-revenue", amount=1)

    assert state(ledger) == before
    report = assert_verified(ledger)
    assert report["assets"][ASSET]["supply"] == 0


def test_setup_requires_the_setup_capability_and_is_immutable(ledger):
    with pytest.raises(NotAuthorized):
        ledger.define_asset(ALICE, "MINE")
    with pytest.raises(NotAuthorized):
        ledger.open_account(ALICE, "wallet-x", asset_code=ASSET, owner_ref="agent-alice")
    with pytest.raises(SetupConflict):
        ledger.open_account(ADMIN, "wallet-alice", asset_code=ASSET, owner_ref="agent-bob")
    with pytest.raises(InvalidRequest):
        ledger.open_account(ADMIN, ISSUANCE, asset_code=ASSET, owner_ref="SYSTEM")
    with pytest.raises(InvalidRequest):
        ledger.open_account(ADMIN, "fake", asset_code=ASSET, owner_ref="x", kind="issuance")
    with pytest.raises(NotFound):
        ledger.open_account(ADMIN, "wallet-y", asset_code="NOPE", owner_ref="agent-alice")
    again = ledger.open_account(ADMIN, "wallet-alice", asset_code=ASSET, owner_ref="agent-alice")
    assert again["created"] is False and again["posted"] == 0
    with pytest.raises(InvalidRequest):
        TrustedCaller("agent-alice", capabilities=frozenset({"root"}))


# --------------------------------------------------------------------------
# Issuance and supply
# --------------------------------------------------------------------------


def test_issuance_needs_an_authorized_context_and_conserves_supply(ledger):
    with pytest.raises(NotAuthorized):
        ledger.issue(ALICE, "self-fund", asset_code=ASSET, amount=UNIT,
                     to_account_id="wallet-alice", funding_ref="nope")
    with pytest.raises(InvalidRequest):
        ledger.issue(FUNDER, "into-contra", asset_code=ASSET, amount=UNIT,
                     to_account_id=ISSUANCE, funding_ref="contra")

    receipt = fund(ledger, "wallet-alice", 5 * UNIT, "owner-funding-0001")
    assert receipt["op_type"] == "issue"
    assert receipt["initiator"] == "synthetic-funding-system"
    assert receipt["actor"] == "synthetic-owner"
    assert receipt["payer_account_id"] == ISSUANCE
    assert receipt["payee_account_id"] == "wallet-alice"
    assert receipt["funding_ref"] == "owner-funding-0001"
    assert receipt["category"] == "funding"
    assert receipt["amount"] == 5 * UNIT and receipt["created_at"]

    assert bal(ledger, "wallet-alice") == (5 * UNIT, 0, 5 * UNIT)
    assert bal(ledger, ISSUANCE)[0] == -5 * UNIT
    report = assert_verified(ledger)
    assert report["assets"][ASSET]["supply"] == 5 * UNIT
    assert report["assets"][ASSET]["circulating"] == 5 * UNIT


def test_tiny_subunit_amounts_are_exact(ledger):
    fund(ledger, "wallet-alice", to_subunits("0.000000003", 9), "tiny")
    ledger.transfer(ALICE, "tiny-1", from_account_id="wallet-alice",
                    to_account_id="wallet-bob", amount=1)
    assert bal(ledger, "wallet-alice") == (2, 0, 2)
    assert bal(ledger, "wallet-bob") == (1, 0, 1)
    assert format_subunits(bal(ledger, "wallet-bob")[0], 9) == "0.000000001"
    assert assert_verified(ledger)["assets"][ASSET]["supply"] == 3


def test_duplicate_issuance_is_replayed_or_refused(ledger):
    first = fund(ledger, "wallet-alice", UNIT, "funding-A")
    before = state(ledger)

    assert fund(ledger, "wallet-alice", UNIT, "funding-A") == first  # same request
    assert ledger.get_receipt(FUNDER, "fund-funding-A") == first
    with pytest.raises(DuplicateFunding):  # same funding, new request id
        ledger.issue(FUNDER, "another-id", asset_code=ASSET, amount=UNIT,
                     to_account_id="wallet-alice", funding_ref="funding-A")
    with pytest.raises(DuplicateFunding):  # same funding, other initiator
        ledger.issue(ADMIN, "admin-id", asset_code=ASSET, amount=UNIT,
                     to_account_id="wallet-bob", funding_ref="funding-A")
    with pytest.raises(IdempotencyConflict):  # same request id, other payload
        ledger.issue(FUNDER, "fund-funding-A", asset_code=ASSET, amount=2 * UNIT,
                     to_account_id="wallet-alice", funding_ref="funding-A")

    assert state(ledger) == before
    assert assert_verified(ledger)["assets"][ASSET]["supply"] == UNIT


def test_supply_limit_and_int64_overflow_are_refused(store, tmp_path):
    setup_ledger(store, max_supply=10)
    fund(store, "wallet-alice", 10, "cap-1")
    with pytest.raises(SupplyLimitExceeded):
        fund(store, "wallet-bob", 1, "cap-2")

    big = BalanceStore(tmp_path / "big.db")
    try:
        setup_ledger(big)
        fund(big, "wallet-alice", SQLITE_INT_MAX, "max")
        before = state(big)
        with pytest.raises(SupplyLimitExceeded):
            fund(big, "wallet-bob", 1, "one-more")
        with pytest.raises(AmountError):
            fund(big, "wallet-bob", 2**63, "too-big")
        assert state(big) == before
        assert bal(big, "wallet-alice")[0] == SQLITE_INT_MAX
        assert assert_verified(big)["assets"][ASSET]["supply"] == SQLITE_INT_MAX
    finally:
        big.close()


@pytest.mark.parametrize("value", BAD_AMOUNTS)
def test_invalid_amounts_are_refused_by_every_operation(ledger, value):
    fund(ledger, "wallet-alice", 10, "base")
    hold = ledger.hold(ALICE, "h", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=5)
    transfer = ledger.transfer(ALICE, "t", from_account_id="wallet-alice",
                               to_account_id="wallet-bob", amount=1)
    before = state(ledger)

    calls = [
        lambda: ledger.issue(FUNDER, "x1", asset_code=ASSET, amount=value,
                             to_account_id="wallet-alice", funding_ref="x1"),
        lambda: ledger.transfer(ALICE, "x2", from_account_id="wallet-alice",
                                to_account_id="wallet-bob", amount=value),
        lambda: ledger.hold(ALICE, "x3", from_account_id="wallet-alice",
                            payee_account_id="svc-revenue", amount=value),
        lambda: ledger.capture(SERVICE, "x4", hold_id=hold["hold_id"], amount=value),
        lambda: ledger.compensate(ADMIN, "x5", operation_id=transfer["operation_id"],
                                  amount=value),
    ]
    for call in calls:
        with pytest.raises(AmountError):
            call()
    assert state(ledger) == before


# --------------------------------------------------------------------------
# Transfers
# --------------------------------------------------------------------------


def test_transfer_moves_only_available_funds(ledger):
    fund(ledger, "wallet-alice", 10, "t-base")
    receipt = ledger.transfer(ALICE, "pay-bob", from_account_id="wallet-alice",
                              to_account_id="wallet-bob", amount=4,
                              refs={"invoice_ref": "synthetic-inv-1"})
    assert receipt["refs"] == {"invoice_ref": "synthetic-inv-1"}
    assert receipt["initiator"] == receipt["actor"] == "agent-alice"
    assert bal(ledger, "wallet-alice") == (6, 0, 6)
    assert bal(ledger, "wallet-bob") == (4, 0, 4)
    before = state(ledger)

    with pytest.raises(InsufficientFunds):
        ledger.transfer(ALICE, "too-much", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=7)
    with pytest.raises(NotAuthorized):
        ledger.transfer(BOB, "steal", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=1)
    with pytest.raises(InvalidRequest):
        ledger.transfer(ALICE, "burn", from_account_id="wallet-alice",
                        to_account_id=ISSUANCE, amount=1)
    with pytest.raises(InvalidRequest):
        ledger.transfer(ADMIN, "mint", from_account_id=ISSUANCE,
                        to_account_id="wallet-alice", amount=1)
    with pytest.raises(InvalidRequest):
        ledger.transfer(ALICE, "self", from_account_id="wallet-alice",
                        to_account_id="wallet-alice", amount=1)
    with pytest.raises(NotFound):
        ledger.transfer(ALICE, "nobody", from_account_id="wallet-alice",
                        to_account_id="wallet-nobody", amount=1)
    with pytest.raises(InvalidRequest):  # malformed request id
        ledger.transfer(ALICE, "has space", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=1)
    with pytest.raises(InvalidRequest):
        ledger.transfer(ALICE, "refs", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=1, refs={"note": "free text!"})
    assert state(ledger) == before
    assert_verified(ledger)


def test_assets_never_mix(ledger):
    ledger.define_asset(ADMIN, "OTHER", precision=2)
    ledger.open_account(ADMIN, "other-alice", asset_code="OTHER", owner_ref="agent-alice")
    fund(ledger, "wallet-alice", 10, "mix")
    with pytest.raises(InvalidRequest):
        ledger.transfer(ALICE, "cross", from_account_id="wallet-alice",
                        to_account_id="other-alice", amount=1)
    with pytest.raises(InvalidRequest):
        ledger.issue(FUNDER, "cross-issue", asset_code=ASSET, amount=1,
                     to_account_id="other-alice", funding_ref="cross")
    report = assert_verified(ledger)
    assert report["assets"]["OTHER"]["supply"] == 0


# --------------------------------------------------------------------------
# Holds, capture, void
# --------------------------------------------------------------------------


def test_a_hold_is_counted_once_and_moves_no_money(ledger):
    fund(ledger, "wallet-alice", 10, "h-base")
    postings_before = counts(ledger)["postings"]
    hold = ledger.hold(ALICE, "hold-1", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=4)
    assert hold["posting_id"] is None and hold["hold_id"]
    assert counts(ledger)["postings"] == postings_before
    assert bal(ledger, "wallet-alice") == (10, 4, 6)
    assert bal(ledger, "svc-revenue") == (0, 0, 0)

    with pytest.raises(InsufficientFunds):
        ledger.transfer(ALICE, "over", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=7)
    ledger.transfer(ALICE, "rest", from_account_id="wallet-alice",
                    to_account_id="wallet-bob", amount=6)
    assert bal(ledger, "wallet-alice") == (4, 4, 0)
    with pytest.raises(InsufficientFunds):
        ledger.hold(ALICE, "hold-2", from_account_id="wallet-alice",
                    payee_account_id="svc-revenue", amount=1)
    assert_verified(ledger)


def test_partial_capture_releases_the_rest_and_is_terminal(ledger):
    fund(ledger, "wallet-alice", 10, "c-base")
    hold = ledger.hold(ALICE, "hold-c", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=4)

    captured = ledger.capture(SERVICE, "capture-c", hold_id=hold["hold_id"], amount=3)
    assert captured["amount"] == 3
    assert captured["hold_amount"] == 4 and captured["released_amount"] == 1
    assert captured["payer_account_id"] == "wallet-alice"
    assert captured["payee_account_id"] == "svc-revenue"
    assert bal(ledger, "wallet-alice") == (7, 0, 7)
    assert bal(ledger, "svc-revenue") == (3, 0, 3)
    h = ledger.get_hold(ALICE, hold["hold_id"])
    assert (h["status"], h["captured_amount"], h["released_amount"]) == ("captured", 3, 1)
    assert h["closed_by_operation_id"] == captured["operation_id"]
    before = state(ledger)

    # Same request: original receipt. New request: refused, terminal.
    assert ledger.capture(SERVICE, "capture-c", hold_id=hold["hold_id"], amount=3) == captured
    with pytest.raises(HoldNotOpen):
        ledger.capture(SERVICE, "capture-again", hold_id=hold["hold_id"], amount=1)
    with pytest.raises(HoldNotOpen):
        ledger.void(SERVICE, "void-after", hold_id=hold["hold_id"])
    with pytest.raises(IdempotencyConflict):
        ledger.capture(SERVICE, "capture-c", hold_id=hold["hold_id"], amount=2)
    assert state(ledger) == before
    assert_verified(ledger)


def test_full_capture_and_over_capture(ledger):
    fund(ledger, "wallet-alice", 10, "f-base")
    hold = ledger.hold(ALICE, "hold-f", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=4)
    with pytest.raises(AmountError):
        ledger.capture(SERVICE, "over", hold_id=hold["hold_id"], amount=5)
    assert ledger.get_hold(ADMIN, hold["hold_id"])["status"] == "open"
    receipt = ledger.capture(SERVICE, "full", hold_id=hold["hold_id"], amount=4)
    assert receipt["released_amount"] == 0
    assert bal(ledger, "wallet-alice") == (6, 0, 6)
    assert bal(ledger, "svc-revenue") == (4, 0, 4)
    assert_verified(ledger)


def test_void_releases_the_whole_hold_and_is_terminal(ledger):
    fund(ledger, "wallet-alice", 10, "v-base")
    hold = ledger.hold(ALICE, "hold-v", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=4)
    voided = ledger.void(ALICE, "void-v", hold_id=hold["hold_id"])
    assert voided["amount"] == 4 and voided["posting_id"] is None
    assert bal(ledger, "wallet-alice") == (10, 0, 10)
    assert bal(ledger, "svc-revenue") == (0, 0, 0)
    before = state(ledger)
    assert ledger.void(ALICE, "void-v", hold_id=hold["hold_id"]) == voided
    with pytest.raises(HoldNotOpen):
        ledger.capture(SERVICE, "late-capture", hold_id=hold["hold_id"], amount=1)
    assert state(ledger) == before
    assert_verified(ledger)


def test_only_related_callers_can_settle_a_hold(ledger):
    fund(ledger, "wallet-alice", 10, "rel")
    hold = ledger.hold(ALICE, "hold-r", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=2)
    with pytest.raises(NotAuthorized):
        ledger.capture(BOB, "bob-capture", hold_id=hold["hold_id"], amount=2)
    with pytest.raises(NotAuthorized):
        ledger.void(BOB, "bob-void", hold_id=hold["hold_id"])
    with pytest.raises(NotFound):
        ledger.void(ADMIN, "missing", hold_id="hld_missing")
    assert ledger.get_hold(ADMIN, hold["hold_id"])["status"] == "open"


def test_foundation_for_a_fixed_price_purchase(ledger):
    """hold -> capture with a stable request id and a result reference;
    no purchase endpoint or orchestration exists."""
    fund(ledger, "wallet-alice", 100, "purchase-base")
    hold = ledger.hold(
        TrustedCaller("synthetic-service", capabilities=frozenset({CAP_SYSTEM})),
        "order-0001-hold", from_account_id="wallet-alice", payee_account_id="svc-revenue",
        amount=25, category="service.purchase", refs={"offer_ref": "synthetic-offer-1"},
    )
    captured = ledger.capture(
        SERVICE, "order-0001-capture", hold_id=hold["hold_id"], amount=25,
        refs={"result_ref": "synthetic-result-1"},
    )
    assert captured["category"] == "service.purchase"
    assert captured["refs"] == {"result_ref": "synthetic-result-1"}
    assert ledger.get_operation(ALICE, captured["operation_id"]) == captured
    assert ledger.get_operation(SERVICE, captured["operation_id"]) == captured
    assert bal(ledger, "wallet-alice") == (75, 0, 75)
    assert_verified(ledger)


# --------------------------------------------------------------------------
# Idempotency
# --------------------------------------------------------------------------


def test_request_ids_are_scoped_to_the_initiator_and_bound_to_the_request(ledger):
    fund(ledger, "wallet-alice", 10, "idem-a")
    fund(ledger, "wallet-bob", 10, "idem-b")
    first = ledger.transfer(ALICE, "req-1", from_account_id="wallet-alice",
                            to_account_id="wallet-bob", amount=1)
    before = state(ledger)

    assert ledger.transfer(ALICE, "req-1", from_account_id="wallet-alice",
                           to_account_id="wallet-bob", amount=1) == first
    for kwargs in (
        {"amount": 2, "to_account_id": "wallet-bob"},
        {"amount": 1, "to_account_id": "svc-revenue"},
        {"amount": 1, "to_account_id": "wallet-bob", "category": "gift"},
        {"amount": 1, "to_account_id": "wallet-bob", "refs": {"a": "b"}},
    ):
        with pytest.raises(IdempotencyConflict):
            ledger.transfer(ALICE, "req-1", from_account_id="wallet-alice", **kwargs)
    with pytest.raises(IdempotencyConflict):  # same id, another operation type
        ledger.hold(ALICE, "req-1", from_account_id="wallet-alice",
                    payee_account_id="wallet-bob", amount=1)
    with pytest.raises(IdempotencyConflict):  # same initiator, other recorded actor
        ledger.transfer(TrustedCaller("agent-alice", actor="someone-else"), "req-1",
                        from_account_id="wallet-alice", to_account_id="wallet-bob", amount=1)
    assert state(ledger) == before

    # Another initiator has its own request id space.
    other = ledger.transfer(BOB, "req-1", from_account_id="wallet-bob",
                            to_account_id="wallet-alice", amount=1)
    assert other["operation_id"] != first["operation_id"]
    assert_verified(ledger)


def test_refused_requests_are_not_recorded_and_can_be_retried(ledger):
    with pytest.raises(InsufficientFunds):
        ledger.transfer(ALICE, "later", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=5)
    with pytest.raises(NotFound):
        ledger.get_receipt(ALICE, "later")
    fund(ledger, "wallet-alice", 5, "later-fund")
    receipt = ledger.transfer(ALICE, "later", from_account_id="wallet-alice",
                              to_account_id="wallet-bob", amount=5)
    assert ledger.get_receipt(ALICE, "later") == receipt


# --------------------------------------------------------------------------
# Corrections
# --------------------------------------------------------------------------


def test_corrections_are_referenced_compensating_postings(ledger):
    fund(ledger, "wallet-alice", 10, "comp")
    transfer = ledger.transfer(ALICE, "mistake", from_account_id="wallet-alice",
                               to_account_id="wallet-bob", amount=4)
    original_lines = [tuple(r) for r in ledger.db.execute(
        "SELECT * FROM posting_lines WHERE posting_id = ?", (transfer["posting_id"],))]

    with pytest.raises(NotAuthorized):
        ledger.compensate(ALICE, "self-correct", operation_id=transfer["operation_id"], amount=1)

    c1 = ledger.compensate(ADMIN, "fix-1", operation_id=transfer["operation_id"], amount=3,
                           refs={"ticket_ref": "synthetic-ticket-1"})
    assert c1["compensates_operation_id"] == transfer["operation_id"]
    assert (c1["payer_account_id"], c1["payee_account_id"]) == ("wallet-bob", "wallet-alice")
    assert bal(ledger, "wallet-alice") == (9, 0, 9)
    assert bal(ledger, "wallet-bob") == (1, 0, 1)

    with pytest.raises(CompensationRefused):
        ledger.compensate(ADMIN, "fix-2", operation_id=transfer["operation_id"], amount=2)
    ledger.compensate(ADMIN, "fix-3", operation_id=transfer["operation_id"], amount=1)
    with pytest.raises(CompensationRefused):
        ledger.compensate(ADMIN, "fix-4", operation_id=transfer["operation_id"], amount=1)
    with pytest.raises(CompensationRefused):
        ledger.compensate(ADMIN, "fix-5", operation_id=c1["operation_id"], amount=1)

    # The original entry is untouched.
    assert [tuple(r) for r in ledger.db.execute(
        "SELECT * FROM posting_lines WHERE posting_id = ?", (transfer["posting_id"],)
    )] == original_lines
    assert_verified(ledger)


def test_a_correction_cannot_create_debt(ledger):
    fund(ledger, "wallet-alice", 10, "debt")
    transfer = ledger.transfer(ALICE, "to-bob", from_account_id="wallet-alice",
                               to_account_id="wallet-bob", amount=10)
    ledger.transfer(BOB, "bob-spends", from_account_id="wallet-bob",
                    to_account_id="svc-revenue", amount=10)
    before = state(ledger)
    with pytest.raises(InsufficientFunds):
        ledger.compensate(ADMIN, "claw-back", operation_id=transfer["operation_id"], amount=10)
    assert state(ledger) == before
    assert bal(ledger, "wallet-bob") == (0, 0, 0)

    # Held funds are not available to a correction either.
    fund(ledger, "wallet-bob", 5, "debt-2")
    t2 = ledger.transfer(BOB, "to-alice", from_account_id="wallet-bob",
                         to_account_id="wallet-alice", amount=5)
    ledger.hold(ALICE, "alice-hold", from_account_id="wallet-alice",
                payee_account_id="svc-revenue", amount=5)
    with pytest.raises(InsufficientFunds):
        ledger.compensate(ADMIN, "claw-held", operation_id=t2["operation_id"], amount=1)
    assert_verified(ledger)


def test_compensating_an_issuance_retires_that_supply(ledger):
    issue = fund(ledger, "wallet-alice", 10, "retire")
    ledger.compensate(ADMIN, "retire-4", operation_id=issue["operation_id"], amount=4)
    assert bal(ledger, "wallet-alice") == (6, 0, 6)
    assert bal(ledger, ISSUANCE)[0] == -6
    assert assert_verified(ledger)["assets"][ASSET]["supply"] == 6

    hold = ledger.hold(ALICE, "nc-hold", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=1)
    with pytest.raises(CompensationRefused):
        ledger.compensate(ADMIN, "nc", operation_id=hold["operation_id"], amount=1)


# --------------------------------------------------------------------------
# Immutable history and database-level backstops
# --------------------------------------------------------------------------


def _some_history(ledger) -> None:
    fund(ledger, "wallet-alice", 10, "hist")
    ledger.transfer(ALICE, "hist-t", from_account_id="wallet-alice",
                    to_account_id="wallet-bob", amount=2)
    hold = ledger.hold(ALICE, "hist-h", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=3)
    ledger.capture(SERVICE, "hist-c", hold_id=hold["hold_id"], amount=2)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE posting_lines SET amount = amount + 1",
        "UPDATE posting_lines SET account_id = 'wallet-bob'",
        "DELETE FROM posting_lines",
        "UPDATE postings SET created_at = ''",
        "DELETE FROM postings",
        "UPDATE operations SET amount = 1",
        "UPDATE operations SET receipt = '{}'",
        "DELETE FROM operations",
        "UPDATE holds SET amount = 1",
        "UPDATE holds SET status = 'open', captured_amount = 0, released_amount = 0, "
        "closed_by_operation_id = NULL, closed_at = NULL WHERE status != 'open'",
        "DELETE FROM holds",
        "UPDATE accounts SET kind = 'system'",
        "UPDATE accounts SET owner_ref = 'agent-bob'",
        "DELETE FROM accounts",
        "UPDATE assets SET precision = 2",
        "UPDATE assets SET max_supply = 1",
        "DELETE FROM assets",
        "UPDATE balances SET kind = 'issuance'",
        "DELETE FROM balances",
        "UPDATE audit_outbox SET payload = '{}'",
        "DELETE FROM audit_outbox",
    ],
)
def test_history_cannot_be_edited_or_deleted(ledger, statement):
    _some_history(ledger)
    before = state(ledger)
    with pytest.raises(sqlite3.DatabaseError):
        install(ledger, statement)
    assert state(ledger) == before
    assert_verified(ledger)


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE balances SET posted = -1 WHERE account_id = 'wallet-alice'",
        "UPDATE balances SET held = posted + 1 WHERE account_id = 'wallet-alice'",
        "UPDATE balances SET held = -1 WHERE account_id = 'wallet-alice'",
        "UPDATE balances SET posted = 1.5 WHERE account_id = 'wallet-alice'",
        # SQLite turns an overflowing integer expression into a REAL.
        "UPDATE balances SET posted = posted + 9223372036854775807 WHERE account_id = 'wallet-alice'",
        "UPDATE balances SET posted = 1 WHERE account_id = 'issuance:SYNTH'",
        "INSERT INTO posting_lines (posting_id, account_id, asset_code, side, amount) "
        "SELECT posting_id, 'wallet-bob', 'SYNTH', 'credit', 0 FROM postings LIMIT 1",
        "INSERT INTO posting_lines (posting_id, account_id, asset_code, side, amount) "
        "SELECT posting_id, 'wallet-bob', 'SYNTH', 'credit', 2.5 FROM postings LIMIT 1",
        "INSERT INTO holds (hold_id, operation_id, account_id, payee_account_id, asset_code, "
        "amount, initiator, status, created_at) SELECT 'h-x', operation_id, 'wallet-alice', "
        "'svc-revenue', 'SYNTH', 1, 'x', 'captured', '' FROM operations LIMIT 1",
    ],
)
def test_schema_backstops_refuse_negative_fractional_or_overflowing_values(ledger, statement):
    _some_history(ledger)
    before = state(ledger)
    with pytest.raises(sqlite3.IntegrityError):
        install(ledger, statement)
    assert state(ledger) == before
    assert_verified(ledger)


def test_verify_detects_drift_and_forged_rows(ledger):
    _some_history(ledger)
    assert_verified(ledger)

    install(ledger, "UPDATE balances SET posted = posted + 1 WHERE account_id = 'wallet-bob'")
    report = ledger.verify()
    assert not report["ok"]
    assert any("wallet-bob: posted" in p for p in report["problems"])
    install(ledger, "UPDATE balances SET posted = posted - 1 WHERE account_id = 'wallet-bob'")
    assert_verified(ledger)

    # A forged extra line (valid on its own) breaks balance and conservation.
    install(
        ledger,
        "INSERT INTO posting_lines (posting_id, account_id, asset_code, side, amount) "
        "SELECT posting_id, 'wallet-bob', 'SYNTH', 'credit', 1 FROM postings LIMIT 1",
    )
    problems = ledger.verify()["problems"]
    assert any("not balanced" in p for p in problems)
    assert any("not conserved" in p for p in problems)


# -- setup events -------------------------------------------------------------
#
# The store refuses to delete or rewrite outbox rows. To simulate a damaged
# database, these tests drop those guards in their own disposable synthetic
# database only. Nothing in the store bypasses them.


SETUP_SOURCES = {
    "asset:SYNTH": "asset SYNTH",
    "account:wallet-alice": "account wallet-alice",
    "account:wallet-bob": "account wallet-bob",
    "account:svc-revenue": "account svc-revenue",
}


def drop_outbox_guards(store: BalanceStore) -> None:
    """Disposable corruption-test fixture only."""
    install(
        store,
        "DROP TRIGGER audit_outbox_no_delete",
        "DROP TRIGGER audit_outbox_content_immutable",
    )


def rewrite_setup_event(store: BalanceStore, source: str, *, payload=None, **columns) -> None:
    drop_outbox_guards(store)
    event_id = outbox.event_id_for(source)
    row = store.db.execute(
        "SELECT payload FROM audit_outbox WHERE event_id = ?", (event_id,)
    ).fetchone()
    assert row is not None
    if payload is not None:
        new = payload(json.loads(row["payload"]))
        columns["payload"] = new if isinstance(new, str) else outbox.canonical(new)
    sets = ", ".join(f"{column} = ?" for column in columns)
    with transaction(store.db) as conn:
        cursor = conn.execute(
            f"UPDATE audit_outbox SET {sets} WHERE event_id = ?", (*columns.values(), event_id)
        )
        assert cursor.rowcount == 1


def _with(**changes):
    return lambda p: {**p, **changes}


def _without(key):
    return lambda p: {k: v for k, v in p.items() if k != key}


def test_verify_accepts_the_setup_events_of_a_clean_ledger(ledger):
    _some_history(ledger)
    report = assert_verified(ledger)
    event_ids = {r[0] for r in ledger.db.execute("SELECT event_id FROM audit_outbox")}
    for source in SETUP_SOURCES:
        assert outbox.event_id_for(source) in event_ids
    # The issuance contra account comes with its asset; it has no event of its own.
    assert outbox.event_id_for(f"account:{ISSUANCE}") not in event_ids
    assert report["events"] == len(SETUP_SOURCES) + report["operations"]


@pytest.mark.parametrize("source", sorted(SETUP_SOURCES))
def test_verify_detects_a_missing_setup_event(ledger, source):
    _some_history(ledger)
    assert_verified(ledger)
    drop_outbox_guards(ledger)
    with transaction(ledger.db) as conn:
        conn.execute(
            "DELETE FROM audit_outbox WHERE event_id = ?", (outbox.event_id_for(source),)
        )
    report = ledger.verify()
    assert not report["ok"]
    assert report["problems"] == [f"{SETUP_SOURCES[source]}: no setup event"]


@pytest.mark.parametrize(
    "source, change",
    [
        ("asset:SYNTH", {"payload": _with(precision=2)}),
        ("asset:SYNTH", {"payload": _with(precision=9.0)}),  # right value, wrong type
        ("asset:SYNTH", {"payload": _with(max_supply=1)}),
        ("asset:SYNTH", {"payload": _with(issuance_account_id="wallet-bob")}),
        ("asset:SYNTH", {"payload": _with(asset_code="OTHER")}),
        ("asset:SYNTH", {"payload": _with(actor="someone-else")}),
        ("asset:SYNTH", {"payload": _without("initiator")}),
        ("asset:SYNTH", {"payload": _with(initiator="")}),
        ("asset:SYNTH", {"event_type": "balance.account_opened"}),
        ("asset:SYNTH", {"actor": "someone-else"}),
        ("asset:SYNTH", {"occurred_at": "2000-01-01T00:00:00.000000+00:00"}),
        ("account:wallet-alice", {"payload": _with(owner_ref="agent-bob")}),
        ("account:wallet-alice", {"payload": _with(kind="system")}),
        ("account:wallet-alice", {"payload": _with(asset_code="OTHER")}),
        ("account:wallet-alice", {"payload": _with(account_id="wallet-bob")}),
        ("account:wallet-alice", {"payload": _with(extra="field")}),
        ("account:wallet-alice", {"payload": lambda p: "not json"}),
        ("account:wallet-alice", {"payload": lambda p: "[]"}),
        ("account:wallet-alice", {"event_type": "balance.asset_defined"}),
        ("account:wallet-alice", {"actor": "someone-else"}),
        ("account:wallet-alice", {"occurred_at": "2000-01-01T00:00:00.000000+00:00"}),
        ("account:svc-revenue", {"payload": _with(kind="agent")}),
    ],
)
def test_verify_detects_a_mismatched_setup_event(ledger, source, change):
    _some_history(ledger)
    rewrite_setup_event(ledger, source, **change)
    report = ledger.verify()
    assert not report["ok"]
    assert report["problems"] == [f"{SETUP_SOURCES[source]}: setup event does not match"]


@pytest.mark.parametrize(
    "event_type, source, payload",
    [
        ("balance.asset_defined", "asset:GHOST", {
            "asset_code": "GHOST", "precision": 9, "max_supply": 10,
            "issuance_account_id": "issuance:GHOST", "initiator": "synthetic-owner",
            "actor": "synthetic-owner"}),
        # A second asset_defined event for an existing asset (other id).
        ("balance.asset_defined", "asset:SYNTH:again", {
            "asset_code": "SYNTH", "precision": 9, "max_supply": SQLITE_INT_MAX,
            "issuance_account_id": ISSUANCE, "initiator": "synthetic-owner",
            "actor": "synthetic-owner"}),
        ("balance.account_opened", "account:wallet-ghost", {
            "account_id": "wallet-ghost", "asset_code": ASSET, "kind": "agent",
            "owner_ref": "agent-ghost", "initiator": "synthetic-owner",
            "actor": "synthetic-owner"}),
        # The issuance account must not have an account_opened event.
        ("balance.account_opened", f"account:{ISSUANCE}", {
            "account_id": ISSUANCE, "asset_code": ASSET, "kind": "issuance",
            "owner_ref": "SYSTEM", "initiator": "synthetic-owner",
            "actor": "synthetic-owner"}),
    ],
)
def test_verify_detects_an_orphan_setup_event(ledger, event_type, source, payload):
    _some_history(ledger)
    with transaction(ledger.db) as conn:  # inserts are not guarded; no bypass needed
        event_id = outbox.enqueue(
            conn, event_type, source_id=source, actor="synthetic-owner",
            payload=payload, occurred_at="2000-01-01T00:00:00.000000+00:00",
        )
    report = ledger.verify()
    assert not report["ok"]
    assert report["problems"] == [f"event {event_id}: no setup record"]


def test_verify_detects_an_event_of_unknown_type(ledger):
    _some_history(ledger)
    with transaction(ledger.db) as conn:
        event_id = outbox.enqueue(
            conn, "balance.mystery", source_id="mystery", actor="synthetic-owner",
            payload={}, occurred_at="2000-01-01T00:00:00.000000+00:00",
        )
    assert ledger.verify()["problems"] == [f"event {event_id}: unknown event type"]


def test_verify_is_read_only(ledger):
    _some_history(ledger)
    rewrite_setup_event(ledger, "asset:SYNTH", payload=_with(precision=2))

    def snapshot():
        return state(ledger), [
            tuple(r) for r in ledger.db.execute("SELECT * FROM audit_outbox ORDER BY stream_seq")
        ]

    before, changes = snapshot(), ledger.db.total_changes
    assert not ledger.verify()["ok"]
    assert snapshot() == before
    assert ledger.db.total_changes == changes
    assert not ledger.db.in_transaction


def test_long_history_beyond_int64_turnover_is_verified_exactly(store, db_path):
    setup_ledger(store)
    fund(store, "wallet-alice", SQLITE_INT_MAX, "huge")
    store.transfer(ALICE, "out", from_account_id="wallet-alice",
                   to_account_id="wallet-bob", amount=SQLITE_INT_MAX)
    store.transfer(BOB, "back", from_account_id="wallet-bob",
                   to_account_id="wallet-alice", amount=SQLITE_INT_MAX)

    # Credits to alice now total 2 * (2**63 - 1): SQL SUM cannot add them up.
    with pytest.raises(sqlite3.DatabaseError, match="overflow"):
        store.db.execute(
            "SELECT SUM(amount) FROM posting_lines WHERE account_id = 'wallet-alice' "
            "AND side = 'credit'"
        ).fetchone()
    assert bal(store, "wallet-alice") == (SQLITE_INT_MAX, 0, SQLITE_INT_MAX)
    assert assert_verified(store)["assets"][ASSET]["supply"] == SQLITE_INT_MAX

    store.close()
    reopened = BalanceStore(db_path)
    try:
        assert bal(reopened, "wallet-alice") == (SQLITE_INT_MAX, 0, SQLITE_INT_MAX)
        assert_verified(reopened)
        with pytest.raises(SupplyLimitExceeded):
            fund(reopened, "wallet-bob", 1, "after-restart")
    finally:
        reopened.close()


# --------------------------------------------------------------------------
# Atomicity under injected failures
# --------------------------------------------------------------------------


@pytest.fixture
def prepared(ledger):
    fund(ledger, "wallet-alice", 10, "prep")
    transfer = ledger.transfer(ALICE, "prep-t", from_account_id="wallet-alice",
                               to_account_id="wallet-bob", amount=3)
    hold = ledger.hold(ALICE, "prep-h", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=2)
    return ledger, {"transfer": transfer, "hold": hold}


OPERATIONS = {
    "transfer": lambda s, ctx: s.transfer(
        ALICE, "inj", from_account_id="wallet-alice", to_account_id="wallet-bob", amount=1),
    "hold": lambda s, ctx: s.hold(
        ALICE, "inj", from_account_id="wallet-alice", payee_account_id="svc-revenue", amount=1),
    "capture": lambda s, ctx: s.capture(
        SERVICE, "inj", hold_id=ctx["hold"]["hold_id"], amount=1),
    "void": lambda s, ctx: s.void(SERVICE, "inj", hold_id=ctx["hold"]["hold_id"]),
    "issue": lambda s, ctx: s.issue(
        FUNDER, "inj", asset_code=ASSET, amount=5, to_account_id="wallet-bob",
        funding_ref="inj-funding"),
    "compensate": lambda s, ctx: s.compensate(
        ADMIN, "inj", operation_id=ctx["transfer"]["operation_id"], amount=1),
}


@pytest.mark.parametrize(
    "op, table, event",
    [
        ("transfer", "audit_outbox", "INSERT"),
        ("transfer", "posting_lines", "INSERT"),
        ("transfer", "balances", "UPDATE"),
        ("transfer", "operations", "INSERT"),
        ("hold", "holds", "INSERT"),
        ("hold", "audit_outbox", "INSERT"),
        ("capture", "holds", "UPDATE"),
        ("capture", "audit_outbox", "INSERT"),
        ("void", "holds", "UPDATE"),
        ("void", "balances", "UPDATE"),
        ("issue", "postings", "INSERT"),
        ("issue", "audit_outbox", "INSERT"),
        ("compensate", "posting_lines", "INSERT"),
        ("compensate", "audit_outbox", "INSERT"),
    ],
)
def test_injected_failure_leaves_no_partial_operation(prepared, op, table, event):
    store, ctx = prepared
    before = state(store)
    install(
        store,
        f"CREATE TRIGGER synthetic_failure BEFORE {event} ON {table} "
        "BEGIN SELECT RAISE(ABORT, 'synthetic failure'); END",
    )
    with pytest.raises(sqlite3.DatabaseError, match="synthetic failure"):
        OPERATIONS[op](store, ctx)
    assert not store.db.in_transaction
    assert state(store) == before
    install(store, "DROP TRIGGER synthetic_failure")
    assert_verified(store)

    # Nothing was recorded under the request id: the same request now succeeds.
    receipt = OPERATIONS[op](store, ctx)
    assert OPERATIONS[op](store, ctx) == receipt
    assert_verified(store)


class FaultyConnection:
    """Wraps the real connection and injects a fault on statements starting
    with `fail_on`. `abandon` imitates SQLite rolling the whole transaction
    back itself (disk full, I/O error). `after_commit` lets COMMIT succeed and
    then loses the response."""

    def __init__(self, real, *, fail_on: str, abandon: bool = False,
                 after_commit: bool = False) -> None:
        self._real = real
        self._fail_on = fail_on.upper()
        self._abandon = abandon
        self._after_commit = after_commit
        self.injected = 0

    def execute(self, sql, *params):
        if sql.lstrip().upper().startswith(self._fail_on):
            self.injected += 1
            if self._after_commit:
                self._real.execute(sql, *params)
                raise ConnectionError("synthetic lost response")
            if self._abandon and self._real.in_transaction:
                self._real.execute("ROLLBACK")
            raise sqlite3.OperationalError("synthetic database failure")
        return self._real.execute(sql, *params)

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.mark.parametrize(
    "fail_on, abandon",
    [("COMMIT", False), ("INSERT INTO AUDIT_OUTBOX", True), ("UPDATE BALANCES", True)],
)
@pytest.mark.parametrize("op", sorted(OPERATIONS))
def test_commit_or_abandoned_transaction_failure_changes_nothing(prepared, op, fail_on, abandon):
    store, ctx = prepared
    before = state(store)
    real = store.db
    faulty = FaultyConnection(real, fail_on=fail_on, abandon=abandon)
    store.db = faulty
    try:
        with pytest.raises(sqlite3.OperationalError, match="synthetic database failure"):
            OPERATIONS[op](store, ctx)
    finally:
        store.db = real
    assert faulty.injected == 1
    assert not real.in_transaction
    assert state(store) == before
    assert_verified(store)
    receipt = OPERATIONS[op](store, ctx)
    assert store.get_receipt(
        {"transfer": ALICE, "hold": ALICE, "capture": SERVICE, "void": SERVICE,
         "issue": FUNDER, "compensate": ADMIN}[op], "inj",
    ) == receipt


# -- interruptions (BaseException, not Exception) ------------------------------


INITIATORS = {"transfer": ALICE, "hold": ALICE, "capture": SERVICE, "void": SERVICE,
              "issue": FUNDER, "compensate": ADMIN}


def assert_retry_commits_once(store: BalanceStore, ctx: dict, op: str, before: dict) -> None:
    """The connection is usable again and the same request commits exactly once."""
    receipt = OPERATIONS[op](store, ctx)
    assert OPERATIONS[op](store, ctx) == receipt
    assert store.get_receipt(INITIATORS[op], "inj") == receipt
    after = counts(store)
    assert after["operations"] == before["counts"]["operations"] + 1
    assert after["audit_outbox"] == before["counts"]["audit_outbox"] + 1
    assert_verified(store)


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("write_event", [False, True])
@pytest.mark.parametrize("op", sorted(OPERATIONS))
def test_interrupt_during_monetary_writes_rolls_back(prepared, monkeypatch, op, write_event, exc):
    store, ctx = prepared
    before = state(store)
    real_enqueue = outbox.enqueue
    seen = {}

    def interrupted_enqueue(conn, *args, **kwargs):
        if write_event:
            real_enqueue(conn, *args, **kwargs)
        # Operation, posting, balance and hold writes are done, not committed.
        seen["in_transaction"] = conn.in_transaction
        seen["operations"] = conn.execute("SELECT COUNT(*) FROM operations").fetchone()[0]
        raise exc("synthetic interruption")

    monkeypatch.setattr(outbox, "enqueue", interrupted_enqueue)
    with pytest.raises(exc, match="synthetic interruption"):
        OPERATIONS[op](store, ctx)
    monkeypatch.undo()

    assert seen == {"in_transaction": True, "operations": before["counts"]["operations"] + 1}
    assert not store.db.in_transaction
    # Read on the same connection: no uncommitted debit, hold or event visible.
    assert state(store) == before
    assert_verified(store)
    assert_retry_commits_once(store, ctx, op, before)


class InterruptingConnection:
    """Raises a BaseException on COMMIT: before executing it (the transaction
    is still open), or after it succeeded (`after_commit`)."""

    def __init__(self, real, exc, *, after_commit: bool = False) -> None:
        self._real = real
        self._exc = exc
        self._after_commit = after_commit
        self.injected = 0
        self.pending_operations = None

    def execute(self, sql, *params):
        if sql.lstrip().upper().startswith("COMMIT"):
            self.injected += 1
            if self._after_commit:
                self._real.execute(sql, *params)
            else:
                assert self._real.in_transaction
                self.pending_operations = self._real.execute(
                    "SELECT COUNT(*) FROM operations").fetchone()[0]
            raise self._exc("synthetic interruption")
        return self._real.execute(sql, *params)

    def __getattr__(self, name):
        return getattr(self._real, name)


@pytest.mark.parametrize("exc", [KeyboardInterrupt, SystemExit])
@pytest.mark.parametrize("op", sorted(OPERATIONS))
def test_interrupt_during_commit_rolls_back(prepared, op, exc):
    store, ctx = prepared
    before = state(store)
    real = store.db
    interrupting = InterruptingConnection(real, exc)
    store.db = interrupting
    try:
        with pytest.raises(exc, match="synthetic interruption"):
            OPERATIONS[op](store, ctx)
    finally:
        store.db = real
    assert interrupting.injected == 1
    assert interrupting.pending_operations == before["counts"]["operations"] + 1
    assert not real.in_transaction
    assert state(store) == before
    assert_verified(store)
    assert_retry_commits_once(store, ctx, op, before)


def test_interrupt_after_commit_keeps_the_committed_operation(prepared):
    """Not rolled back, not hidden: the interruption propagates and the
    committed operation is recovered by replay."""
    store, _ = prepared
    before = counts(store)
    real = store.db
    store.db = InterruptingConnection(real, KeyboardInterrupt, after_commit=True)
    try:
        with pytest.raises(KeyboardInterrupt):
            store.transfer(ALICE, "int-lost", from_account_id="wallet-alice",
                           to_account_id="wallet-bob", amount=2)
    finally:
        store.db = real
    assert not real.in_transaction
    recovered = store.get_receipt(ALICE, "int-lost")
    assert store.transfer(ALICE, "int-lost", from_account_id="wallet-alice",
                          to_account_id="wallet-bob", amount=2) == recovered
    after = counts(store)
    assert after["operations"] == before["operations"] + 1
    assert after["audit_outbox"] == before["audit_outbox"] + 1
    assert bal(store, "wallet-alice") == (5, 2, 3)
    assert_verified(store)


# --------------------------------------------------------------------------
# Lost response, restart, replay
# --------------------------------------------------------------------------


def test_lost_response_after_commit_is_recovered_by_replay(prepared):
    store, _ = prepared
    before = counts(store)
    real = store.db
    store.db = FaultyConnection(real, fail_on="COMMIT", after_commit=True)
    try:
        with pytest.raises(ConnectionError):
            store.transfer(ALICE, "lost-1", from_account_id="wallet-alice",
                           to_account_id="wallet-bob", amount=2)
    finally:
        store.db = real

    # It committed; the caller just never heard. A retry returns the receipt.
    recovered = store.get_receipt(ALICE, "lost-1")
    again = store.transfer(ALICE, "lost-1", from_account_id="wallet-alice",
                           to_account_id="wallet-bob", amount=2)
    assert again == recovered
    after = counts(store)
    assert after["operations"] == before["operations"] + 1
    assert after["postings"] == before["postings"] + 1
    assert after["audit_outbox"] == before["audit_outbox"] + 1
    assert bal(store, "wallet-alice") == (5, 2, 3)
    assert_verified(store)


def test_restart_preserves_state_and_replays_original_receipts(db_path):
    store = BalanceStore(db_path)
    setup_ledger(store)
    receipts = {
        "fund": fund(store, "wallet-alice", 10 * UNIT, "restart"),
        "transfer": store.transfer(ALICE, "r-t", from_account_id="wallet-alice",
                                   to_account_id="wallet-bob", amount=UNIT),
        "hold": store.hold(ALICE, "r-h", from_account_id="wallet-alice",
                           payee_account_id="svc-revenue", amount=2 * UNIT),
    }
    receipts["capture"] = store.capture(SERVICE, "r-c", hold_id=receipts["hold"]["hold_id"],
                                        amount=UNIT)
    open_hold = store.hold(ALICE, "r-h2", from_account_id="wallet-alice",
                           payee_account_id="svc-revenue", amount=UNIT)
    before = state(store)
    store.close()

    reopened = BalanceStore(db_path)
    try:
        assert state(reopened) == before
        assert_verified(reopened)
        assert fund(reopened, "wallet-alice", 10 * UNIT, "restart") == receipts["fund"]
        assert reopened.transfer(ALICE, "r-t", from_account_id="wallet-alice",
                                 to_account_id="wallet-bob", amount=UNIT) == receipts["transfer"]
        assert reopened.hold(ALICE, "r-h", from_account_id="wallet-alice",
                             payee_account_id="svc-revenue", amount=2 * UNIT) == receipts["hold"]
        assert reopened.capture(SERVICE, "r-c", hold_id=receipts["hold"]["hold_id"],
                                amount=UNIT) == receipts["capture"]
        assert state(reopened) == before
        # The open hold survived the restart and still reserves its funds.
        assert bal(reopened, "wallet-alice") == (8 * UNIT, UNIT, 7 * UNIT)
        reopened.void(ALICE, "r-v", hold_id=open_hold["hold_id"])
        assert bal(reopened, "wallet-alice") == (8 * UNIT, 0, 8 * UNIT)
        assert reopened.define_asset(ADMIN, ASSET)["precision"] == 9
        with pytest.raises(SetupConflict):
            reopened.define_asset(ADMIN, ASSET, precision=6)
        assert_verified(reopened)
    finally:
        reopened.close()


def test_unknown_schema_versions_are_refused(tmp_path):
    newer = tmp_path / "newer.db"
    conn = sqlite3.connect(str(newer))
    conn.execute("PRAGMA user_version = 99")
    conn.close()
    with pytest.raises(SchemaError):
        BalanceStore(newer)

    foreign = tmp_path / "foreign.db"
    conn = sqlite3.connect(str(foreign))
    conn.execute("CREATE TABLE something (x)")
    conn.commit()
    conn.close()
    with pytest.raises(SchemaError):
        BalanceStore(foreign)


# --------------------------------------------------------------------------
# Concurrency over separate connections
# --------------------------------------------------------------------------


def _run_threads(n: int, target) -> list:
    barrier = threading.Barrier(n)
    results: list = [None] * n

    def runner(i: int) -> None:
        try:
            barrier.wait(timeout=10)
            results[i] = target(i)
        except BaseException as exc:  # recorded and asserted on below
            results[i] = exc

    threads = [threading.Thread(target=runner, args=(i,)) for i in range(n)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=120)
    assert not any(t.is_alive() for t in threads)
    return results


def test_concurrent_spending_from_separate_connections_never_overdraws(ledger, db_path):
    fund(ledger, "wallet-alice", 10, "race")

    def worker(i: int) -> dict:
        s = BalanceStore(db_path)  # own connection, own thread
        outcome = {"ok": 0, "refused": 0, "amount": 0}
        try:
            for j in range(5):
                try:
                    if (i + j) % 2:
                        s.transfer(ALICE, f"race-{i}-{j}", from_account_id="wallet-alice",
                                   to_account_id="wallet-bob", amount=1)
                    else:
                        s.hold(ALICE, f"race-{i}-{j}", from_account_id="wallet-alice",
                               payee_account_id="svc-revenue", amount=1)
                    outcome["ok"] += 1
                    outcome["amount"] += 1
                except InsufficientFunds:
                    outcome["refused"] += 1
        finally:
            s.close()
        return outcome

    results = _run_threads(8, worker)
    assert all(isinstance(r, dict) for r in results), results
    assert sum(r["amount"] for r in results) == 10
    assert sum(r["refused"] for r in results) == 30
    posted, held, available = bal(ledger, "wallet-alice")
    assert available == 0 and posted == held
    assert bal(ledger, "wallet-bob")[0] + held == 10
    assert_invariants(ledger, 10)
    assert_verified(ledger)


def test_concurrent_retries_of_one_request_post_once(ledger, db_path):
    fund(ledger, "wallet-alice", 10, "once")
    before = counts(ledger)

    def worker(i: int) -> dict:
        s = BalanceStore(db_path)
        try:
            return s.transfer(ALICE, "same-request", from_account_id="wallet-alice",
                              to_account_id="wallet-bob", amount=3)
        finally:
            s.close()

    results = _run_threads(8, worker)
    assert all(isinstance(r, dict) for r in results), results
    assert all(r == results[0] for r in results)
    after = counts(ledger)
    assert after["operations"] == before["operations"] + 1
    assert after["audit_outbox"] == before["audit_outbox"] + 1
    assert bal(ledger, "wallet-alice") == (7, 0, 7)
    assert_verified(ledger)


# --------------------------------------------------------------------------
# Randomized evidence: no negative balance, no unintended funds
# --------------------------------------------------------------------------


def test_randomized_operations_preserve_every_invariant(ledger):
    rng = random.Random(20261215)
    accounts = ["wallet-alice", "wallet-bob", "svc-revenue"]
    open_holds: list[dict] = []
    compensable: list[dict] = []
    expected_supply = 0
    refused = 0

    for step in range(400):
        choice = rng.choice(
            ["issue", "transfer", "transfer", "hold", "capture", "void", "compensate"]
        )
        rid = f"rnd-{step}"
        try:
            if choice == "issue":
                r = ledger.issue(FUNDER, rid, asset_code=ASSET, amount=rng.randint(1, 5000),
                                 to_account_id=rng.choice(accounts), funding_ref=f"rnd-{step}")
                expected_supply += r["amount"]
                compensable.append(r)
            elif choice == "transfer":
                a, b = rng.sample(accounts, 2)
                compensable.append(ledger.transfer(
                    ADMIN, rid, from_account_id=a, to_account_id=b,
                    amount=rng.randint(1, 3000)))
            elif choice == "hold":
                a, b = rng.sample(accounts, 2)
                open_holds.append(ledger.hold(
                    ADMIN, rid, from_account_id=a, payee_account_id=b,
                    amount=rng.randint(1, 3000)))
            elif choice == "capture" and open_holds:
                h = open_holds.pop(rng.randrange(len(open_holds)))
                compensable.append(ledger.capture(
                    ADMIN, rid, hold_id=h["hold_id"], amount=rng.randint(1, h["amount"])))
            elif choice == "void" and open_holds:
                h = open_holds.pop(rng.randrange(len(open_holds)))
                ledger.void(ADMIN, rid, hold_id=h["hold_id"])
            elif choice == "compensate" and compensable:
                op = rng.choice(compensable)
                r = ledger.compensate(ADMIN, rid, operation_id=op["operation_id"],
                                      amount=rng.randint(1, op["amount"]))
                if op["op_type"] == "issue":
                    expected_supply -= r["amount"]
        except (InsufficientFunds, CompensationRefused):
            refused += 1
        assert_invariants(ledger, expected_supply)
        if step % 50 == 0:
            assert_verified(ledger)

    report = assert_verified(ledger)
    assert report["assets"][ASSET]["supply"] == expected_supply
    assert refused > 0  # the run actually exercised refusals


# --------------------------------------------------------------------------
# Local event records
# --------------------------------------------------------------------------


def test_every_committed_operation_has_one_stable_local_event(ledger):
    receipts = [
        fund(ledger, "wallet-alice", 10, "ev"),
        ledger.transfer(ALICE, "ev-t", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=1),
    ]
    hold = ledger.hold(ALICE, "ev-h", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=2)
    receipts += [hold, ledger.capture(SERVICE, "ev-c", hold_id=hold["hold_id"], amount=1)]
    with pytest.raises(InsufficientFunds):
        ledger.transfer(ALICE, "ev-refused", from_account_id="wallet-alice",
                        to_account_id="wallet-bob", amount=1000)

    rows = {r["event_id"]: dict(r) for r in ledger.db.execute("SELECT * FROM audit_outbox")}
    setup_types = [r["event_type"] for r in rows.values() if r["event_type"] in (
        "balance.asset_defined", "balance.account_opened")]
    assert sorted(setup_types) == ["balance.account_opened"] * 3 + ["balance.asset_defined"]
    assert len(rows) == 4 + len(receipts)

    for receipt in receipts:
        assert receipt["event_id"] == outbox.event_id_for(receipt["operation_id"])
        row = rows[receipt["event_id"]]
        payload = json.loads(row["payload"])
        assert payload == {k: v for k, v in receipt.items() if k != "event_id"}
        assert row["actor"] == receipt["actor"]
        assert row["occurred_at"] == receipt["created_at"]
        # Local only: nothing is, or claims to be, delivered anywhere.
        assert row["status"] == "pending" and row["attempts"] == 0
        assert row["log_seq"] is None and row["delivered_at"] is None
    assert {r["event_type"] for r in rows.values()} >= {
        "balance.issued", "balance.transferred", "balance.hold_placed",
        "balance.hold_captured",
    }


# --------------------------------------------------------------------------
# Scoped reads
# --------------------------------------------------------------------------


def test_reads_are_scoped_to_owner_initiator_or_system(ledger):
    fund(ledger, "wallet-alice", 10, "reads")
    t = ledger.transfer(ALICE, "read-t", from_account_id="wallet-alice",
                        to_account_id="svc-revenue", amount=1)
    hold = ledger.hold(ALICE, "read-h", from_account_id="wallet-alice",
                       payee_account_id="svc-revenue", amount=1)

    assert ledger.get_balance(ALICE, "wallet-alice")["available"] == 8
    with pytest.raises(NotAuthorized):
        ledger.get_balance(BOB, "wallet-alice")
    with pytest.raises(NotAuthorized):
        ledger.get_balance(ALICE, ISSUANCE)
    assert ledger.get_receipt(ALICE, "read-t") == t
    with pytest.raises(NotFound):
        ledger.get_receipt(BOB, "read-t")
    assert ledger.get_operation(SERVICE, t["operation_id"]) == t
    with pytest.raises(NotAuthorized):
        ledger.get_operation(BOB, t["operation_id"])
    assert ledger.get_hold(SERVICE, hold["hold_id"])["status"] == "open"
    with pytest.raises(NotAuthorized):
        ledger.get_hold(BOB, hold["hold_id"])
