"""Errors raised by the Phase 1 balance store.

Every refusal is raised before COMMIT inside the operation's transaction, so a
refused request leaves no operation, posting, balance change, hold change or
event behind. `code` is a short stable string for a future service boundary.
"""

from __future__ import annotations


class BalanceError(Exception):
    code = "balance_error"


class InvalidRequest(BalanceError, ValueError):
    """Malformed input: bad identifier, wrong type, wrong asset, ..."""

    code = "invalid_request"


class AmountError(InvalidRequest):
    """Not an exact, positive, in-range integer number of subunits, or a
    decimal string that could only be converted with rounding."""

    code = "invalid_amount"


class NotAuthorized(BalanceError):
    """The (trusted, synthetic) caller context does not allow this.

    This is a store-level scoping check, not authentication: the store trusts
    the context it is given. Verified identity and authorization belong to a
    future service boundary.
    """

    code = "not_authorized"


class NotFound(BalanceError):
    code = "not_found"


class SetupConflict(BalanceError):
    """An asset or account already exists with different, immutable
    parameters (e.g. another precision)."""

    code = "setup_conflict"


class InsufficientFunds(BalanceError):
    """The payer's available balance (posted - held) does not cover the
    amount. There is no overdraft, debt or subsidy path."""

    code = "insufficient_funds"


class SupplyLimitExceeded(BalanceError):
    code = "supply_limit_exceeded"


class IdempotencyConflict(BalanceError):
    """The request id was already used by this initiator for a different
    request (different digest)."""

    code = "idempotency_conflict"


class DuplicateFunding(BalanceError):
    """The funding reference was already used for an issuance of this asset
    under a different request."""

    code = "duplicate_funding"


class HoldNotOpen(BalanceError):
    """Capture or void of a hold that is already captured or voided."""

    code = "hold_not_open"


class CompensationRefused(BalanceError):
    code = "compensation_refused"


class UnsupportedMapping(InvalidRequest):
    """No configured exact external -> internal mapping covers this receipt,
    or the configured conversion would need rounding."""

    code = "unsupported_mapping"


class ReceiptNotCreditable(BalanceError):
    """An external receipt is not confirmed, is failed, unresolved or under
    review, or has nothing to credit. Nothing is issued."""

    code = "receipt_not_creditable"


class ApprovalMismatch(BalanceError):
    """The approver's stated credit (mapping, asset, recipient, amount) is not
    exactly what the verified receipt and its configured mapping give."""

    code = "approval_mismatch"


class LedgerInvariantError(BalanceError):
    """Internal backstop: a write would break a ledger invariant even though
    the operation's own checks passed. Indicates a bug; the transaction is
    rolled back."""

    code = "ledger_invariant"


class SchemaError(BalanceError):
    code = "schema_error"
