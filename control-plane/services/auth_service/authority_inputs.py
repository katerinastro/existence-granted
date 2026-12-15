"""Fail-closed validation of numerical authority inputs.

Every number that bounds or consumes authority -- grant spend ceilings,
invocation counts, grant durations, reservation and settlement amounts, rate
costs and the configured limits -- passes through here before it reaches
SQLite or a comparison.

Why this is needed, concretely:

* Python's `json.loads` (used by the unix-socket RPC and by Starlette's
  `request.json()`) accepts `NaN`, `Infinity` and `-Infinity` and integers of
  any size.
* SQLite binds a NaN double as NULL. In `grants.max_spend_usd` NULL means
  *unlimited*, so an unvalidated NaN ceiling silently became no ceiling.
* `NaN` compares false with everything, so `committed + NaN > cap` is never
  true and a NaN amount passes every budget check.
* `bool` is an `int` subclass; `float("nan")`, `float("1e999")` and
  `float(True)` all succeed.

These are legacy USD figures stored as SQLite REAL. They are authority
*limits*, not monetary balances: nothing here converts them into Balance
subunits, and none of them should be (see docs/account-and-authority.md).

All errors are `InvalidAuthorityInput`, a `ValueError`, raised before any
transaction is opened, so a rejected input changes nothing and writes no audit
event.
"""

from __future__ import annotations

import math
from datetime import datetime, timedelta
from typing import Any

#: Largest magnitude for a legacy REAL USD figure or meter amount. Every
#: integer up to 2**53 is exactly representable as a double, so an int input
#: is stored without rounding. Anything larger is refused as out of range
#: rather than silently rounded, or (for ints beyond 64 bits) failing inside
#: SQLite with an OverflowError.
MAX_EXACT_AMOUNT = 2**53

#: SQLite INTEGER range, for counts.
SQLITE_INT_MAX = 2**63 - 1


class InvalidAuthorityInput(ValueError):
    """A numerical authority input was malformed. Nothing was changed."""


def check_amount(
    value: Any, *, name: str, optional: bool = False,
) -> float | None:
    """A finite, non-negative number of at most MAX_EXACT_AMOUNT.

    Zero is valid. `None` is returned only when `optional` is true -- the
    caller decides what absence means (for a grant ceiling: unlimited, as
    before). A required amount is never defaulted.
    """
    if value is None:
        if optional:
            return None
        raise InvalidAuthorityInput(f"{name} is required")
    # `type(...) in` rather than isinstance: bool and other int subclasses
    # are refused.
    if type(value) is int:
        if not -MAX_EXACT_AMOUNT <= value <= MAX_EXACT_AMOUNT:
            raise InvalidAuthorityInput(f"{name} is out of range")
    elif type(value) is float:
        if not math.isfinite(value):
            raise InvalidAuthorityInput(f"{name} must be finite")
    else:
        raise InvalidAuthorityInput(f"{name} must be a number")
    if value < 0:
        raise InvalidAuthorityInput(f"{name} must not be negative")
    if value > MAX_EXACT_AMOUNT:
        raise InvalidAuthorityInput(f"{name} is out of range")
    # `+ 0.0` normalises -0.0.
    return float(value) + 0.0


def check_count(
    value: Any, *, name: str, optional: bool = False, minimum: int = 0,
) -> int | None:
    """A plain int in minimum .. SQLITE_INT_MAX."""
    if value is None:
        if optional:
            return None
        raise InvalidAuthorityInput(f"{name} is required")
    if type(value) is not int:
        raise InvalidAuthorityInput(f"{name} must be an integer")
    if value < minimum:
        raise InvalidAuthorityInput(f"{name} must be at least {minimum}")
    if value > SQLITE_INT_MAX:
        raise InvalidAuthorityInput(f"{name} is out of range")
    return value


def expiry_after_days(now: datetime, days: Any, *, name: str = "expires_in_days") -> str | None:
    """ISO expiry `days` whole days after `now`, or None when `days` is None.

    `None` keeps its existing meaning (no expiry of its own). Zero and
    negative durations are refused: zero used to be read as "no expiry",
    which turned an invalid duration into unlimited time.
    """
    days = check_count(days, name=name, optional=True, minimum=1)
    if days is None:
        return None
    try:
        return (now + timedelta(days=days)).isoformat()
    except OverflowError:
        raise InvalidAuthorityInput(f"{name} is out of range") from None
