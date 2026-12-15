"""Exact integer amounts.

The ledger stores and computes only integers: a number of *subunits* of an
asset. An asset's `precision` says how many decimal places one accounting unit
has (precision 9: 1 unit = 1_000_000_000 subunits). Precision is a property of
the asset, fixed when the asset is defined; nothing here assumes a particular
currency or policy.

No floats, no Decimal, no rounding. `to_subunits` converts a decimal string
only if it is exactly representable and refuses otherwise; conversion from any
external price or currency is outside this module.

Range: every stored amount and balance must fit a signed 64-bit SQLite
INTEGER. SQLite silently turns an overflowing integer expression into a REAL,
so the store never does arithmetic in SQL; it computes in Python with the
checked helpers below and writes the result, and the schema additionally
requires `typeof(...) = 'integer'`.
"""

from __future__ import annotations

import re

from .errors import AmountError

SQLITE_INT_MAX = 2**63 - 1
SQLITE_INT_MIN = -(2**63)

#: Owner-approved initial precision: 9 decimal places.
DEFAULT_PRECISION = 9
#: 10**18 is the largest power of ten below SQLITE_INT_MAX.
MAX_PRECISION = 18

_DECIMAL_RE = re.compile(r"^(0|[1-9][0-9]{0,24})(?:\.([0-9]{1,18}))?$")


def check_amount(value: object, *, name: str = "amount", allow_zero: bool = False) -> int:
    """Return `value` if it is a plain int in (0 | 1) .. SQLITE_INT_MAX.

    bool is rejected even though it is an int subclass, and so is any other
    int subclass: an amount must be exactly an int.
    """
    if type(value) is not int:
        raise AmountError(
            f"{name} must be an integer number of subunits, not {type(value).__name__}"
        )
    if value < 0:
        raise AmountError(f"{name} must not be negative")
    if value == 0 and not allow_zero:
        raise AmountError(f"{name} must be positive")
    if value > SQLITE_INT_MAX:
        raise AmountError(f"{name} exceeds the ledger maximum of {SQLITE_INT_MAX}")
    return value


def check_precision(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_PRECISION:
        raise AmountError(f"precision must be an integer between 0 and {MAX_PRECISION}")
    return value


def checked_add(a: int, b: int, *, what: str = "result") -> int:
    """a + b, refusing a result outside the signed 64-bit range."""
    result = a + b
    if not SQLITE_INT_MIN <= result <= SQLITE_INT_MAX:
        raise AmountError(f"{what} would overflow the ledger integer range")
    return result


def checked_sub(a: int, b: int, *, what: str = "result") -> int:
    return checked_add(a, -b, what=what)


def to_subunits(text: object, precision: int) -> int:
    """Exact decimal string -> subunits. Refuses anything needing rounding.

    "1" -> 10**precision; "0.000000001" at precision 9 -> 1;
    "0.0000000001" at precision 9 -> AmountError (not representable).
    Returns a nonnegative int; callers decide whether zero is acceptable.
    """
    precision = check_precision(precision)
    if not isinstance(text, str):
        raise AmountError("decimal amount must be a string")
    match = _DECIMAL_RE.fullmatch(text)
    if match is None:
        raise AmountError("decimal amount must look like '123' or '123.456'")
    whole, frac = match.group(1), match.group(2) or ""
    if len(frac) > precision:
        if frac[precision:].strip("0"):
            raise AmountError(
                f"amount has more than {precision} decimal places; refusing to round"
            )
        frac = frac[:precision]
    value = int(whole) * 10**precision + int(frac.ljust(precision, "0") or "0")
    return check_amount(value, allow_zero=True)


def format_subunits(value: int, precision: int) -> str:
    """Subunits -> exact decimal string (display only)."""
    check_precision(precision)
    if type(value) is not int:
        raise AmountError("value must be an int")
    sign = "-" if value < 0 else ""
    whole, frac = divmod(abs(value), 10**precision)
    if precision == 0:
        return f"{sign}{whole}"
    return f"{sign}{whole}.{frac:0{precision}d}"
