"""Exact price and cost conversion (offline, synthetic).

The conversion must never round before checking exact representability:
at scale 1 the decimal string for 1 + 10**-29 is not an exact number of
subunits (a 28-digit decimal context would have rounded it to 1). Covers
configured prices, returned costs, ordinary exact inputs, invalid values
and extreme exponents, and that an unusable cost yields no statement (so
nothing is charged and the hold stays).
"""

from __future__ import annotations

import math
from decimal import Decimal
from types import SimpleNamespace

import pytest

from services.gateway_service.openrouter import (
    OpenRouterCompatibleProvider,
    OpenRouterModel,
    to_subunits,
)

ONE_PLUS_TINY = "1." + "0" * 28 + "1"            # 1 + 10**-29
MODEL = "fixture-vendor/text-small"
SCALE = 10**6


def provider(models) -> OpenRouterCompatibleProvider:
    return OpenRouterCompatibleProvider(
        provider_id="openrouter-fixture", models=models,
        telemetry_source="openrouter-fixture-usage",
        idempotency_scope="offline-generations",
        transport=SimpleNamespace(offline_fixture=True))


def test_one_plus_ten_to_minus_29_is_not_exact_at_scale_one():
    assert Decimal(ONE_PLUS_TINY) != 1
    assert to_subunits(ONE_PLUS_TINY, 1) is None
    assert to_subunits(Decimal(ONE_PLUS_TINY), 1) is None
    # Also beyond 28 digits at a larger scale, and just below an integer.
    assert to_subunits("0." + "9" * 40, 1) is None
    assert to_subunits("2." + "0" * 40 + "1", SCALE) is None


def test_ordinary_exact_inputs_still_convert():
    assert to_subunits("0.000037", SCALE) == 37
    assert to_subunits(3.7e-05, SCALE) == 37
    assert to_subunits(Decimal("0.000059"), SCALE) == 59
    assert to_subunits(0, SCALE) == 0 and to_subunits("-0", SCALE) == 0
    assert to_subunits("0E-999999999", SCALE) == 0
    assert to_subunits(2, SCALE) == 2 * SCALE
    assert to_subunits("1", 1) == 1
    assert to_subunits("1." + "0" * 200, 1) == 1          # trailing zeros are exact
    assert to_subunits("12E3", 1) == 12_000
    assert to_subunits("0.000001" + "0" * 100, SCALE) == 1
    big = "9" * 30                                        # > 28 digits, exact
    assert to_subunits(big, 1) == int(big)
    assert to_subunits(big + ".5", 2) == int(big) * 2 + 1


def test_invalid_values_are_refused():
    for bad in ("0.0000371", 3.71e-05, "-0.000001", -1, True, False, None, "x",
                "nan", "inf", "-inf", "sNaN", math.nan, math.inf, [1], {"v": 1}):
        assert to_subunits(bad, SCALE) is None, bad
    for scale in (0, -1, 1.0, True, "1", None):
        assert to_subunits("1", scale) is None, scale


@pytest.mark.parametrize("text", [
    "1E-999999999999999999", "1E+999999999999999999", "1E-1000000", "1E+1000000",
    "7" * 5000, "0." + "0" * 5000 + "1", "1E+65",
])
def test_extreme_exponents_and_lengths_are_refused_without_expansion(text):
    assert to_subunits(text, 1) is None
    assert to_subunits(text, SCALE) is None


def test_configured_prices_must_be_exact():
    with pytest.raises(ValueError):
        OpenRouterModel(price_version="v1", prompt=ONE_PLUS_TINY, completion="1",
                        cost_scale=1)
    with pytest.raises(ValueError):
        OpenRouterModel(price_version="v1", prompt="1", completion=ONE_PLUS_TINY,
                        cost_scale=1)
    with pytest.raises(ValueError):
        OpenRouterModel(price_version="v1", prompt="1E-999999999999", completion="1",
                        cost_scale=SCALE)
    exact = OpenRouterModel(price_version="v1", prompt="1", completion="2.0" + "0" * 40,
                            cost_scale=1)
    assert (exact.input_rate, exact.output_rate) == (1, 2)


def test_unusable_returned_cost_yields_no_statement():
    terms = OpenRouterModel(price_version="v1", prompt="1", completion="1", cost_scale=1)
    p = provider({MODEL: terms})
    sent: list = []
    p.telemetry_sink = lambda record: sent.append(record) or {"status": "accepted"}
    for cost in (ONE_PLUS_TINY, "1E-999999999999999999", "1E+999999999999999999",
                 "7" * 5000, "nan", -1):
        assert p._statement("key-1", "gen-1", MODEL, 1, 1, cost, "stop") is None, cost
    assert sent == [] and not p.pending_telemetry
    # Positive control: an exact cost is stated unchanged.
    ok = p._statement("key-1", "gen-1", MODEL, 1, 1, "2", "stop")
    assert ok is not None and ok["cost"] == 2 and ok["outcome"] == "succeeded"


def test_oversized_python_integer_is_unusable():
    for value in (10**5000, -(10**5000)):
        assert to_subunits(value, SCALE) is None
    assert to_subunits(str(10**63), 1) == 10**63
