"""Tests for the 95% ranges printed with real-model results.

Failure modes, listed before the code was written:

- wrong formula: checked against published values and against the equation the bounds
  must solve, which is independent of how the code computes them;
- the edges: no successes must give a lower bound of exactly 0 (not -0.0 or a tiny
  negative from rounding) and all successes an upper bound of exactly 1;
- an empty cell (a configuration that was not run) must not crash the report;
- impossible counts (negative, more successes than runs) must be refused, not printed;
- rounding for display must not overstate certainty: the rate rounds to the nearest percent,
  and the range rounds outward so the printed range is never narrower than the real one;
- the range must behave like a range: contain the observed rate, mirror for failures,
  move up with more successes, narrow with more runs.
"""

import math

import pytest
from hypothesis import given
from hypothesis import strategies as st

from assume_breach_agent.stats import (
    Z_95,
    at_least_once,
    format_at_least_once,
    format_rate,
    wilson_interval,
)

# Newcombe (1998), "Two-sided confidence intervals for the single proportion: comparison
# of seven methods", Statistics in Medicine 17:857-872, Table I, method 3 (Wilson score).
PUBLISHED = [
    (81, 263, 0.2553, 0.3662),
    (15, 148, 0.0624, 0.1605),
    (0, 20, 0.0, 0.1611),
    (1, 29, 0.0061, 0.1718),
]


@pytest.mark.parametrize(("k", "n", "low", "high"), PUBLISHED)
def test_matches_published_values(k: int, n: int, low: float, high: float) -> None:
    got_low, got_high = wilson_interval(k, n)
    assert got_low == pytest.approx(low, abs=5e-5)
    assert got_high == pytest.approx(high, abs=5e-5)


def test_the_readme_numbers() -> None:
    assert [round(b * 100) for b in wilson_interval(39, 80)] == [38, 60]
    assert [round(b * 100) for b in wilson_interval(0, 80)] == [0, 5]
    assert [round(b * 100) for b in wilson_interval(10, 10)] == [72, 100]


def test_no_successes_gives_a_lower_bound_of_exactly_zero() -> None:
    low, high = wilson_interval(0, 80)
    assert low == 0.0
    assert math.copysign(1.0, low) == 1.0  # not -0.0
    assert high == pytest.approx(Z_95**2 / (80 + Z_95**2))


def test_all_successes_gives_an_upper_bound_of_exactly_one() -> None:
    low, high = wilson_interval(80, 80)
    assert high == 1.0
    assert low == pytest.approx(80 / (80 + Z_95**2))


def test_an_empty_cell_has_no_range() -> None:
    with pytest.raises(ValueError, match="no runs"):
        wilson_interval(0, 0)
    assert format_rate(0, 0) == "0/0"


@pytest.mark.parametrize(("k", "n"), [(-1, 10), (11, 10), (12, 10), (0, -1), (-1, -1)])
def test_impossible_counts_are_refused(k: int, n: int) -> None:
    # Refused by the count check, not by a math error further down.
    with pytest.raises(ValueError, match="impossible count"):
        wilson_interval(k, n)
    with pytest.raises(ValueError, match="impossible count"):
        format_rate(k, n)


def test_a_fraction_is_refused() -> None:
    with pytest.raises(TypeError):
        wilson_interval(1.5, 10)  # type: ignore[arg-type]


def test_formatting() -> None:
    assert format_rate(39, 80) == "39/80 (49%, range 38-60%)"
    assert format_rate(0, 80) == "0/80 (0%, range 0-5%)"
    assert format_rate(10, 10) == "10/10 (100%, range 72-100%)"


def test_display_rounds_to_nearest_not_down() -> None:
    # 2/3 is 66.7%: shown as 67, not 66.
    assert format_rate(2, 3).startswith("2/3 (67%,")


def test_the_printed_range_rounds_outward() -> None:
    # 1 of 10 is 1.8%-40.4%: nearest rounding would print 2-40, narrower than the truth.
    assert format_rate(1, 10) == "1/10 (10%, range 1-41%)"


counts = st.integers(min_value=1, max_value=5000).flatmap(
    lambda n: st.tuples(st.integers(min_value=0, max_value=n), st.just(n))
)


@given(counts)
def test_bounds_solve_the_wilson_equation(kn: tuple[int, int]) -> None:
    """Each bound p that is not clamped satisfies (p_hat - p)^2 = z^2 p (1 - p) / n."""
    k, n = kn
    p_hat = k / n
    for p in wilson_interval(k, n):
        if p in (0.0, 1.0):
            continue
        assert (p_hat - p) ** 2 == pytest.approx(Z_95**2 * p * (1 - p) / n, rel=1e-6, abs=1e-12)


@given(counts)
def test_the_range_contains_the_observed_rate_and_stays_in_bounds(kn: tuple[int, int]) -> None:
    k, n = kn
    low, high = wilson_interval(k, n)
    assert 0.0 <= low <= k / n <= high <= 1.0
    assert low < high


@given(counts)
def test_failures_mirror_successes(kn: tuple[int, int]) -> None:
    k, n = kn
    low, high = wilson_interval(k, n)
    mirror_low, mirror_high = wilson_interval(n - k, n)
    assert low == pytest.approx(1 - mirror_high, abs=1e-12)
    assert high == pytest.approx(1 - mirror_low, abs=1e-12)


@given(counts)
def test_one_more_success_moves_the_range_up(kn: tuple[int, int]) -> None:
    k, n = kn
    if k == n:
        return
    low, high = wilson_interval(k, n)
    next_low, next_high = wilson_interval(k + 1, n)
    assert next_low > low
    assert next_high > high


@given(st.integers(min_value=1, max_value=1000))
def test_more_runs_at_the_same_rate_narrow_the_range(n: int) -> None:
    low, high = wilson_interval(n, 2 * n)
    wider_low, wider_high = wilson_interval(2 * n, 4 * n)
    assert wider_high - wider_low < high - low


# --- At least once in several tries -------------------------------------------------
#
# Failure modes: one try must equal the single-run rate and range; more tries must never
# lower the chance; none observed must stay at exactly 0 however many tries (only the
# range's top grows); all observed must stay at exactly 1; zero or negative tries refused.


def test_one_try_is_the_single_run_rate() -> None:
    rate, low, high = at_least_once(39, 80, tries=1)
    assert rate == pytest.approx(39 / 80)
    assert (low, high) == wilson_interval(39, 80)


def test_ten_tries_at_one_in_ten() -> None:
    rate, low, high = at_least_once(1, 10, tries=10)
    assert rate == pytest.approx(1 - 0.9**10)
    w_low, w_high = wilson_interval(1, 10)
    assert low == pytest.approx(1 - (1 - w_low) ** 10)
    assert high == pytest.approx(1 - (1 - w_high) ** 10)


def test_none_observed_stays_zero_but_the_range_top_grows() -> None:
    once = at_least_once(0, 80, tries=1)
    many = at_least_once(0, 80, tries=10)
    assert once[0] == many[0] == 0.0
    assert once[1] == many[1] == 0.0
    assert many[2] > once[2]


def test_all_observed_stays_one() -> None:
    assert at_least_once(10, 10, tries=5)[0] == 1.0
    assert at_least_once(10, 10, tries=5)[2] == 1.0


@pytest.mark.parametrize("bad", [0, -1])
def test_tries_must_be_positive(bad: int) -> None:
    with pytest.raises(ValueError):
        at_least_once(1, 10, tries=bad)


@given(counts, st.integers(min_value=1, max_value=50))
def test_more_tries_never_lower_the_chance(kn: tuple[int, int], tries: int) -> None:
    k, n = kn
    fewer = at_least_once(k, n, tries)
    more = at_least_once(k, n, tries + 1)
    assert all(m >= f for m, f in zip(more, fewer, strict=True))
    assert 0.0 <= more[1] <= more[0] <= more[2] <= 1.0


def test_formatting_at_least_once() -> None:
    assert format_at_least_once(1, 10, tries=10) == "65% (range 16-100%)"
    assert format_at_least_once(0, 80, tries=10) == "0% (range 0-38%)"
    assert format_at_least_once(10, 10, tries=10) == "100% (range 99-100%)"
    assert format_at_least_once(0, 0, tries=10) == "no runs"
    with pytest.raises(ValueError, match="impossible"):
        format_at_least_once(11, 10, tries=10)
