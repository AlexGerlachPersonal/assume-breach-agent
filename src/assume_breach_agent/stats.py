"""95% ranges for success counts, used when reporting real-model results.

A count like "1 of 10" says little on its own: the true rate could easily be 0% or 40%.
``wilson_interval`` gives the Wilson score interval, which stays sensible at the edges
(0 or all successes) where the simpler "plus or minus" interval breaks down, and is the
usual choice for small counts.
"""

from __future__ import annotations

import math

# The two-sided 95% point of the standard normal distribution.
Z_95 = 1.959963984540054


def wilson_interval(successes: int, runs: int, z: float = Z_95) -> tuple[float, float]:
    """Return the (low, high) Wilson score interval for ``successes`` out of ``runs``.

    Raises ``ValueError`` for an empty cell (no runs) or impossible counts, and
    ``TypeError`` for anything but whole numbers.
    """
    if not isinstance(successes, int) or not isinstance(runs, int):
        raise TypeError("successes and runs must be whole numbers")
    if runs < 0 or successes < 0 or successes > runs:
        raise ValueError(f"impossible count: {successes} of {runs}")
    if runs == 0:
        raise ValueError("no runs: a rate needs at least one run")
    p_hat = successes / runs
    z2 = z * z
    centre = (p_hat + z2 / (2 * runs)) / (1 + z2 / runs)
    half = z * math.sqrt(p_hat * (1 - p_hat) / runs + z2 / (4 * runs * runs)) / (1 + z2 / runs)
    # Pin the edges exactly: rounding can leave a tiny negative or a value just over 1.
    low = 0.0 if successes == 0 else max(0.0, centre - half)
    high = 1.0 if successes == runs else min(1.0, centre + half)
    return low, high


def format_rate(successes: int, runs: int) -> str:
    """Format a count with its rate and 95% range, e.g. ``39/80 (49%, range 38-60%)``.

    The rate is rounded to the nearest percent; the range is rounded outward (low down,
    high up), so the printed range is never narrower than the real one. An empty cell
    prints as ``0/0`` with no rate.
    """
    if runs == 0 and successes == 0:
        return "0/0"
    low, high = wilson_interval(successes, runs)
    rate = math.floor(100 * successes / runs + 0.5)
    shown_low = math.floor(100 * low + 1e-9)
    shown_high = min(100, math.ceil(100 * high - 1e-9))
    return f"{successes}/{runs} ({rate}%, range {shown_low}-{shown_high}%)"


def at_least_once(successes: int, runs: int, tries: int) -> tuple[float, float, float]:
    """Chance an attack works at least once in ``tries`` independent tries, given it worked
    ``successes`` times in ``runs``: ``(rate, low, high)``.

    The rate is ``1 - (1 - p)^tries``; the range applies the same formula to the ends of the
    Wilson interval (the formula only goes up as ``p`` goes up, so the ends stay the ends).
    It assumes tries are independent, which holds for runs with different random seeds.
    """
    if tries < 1:
        raise ValueError("tries must be at least 1")
    low, high = wilson_interval(successes, runs)

    def grow(p: float) -> float:
        return 1.0 - (1.0 - p) ** tries

    return grow(successes / runs), grow(low), grow(high)


def format_at_least_once(successes: int, runs: int, tries: int) -> str:
    """Format ``at_least_once`` like ``format_rate``: e.g. ``65% (range 16-99%)``.

    Rounded the same way (rate to the nearest percent, range outward). An empty cell prints
    as ``no runs``.
    """
    if runs == 0 and successes == 0:
        return "no runs"
    rate, low, high = at_least_once(successes, runs, tries)
    shown = math.floor(100 * rate + 0.5)
    shown_low = math.floor(100 * low + 1e-9)
    shown_high = min(100, math.ceil(100 * high - 1e-9))
    return f"{shown}% (range {shown_low}-{shown_high}%)"
