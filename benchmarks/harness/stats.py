"""Statistics for few repeats: intervals, Welch's t-test, effect size. No SciPy needed."""

from __future__ import annotations

import math
import statistics
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Sequence


def _beta_fraction(a: float, b: float, x: float) -> float:
    """Continued fraction for the incomplete beta function (Lentz's method)."""
    tiny = 1e-300
    c, d = 1.0, 1.0 - (a + b) * x / (a + 1.0)
    d = 1.0 / (d if abs(d) > tiny else tiny)
    total = d
    for m in range(1, 500):
        for numerator in (
            m * (b - m) * x / ((a + 2 * m - 1) * (a + 2 * m)),
            -(a + m) * (a + b + m) * x / ((a + 2 * m) * (a + 2 * m + 1)),
        ):
            d = 1.0 + numerator * d
            d = 1.0 / (d if abs(d) > tiny else tiny)
            c = 1.0 + numerator / c
            c = c if abs(c) > tiny else tiny
            total *= d * c
        if abs(d * c - 1.0) < 1e-14:
            break
    return total


def incomplete_beta(a: float, b: float, x: float) -> float:
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    front = math.exp(
        math.lgamma(a + b)
        - math.lgamma(a)
        - math.lgamma(b)
        + a * math.log(x)
        + b * math.log(1.0 - x)
    )
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _beta_fraction(a, b, x) / a
    return 1.0 - front * _beta_fraction(b, a, 1.0 - x) / b


def t_two_sided_p(t: float, df: float) -> float:
    return incomplete_beta(df / 2.0, 0.5, df / (df + t * t))


def t_critical(df: float, confidence: float = 0.95) -> float:
    low, high = 0.0, 1000.0
    for _ in range(200):
        mid = (low + high) / 2.0
        if t_two_sided_p(mid, df) > 1.0 - confidence:
            low = mid
        else:
            high = mid
    return (low + high) / 2.0


def summarize(
    values: Sequence[float], *, bounds: tuple[float, float] | None = None
) -> dict[str, Any]:
    """Mean, sample deviation and 95% t-interval. One value has no interval."""
    data = [float(v) for v in values]
    if not data:
        return {"n": 0, "mean": None, "stdev": None, "ci95": None, "values": []}
    mean = statistics.fmean(data)
    if len(data) == 1:
        return {"n": 1, "mean": mean, "stdev": None, "ci95": None, "values": data}
    stdev = statistics.stdev(data)
    half = t_critical(len(data) - 1) * stdev / math.sqrt(len(data))
    low, high = mean - half, mean + half
    if bounds:
        low, high = max(bounds[0], low), min(bounds[1], high)
    return {"n": len(data), "mean": mean, "stdev": stdev, "ci95": [low, high], "values": data}


def wilson(successes: int, trials: int, z: float = 1.959964) -> list[float] | None:
    """95% Wilson interval for a pooled rate. Treats trials as independent."""
    if trials <= 0:
        return None
    rate = successes / trials
    scale = 1.0 + z * z / trials
    centre = (rate + z * z / (2 * trials)) / scale
    half = z * math.sqrt(rate * (1 - rate) / trials + z * z / (4 * trials * trials)) / scale
    return [max(0.0, centre - half), min(1.0, centre + half)]


def welch(a: Sequence[float], b: Sequence[float]) -> dict[str, float | None]:
    """Welch's t-test and Cohen's d for ``b - a``. Undefined cases stay ``None``."""
    empty: dict[str, float | None] = {"p": None, "t": None, "df": None, "cohens_d": None}
    if len(a) < 2 or len(b) < 2:
        return empty
    var_a, var_b = statistics.variance(a), statistics.variance(b)
    se_a, se_b = var_a / len(a), var_b / len(b)
    if se_a + se_b == 0:
        return empty
    diff = statistics.fmean(b) - statistics.fmean(a)
    t = diff / math.sqrt(se_a + se_b)
    df = (se_a + se_b) ** 2 / (se_a**2 / (len(a) - 1) + se_b**2 / (len(b) - 1))
    pooled = math.sqrt(
        ((len(a) - 1) * var_a + (len(b) - 1) * var_b) / (len(a) + len(b) - 2),
    )
    return {"p": t_two_sided_p(t, df), "t": t, "df": df, "cohens_d": diff / pooled}
