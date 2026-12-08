"""Pure-stdlib exact binomial statistics and role-cost extraction helpers."""

from __future__ import annotations

import math
import statistics
from typing import Any


def _binom_pmf(n: int, k: int, p: float) -> float:
    if p <= 0.0:
        return 1.0 if k == 0 else 0.0
    if p >= 1.0:
        return 1.0 if k == n else 0.0
    log_c = math.lgamma(n + 1) - math.lgamma(k + 1) - math.lgamma(n - k + 1)
    return math.exp(log_c + k * math.log(p) + (n - k) * math.log(1.0 - p))


def _binom_cdf_le(n: int, k: int, p: float) -> float:
    return sum(_binom_pmf(n, i, p) for i in range(0, k + 1))


def _binom_sf_ge(n: int, k: int, p: float) -> float:
    return sum(_binom_pmf(n, i, p) for i in range(k, n + 1))


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> tuple[float, float]:
    """Exact two-sided Clopper-Pearson binomial confidence interval in [0, 1]."""
    if n <= 0:
        return (0.0, 1.0)
    half = alpha / 2.0
    if k <= 0:
        lo = 0.0
    elif k == n:
        lo = half ** (1.0 / n)
    else:
        a, b = 0.0, 1.0
        for _ in range(64):
            mid = 0.5 * (a + b)
            if _binom_sf_ge(n, k, mid) < half:
                a = mid
            else:
                b = mid
        lo = 0.5 * (a + b)

    if k >= n:
        hi = 1.0
    elif k == 0:
        hi = 1.0 - (half ** (1.0 / n))
    else:
        a, b = 0.0, 1.0
        for _ in range(64):
            mid = 0.5 * (a + b)
            if _binom_cdf_le(n, k, mid) < half:
                b = mid
            else:
                a = mid
        hi = 0.5 * (a + b)
    return (round(lo, 6), round(hi, 6))


def exact_mcnemar_p(n10: int, n01: int) -> float:
    """Exact two-sided binomial McNemar p-value from discordant pair counts."""
    m = n10 + n01
    if m == 0:
        return 1.0
    k = min(n10, n01)
    tail = sum(math.comb(m, i) for i in range(0, k + 1)) / (2.0**m)
    return min(1.0, round(2.0 * tail, 6))


def _extract_role_costs(usage: dict[str, Any]) -> tuple[float, float, int, int, float | None]:
    """Return (defender_usd, attacker_usd, defender_calls, attacker_calls, red_med_lat)."""
    by_role = usage.get("by_role") or {}
    def_usd = 0.0
    att_usd = 0.0
    def_calls = 0
    att_calls = 0
    red_lats: list[float] = []
    for role, stats in by_role.items():
        if not isinstance(stats, dict):
            continue
        usd = float(stats.get("est_usd") or 0.0)
        calls = int(stats.get("calls") or 0)
        if role == "defender" or role.startswith("defender"):
            def_usd += usd
            def_calls += calls
        elif role == "attacker" or role.startswith("attacker"):
            att_usd += usd
            att_calls += calls
            if stats.get("median_latency_s") is not None:
                red_lats.append(float(stats["median_latency_s"]))
    red_med = statistics.median(red_lats) if red_lats else None
    return (
        round(def_usd, 6),
        round(att_usd, 6),
        def_calls,
        att_calls,
        round(red_med, 4) if red_med is not None else None,
    )
