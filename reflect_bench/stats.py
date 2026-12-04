"""Exact statistical utilities (Python 3 stdlib only)."""

from __future__ import annotations

import math
from typing import Tuple


def _log_binom_pmf(n: int, k: int, p: float) -> float:
    if p <= 0.0:
        return 0.0 if k == 0 else -math.inf
    if p >= 1.0:
        return 0.0 if k == n else -math.inf
    return (
        math.lgamma(n + 1)
        - math.lgamma(k + 1)
        - math.lgamma(n - k + 1)
        + k * math.log(p)
        + (n - k) * math.log(1.0 - p)
    )


def _binom_upper_tail(n: int, k: int, p: float) -> float:
    """Exact P(Bin(n, p) >= k) computed in log-space."""
    if k <= 0:
        return 1.0
    if k > n:
        return 0.0
    if p <= 0.0:
        return 0.0
    if p >= 1.0:
        return 1.0
    log_terms = [_log_binom_pmf(n, j, p) for j in range(k, n + 1)]
    m = max(log_terms)
    if math.isinf(m):
        return 0.0
    s = sum(math.exp(lt - m) for lt in log_terms)
    return min(1.0, max(0.0, math.exp(m) * s))


def _binom_lower_tail(n: int, k: int, p: float) -> float:
    """Exact P(Bin(n, p) <= k) computed in log-space."""
    if k >= n:
        return 1.0
    if k < 0:
        return 0.0
    if p <= 0.0:
        return 1.0
    if p >= 1.0:
        return 0.0
    log_terms = [_log_binom_pmf(n, j, p) for j in range(0, k + 1)]
    m = max(log_terms)
    if math.isinf(m):
        return 0.0
    s = sum(math.exp(lt - m) for lt in log_terms)
    return min(1.0, max(0.0, math.exp(m) * s))


def clopper_pearson_ci(k: int, n: int, alpha: float = 0.05) -> Tuple[float, float]:
    """Exact two-sided Clopper-Pearson (1 - alpha) confidence interval for k/n."""
    if n <= 0:
        return (0.0, 1.0)
    if k < 0 or k > n:
        raise ValueError(f"Invalid binomial counts: k={k}, n={n}")
    half_alpha = alpha / 2.0

    # Lower bound solves P(Bin(n, p_lo) >= k) = alpha / 2
    if k == 0:
        p_lo = 0.0
    else:
        lo, hi = 0.0, 1.0
        for _ in range(80):
            mid = 0.5 * (lo + hi)
            if _binom_upper_tail(n, k, mid) < half_alpha:
                lo = mid
            else:
                hi = mid
        p_lo = 0.5 * (lo + hi)

    # Upper bound solves P(Bin(n, p_hi) <= k) = alpha / 2
    if k == n:
        p_hi = 1.0
    else:
        lo, hi = 0.0, 1.0
        for _ in range(80):
            mid = 0.5 * (lo + hi)
            if _binom_lower_tail(n, k, mid) > half_alpha:
                lo = mid
            else:
                hi = mid
        p_hi = 0.5 * (lo + hi)

    return (p_lo, p_hi)
