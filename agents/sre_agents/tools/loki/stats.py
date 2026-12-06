"""Contrast classes of a signature, incident window vs baseline (rules_version log-signatures-1).

Shared by the tools (what the model sees), the persistence candidates and the validator (which re-computes them).
"""

from __future__ import annotations

import math

# Contrast rules of the offline log-signature analysis (rules_version log-signatures-1).
P_MAX, MIN_COUNT, MIN_ABS_LR, SMOOTHING = 1e-3, 5, 1.0, 0.5


def binom_two_sided_half(i: int, b: int) -> float:
    n, k = i + b, min(i, b)
    if n == 0:
        return 1.0
    return min(1.0, 2 * sum(math.comb(n, j) for j in range(k + 1)) / 2**n)


def contrast(i: int, b: int) -> tuple[str, float, float]:
    """``(class, log2 ratio, p)``: NEW / UP / GONE / DOWN / none - descriptive, never a root cause."""
    lr = math.log2((i + SMOOTHING) / (b + SMOOTHING))
    n = i + b
    if n <= 5000:
        p = binom_two_sided_half(i, b)
    else:                                  # normal approximation, continuity-corrected (exact sum too costly)
        z = (abs(i - n / 2) - 0.5) / math.sqrt(n / 4)
        p = math.erfc(max(z, 0.0) / math.sqrt(2))
    cls = "none"
    if p < P_MAX:
        if b == 0 and i >= MIN_COUNT:
            cls = "NEW"
        elif i == 0 and b >= MIN_COUNT:
            cls = "GONE"
        elif lr >= MIN_ABS_LR and i >= MIN_COUNT:
            cls = "UP"
        elif lr <= -MIN_ABS_LR and b >= MIN_COUNT:
            cls = "DOWN"
    return cls, round(lr, 3), p
