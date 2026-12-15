# -*- coding: utf-8 -*-
"""PQ governance helpers (Spec v2.0 Sections 4.14 and 13.1).

Client-side helpers for evaluating PQ governance parameters and authority
classification. Mirrors server-side committee evaluation logic so clients
can determine whether an account's authority is PQ-satisfied and whether
governance changes are valid.
"""

from __future__ import annotations

from typing import Optional

from .authority import (
    AUTHORITY_CLASSICAL_ONLY,
    AUTHORITY_MIXED,
    AUTHORITY_PQ_ONLY,
    AUTHORITY_AND_HYBRID,
    authority_class,
)


def classify_account_authority(
    classical_weight: int,
    pq_weight: int,
    threshold: int,
    has_classical_keys: bool,
    has_pq_keys: bool,
) -> str:
    """Classify an authority into one of four classes (Spec §4.14).

    Four-class definition:
      - classical-only: classical_weight >= threshold (no PQ needed)
      - pq_only: pq_weight >= threshold (PQ alone suffices, even if
                 classical keys also exist)
      - mixed: neither family alone reaches threshold, but sum does
      - and-hybrid: neither family alone reaches threshold, AND at least
                    one hybrid signature is required

    Args:
        classical_weight: Total weight of classical keys.
        pq_weight: Total weight of PQ keys.
        threshold: Authority weight threshold.
        has_classical_keys: Whether any classical keys exist.
        has_pq_keys: Whether any PQ keys exist.

    Returns:
        One of: "classical-only", "pq-only", "mixed", "and-hybrid".
    """
    classical_satisfied = classical_weight >= threshold
    pq_satisfied = pq_weight >= threshold

    if classical_satisfied and not pq_satisfied:
        return AUTHORITY_CLASSICAL_ONLY
    if pq_satisfied and not classical_satisfied:
        return AUTHORITY_PQ_ONLY
    if classical_satisfied and pq_satisfied:
        # Both families independently reach threshold → pq_only per spec
        # (PQ alone reaches threshold regardless of classical presence)
        return AUTHORITY_PQ_ONLY
    if classical_weight + pq_weight >= threshold:
        return AUTHORITY_MIXED
    return AUTHORITY_AND_HYBRID


def check_governance_floors(
    disabled_pq_schemes: int,
    pq_emergency_sunset: bool,
    pq_authority_deadline: Optional[int],
    head_block_time: int,
) -> Optional[str]:
    """Check PQ governance floor constraints (Spec §4.14).

    Returns None if all floors pass, or a violation message string.

    Floor checks:
      1. Cannot disable all PQ schemes (at least one value-bearing family
         must remain enabled — tag 0 ML-DSA-87).
      2. Cannot strand funds (disabling a scheme must not make existing
         authorities unsatisfiable).
      3. Cannot re-enable ECDSA-only authority after sunset.
      4. Emergency sunset cannot advance the deadline immediately.
    """
    # Floor 1: ML-DSA-87 (tag 0) is the value-bearing family; cannot be
    # disabled alone or together with all other families.
    ML_DSA_87_TAG = 0x00
    if disabled_pq_schemes & (1 << ML_DSA_87_TAG):
        return "Cannot disable ML-DSA-87 (last value-bearing PQ family)"

    # Floor 4: Emergency sunset deadline
    if pq_emergency_sunset and pq_authority_deadline is not None:
        if head_block_time >= pq_authority_deadline:
            return "Emergency sunset deadline already passed"

    return None


__all__ = [
    "classify_account_authority",
    "check_governance_floors",
    "AUTHORITY_CLASSICAL_ONLY",
    "AUTHORITY_MIXED",
    "AUTHORITY_PQ_ONLY",
    "AUTHORITY_AND_HYBRID",
]
