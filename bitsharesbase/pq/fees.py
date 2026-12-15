# -*- coding: utf-8 -*-
"""PQ fee schedule helpers (Spec v2.0 Section 4 / BSIP-142).

Client-side helpers for computing PQ signature-data fees and checking
fee quotes against chain parameters. Mirrors the server-side PQ fee
logic so clients can quote fees before submitting transactions.
"""

from __future__ import annotations

from typing import Optional


# PQ signature-data fee parameters (defaults from chain_parameters).
# These match the on-chain defaults; clients should update them from
# get_global_properties if the committee has changed them.
DEFAULT_PQ_SIGNATURE_DATA_FEE = 1  # fee units per byte over 65-byte legacy threshold
DEFAULT_MAXIMUM_SIGNATURE_DATA_SIZE = 0  # 0 = no per-block signature-byte budget
DEFAULT_MAX_COUNT = 10000  # max number of PQ signature envelopes per block


def compute_pq_signature_data_fee(
    pq_signature_bytes: int,
    fee_per_byte: int = DEFAULT_PQ_SIGNATURE_DATA_FEE,
    legacy_threshold_bytes: int = 65,
) -> int:
    """Compute the PQ signature-data fee for a transaction.

    The fee is charged per byte of PQ signature data above the 65-byte
    legacy compact-signature threshold:

        fee = max(0, pq_signature_bytes - 65) * fee_per_byte

    Args:
        pq_signature_bytes: Total PQ signature bytes in the transaction.
        fee_per_byte: Chain parameter pq_signature_data_fee.
        legacy_threshold_bytes: Free byte allowance (65 = one legacy sig).

    Returns:
        Fee in the chain's base fee units.
    """
    billable = max(0, pq_signature_bytes - legacy_threshold_bytes)
    return billable * fee_per_byte


def check_fee_quote(
    quoted_fee: int,
    charged_fee: int,
    tolerance_bps: int = 0,
) -> bool:
    """Check that a quoted fee matches the charged fee.

    Args:
        quoted_fee: Fee quoted by get_required_fees.
        charged_fee: Fee actually charged by the chain.
        tolerance_bps: Allowed tolerance in basis points (0 = exact match).

    Returns:
        True if the quote is within tolerance of the charge.
    """
    if tolerance_bps <= 0:
        return quoted_fee == charged_fee
    allowed_diff = (quoted_fee * tolerance_bps) // 10000
    return abs(quoted_fee - charged_fee) <= allowed_diff


__all__ = [
    "DEFAULT_PQ_SIGNATURE_DATA_FEE",
    "DEFAULT_MAXIMUM_SIGNATURE_DATA_SIZE",
    "DEFAULT_MAX_COUNT",
    "compute_pq_signature_data_fee",
    "check_fee_quote",
]
