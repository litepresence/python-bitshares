# -*- coding: utf-8 -*-
"""PQ fee schedule helpers (Spec v2.0 Section 4 / BSIP-142).

Client-side helpers for computing PQ signature-data fees and checking
fee quotes against chain parameters. Mirrors the server-side PQ fee
logic so clients can quote fees before submitting transactions.
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Optional

from bitsharesbase.objects import GrapheneObject, Uint64, Uint32
from graphenebase.objects import isArgsThisClass


# PQ signature-data fee parameters (defaults from chain_parameters).
# These match the on-chain defaults; clients should update them from
# get_global_properties if the committee has changed them.
DEFAULT_PQ_SIGNATURE_DATA_FEE = 0  # fee units per byte over 65-byte legacy threshold (core default: 0)
DEFAULT_MAXIMUM_SIGNATURE_DATA_SIZE = 0  # 0 = no per-block signature-byte budget
DEFAULT_MAX_COUNT = 10000  # max number of PQ signature envelopes per block


class UnblindToPqAccountFeeParams(GrapheneObject):
    """Fee parameters for unblind_to_pq_account_operation (tag 78).

    Matches core's confidential.hpp:271-274:
        struct fee_params_t { uint64_t fee; uint32_t price_per_kbyte; }
    """

    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Uint64(kwargs.get("fee", 0))),
                        ("price_per_kbyte", Uint32(kwargs.get("price_per_kbyte", 0))),
                    ]
                )
            )


class AccountMigratePqFeeParams(GrapheneObject):
    """Fee parameters for account_migrate_pq_operation (tag 79).

    Matches core's account.hpp:435:
        struct fee_params_t { uint64_t fee; uint32_t price_per_kbyte; }
    """

    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("fee", Uint64(kwargs.get("fee", 0))),
                        ("price_per_kbyte", Uint32(kwargs.get("price_per_kbyte", 0))),
                    ]
                )
            )


class PqChainParametersExtensions(GrapheneObject):
    """PQ chain parameters extensions matching core's chain_parameters extension order.

    Matches core's chain_parameters.hpp extension order:
        updatable_htlc_options, custom_authority_options,
        market_fee_network_percent, maker_fee_discount_percent,
        pq_signature_data_fee, maximum_signature_data_size,
        chainbase_schema_version, pq_serialization_active,
        disabled_pq_schemes, pq_emergency_sunset,
        pq_authority_deadline, pq_witness_deadline,
        pq_protected_profile_active, pq_migration_percent,
        pq_exit_window_seconds, pq_activation_block_num,
        pq_confidential_disabled_time
    """

    def __init__(self, *args, **kwargs):
        if isArgsThisClass(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]
            super().__init__(
                OrderedDict(
                    [
                        ("updatable_htlc_options", kwargs.get("updatable_htlc_options")),
                        ("custom_authority_options", kwargs.get("custom_authority_options")),
                        ("market_fee_network_percent", kwargs.get("market_fee_network_percent")),
                        ("maker_fee_discount_percent", kwargs.get("maker_fee_discount_percent")),
                        ("pq_signature_data_fee", Uint64(kwargs.get("pq_signature_data_fee", DEFAULT_PQ_SIGNATURE_DATA_FEE))),
                        ("maximum_signature_data_size", Uint64(kwargs.get("maximum_signature_data_size", DEFAULT_MAXIMUM_SIGNATURE_DATA_SIZE))),
                        ("chainbase_schema_version", kwargs.get("chainbase_schema_version")),
                        ("pq_serialization_active", kwargs.get("pq_serialization_active", False)),
                        ("disabled_pq_schemes", kwargs.get("disabled_pq_schemes", 0)),
                        ("pq_emergency_sunset", kwargs.get("pq_emergency_sunset", False)),
                        ("pq_authority_deadline", Uint32(kwargs.get("pq_authority_deadline", 0))),
                        ("pq_witness_deadline", Uint32(kwargs.get("pq_witness_deadline", 0))),
                        ("pq_protected_profile_active", kwargs.get("pq_protected_profile_active", False)),
                        ("pq_migration_percent", kwargs.get("pq_migration_percent", 0)),
                        ("pq_exit_window_seconds", Uint32(kwargs.get("pq_exit_window_seconds", 0))),
                        ("pq_activation_block_num", Uint32(kwargs.get("pq_activation_block_num", 0))),
                        ("pq_confidential_disabled_time", kwargs.get("pq_confidential_disabled_time")),
                    ]
                )
            )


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
    "UnblindToPqAccountFeeParams",
    "AccountMigratePqFeeParams",
    "PqChainParametersExtensions",
    "compute_pq_signature_data_fee",
    "check_fee_quote",
]
