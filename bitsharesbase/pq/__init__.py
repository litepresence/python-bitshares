# -*- coding: utf-8 -*-
"""Post-quantum cryptography primitives for python-bitshares (WP-P0).

This package provides a backend-agnostic interface over post-quantum
cryptography (ML-DSA-87, ML-KEM-1024, AES-256-GCM, HKDF-SHA-384, Argon2id)
plus the hybrid KEM + AES-GCM memo (BSIP-139) and the PQ brainkey derivation
(BSIP-138).

The default backend is pyca/cryptography (>= 46). An optional liboqs-python
backend is available behind the ``BITSHARES_PQ_BACKEND=liboqs`` flag for
testing and cross-validation.
"""

from .backend import AbstractPQBackend, BackendUnavailable
from .custodian import (
    HSMSigningGuide,
    PQCustodyKeys,
    PQCustodyManager,
)
from .dexbot_adapter import PqMemoAdapter, make_pq_memo_adapter
from .exchange_conformance import (
    ConformanceResult,
    ConformanceSuite,
    ExchangeConformanceRunner,
)
from .exchange_parsers import (
    DepositParser,
    ParsedDeposit,
    WithdrawalBuilder,
    WithdrawalRequest,
)
from .registry import (
    get_backend,
    set_backend,
    reset_backend,
    BACKEND_CRYPTOGRAPHY,
    BACKEND_LIBOQS,
)
from .registry_client import (
    RegistryClient,
    RegistryClientError,
    compute_fingerprint,
    compute_key_id,
    decode_registry_entry,
    encode_registry_custom_op_data,
    encode_registry_entry,
    parse_registry_data,
)
from .fees import (
    DEFAULT_PQ_SIGNATURE_DATA_FEE,
    DEFAULT_MAXIMUM_SIGNATURE_DATA_SIZE,
    DEFAULT_MAX_COUNT,
    compute_pq_signature_data_fee,
    check_fee_quote,
)
from .governance import (
    classify_account_authority,
    check_governance_floors,
)
from .variants import (
    PublicKeyVariant,
    SignatureVariant,
    KemKeyVariant,
    KEY_TYPE_MLDSA_87,
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_SLH_DSA,
    KEY_TYPE_SHA256_COMMITMENT,
    KEY_TYPE_SIZES,
)
from .authority import (
    AUTHORITY_CLASSICAL_ONLY,
    AUTHORITY_MIXED,
    AUTHORITY_PQ_ONLY,
    AUTHORITY_AND_HYBRID,
    PQ_KEY_PREFIXES,
    key_kind,
    key_ref,
    authority_key_auths,
    authority_account_auths,
    authority_class,
    authority_weight,
    authority_satisfied,
    is_authority_impossible,
    satisfy_authority,
    potential_signatures_pq,
    required_signatures_pq,
    verify_account_authority,
)
from .status import (
    HARDFORK_BTS_PQ_1_TIME as STATUS_HARDFORK_BTS_PQ_1_TIME,
    PQ_SCHEMES,
    read_pq_parameters,
    migration_class,
    compute_scheme_status,
    compute_protection_status,
    parse_anchor_status,
)
from .canary import (
    CANARY_MESSAGE,
    CANARY_PUBLIC_KEY_B58,
    CANARY_SEED,
    CANARY_SIGNATURE_HEX,
    is_secp256k1_compromised,
    verify_canary,
)
from .address import derive_pq_address, parse_pq_address, derive_fullkey_address, parse_fullkey_address
from .key_memo_data import KeyMemoData
from .receive_code import (
    RECEIVE_CODE_SIZE,
    ReceiveCodeError,
    export_receive_code,
    export_receive_code_text,
    import_receive_code_text,
    parse_receive_code,
    verify_receive_code,
)

__all__ = [
    "AbstractPQBackend",
    "BackendUnavailable",
    "get_backend",
    "set_backend",
    "reset_backend",
    "BACKEND_CRYPTOGRAPHY",
    "BACKEND_LIBOQS",
    "RegistryClient",
    "RegistryClientError",
    "compute_fingerprint",
    "compute_key_id",
    "decode_registry_entry",
    "encode_registry_custom_op_data",
    "encode_registry_entry",
    "parse_registry_data",
    "PqMemoAdapter",
    "make_pq_memo_adapter",
    "PQCustodyKeys",
    "PQCustodyManager",
    "HSMSigningGuide",
    "DepositParser",
    "ParsedDeposit",
    "WithdrawalBuilder",
    "WithdrawalRequest",
    "ConformanceResult",
    "ConformanceSuite",
    "ExchangeConformanceRunner",
    "CANARY_MESSAGE",
    "CANARY_PUBLIC_KEY_B58",
    "CANARY_SEED",
    "CANARY_SIGNATURE_HEX",
    "is_secp256k1_compromised",
    "verify_canary",
    "PublicKeyVariant",
    "SignatureVariant",
    "KemKeyVariant",
    "KEY_TYPE_MLDSA_87",
    "KEY_TYPE_MLDSA_65",
    "KEY_TYPE_SLH_DSA",
    "KEY_TYPE_SHA256_COMMITMENT",
    "KEY_TYPE_SIZES",
    "AUTHORITY_CLASSICAL_ONLY",
    "AUTHORITY_MIXED",
    "AUTHORITY_PQ_ONLY",
    "AUTHORITY_AND_HYBRID",
    "PQ_KEY_PREFIXES",
    "key_kind",
    "key_ref",
    "authority_key_auths",
    "authority_account_auths",
    "authority_class",
    "authority_weight",
    "authority_satisfied",
    "is_authority_impossible",
    "satisfy_authority",
    "potential_signatures_pq",
    "required_signatures_pq",
    "verify_account_authority",
    "STATUS_HARDFORK_BTS_PQ_1_TIME",
    "PQ_SCHEMES",
    "read_pq_parameters",
    "migration_class",
    "compute_scheme_status",
    "compute_protection_status",
    "parse_anchor_status",
    "DEFAULT_PQ_SIGNATURE_DATA_FEE",
    "DEFAULT_MAXIMUM_SIGNATURE_DATA_SIZE",
    "DEFAULT_MAX_COUNT",
    "compute_pq_signature_data_fee",
    "check_fee_quote",
    "classify_account_authority",
    "check_governance_floors",
    "derive_pq_address",
    "parse_pq_address",
    "derive_fullkey_address",
    "parse_fullkey_address",
    "RECEIVE_CODE_SIZE",
    "ReceiveCodeError",
    "export_receive_code",
    "export_receive_code_text",
    "import_receive_code_text",
    "parse_receive_code",
    "verify_receive_code",
    "KeyMemoData",
]
