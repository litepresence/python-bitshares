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
    decode_registry_entry,
    encode_registry_custom_op_data,
    encode_registry_entry,
    parse_registry_data,
)
from .variants import (
    PublicKeyVariant,
    SignatureVariant,
    KEY_TYPE_MLDSA_87,
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_SLH_DSA,
    KEY_TYPE_SHA256_COMMITMENT,
    KEY_TYPE_SIZES,
)
from .canary import (
    CANARY_MESSAGE,
    CANARY_PUBLIC_KEY_B58,
    CANARY_SEED,
    CANARY_SIGNATURE_HEX,
    is_secp256k1_compromised,
    verify_canary,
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
    "KEY_TYPE_MLDSA_87",
    "KEY_TYPE_MLDSA_65",
    "KEY_TYPE_SLH_DSA",
    "KEY_TYPE_SHA256_COMMITMENT",
    "KEY_TYPE_SIZES",
]
