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
from .registry import (
    get_backend,
    set_backend,
    reset_backend,
    BACKEND_CRYPTOGRAPHY,
    BACKEND_LIBOQS,
)

__all__ = [
    "AbstractPQBackend",
    "BackendUnavailable",
    "get_backend",
    "set_backend",
    "reset_backend",
    "BACKEND_CRYPTOGRAPHY",
    "BACKEND_LIBOQS",
]
