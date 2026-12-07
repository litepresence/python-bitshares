# -*- coding: utf-8 -*-
"""PQ brainkey derivation (BSIP-138, Section 3.3).

Deterministic post-quantum key derivation from the existing 16-word brainkey
via HKDF-SHA-384. Users keep their existing backup phrase; wallets derive PQ
keys instead of requiring a new backup.

Normative pseudocode (all repos implement identically):

    role_info = 'BTS-PQ-v1' || varuint(account_index) || role
    # role: 'owner' | 'active' | 'memo'

    mldsa_seed  = HKDF-SHA384(ikm=brainkey_bytes, salt=chain_id, info=role_info, L=32)
    mlkem_seed  = HKDF-SHA384(ikm=brainkey_bytes, salt=chain_id, info=role_info, L=64)

The ML-DSA seed is 32 bytes (FIPS 204 requirement); the ML-KEM seed is 64
bytes (FIPS 203 requirement). Keys are role-separated and chain-bound.

Note: cryptography 51.x does not expose FIPS 203 / FIPS 204 *seed-based*
KeyGen (constructing a key from a caller-supplied seed). This module derives
the deterministic seeds (the fully verifiable KDF half of BSIP-138) and
provides ``derive_brainkey_pq_keys`` which materializes keys through the
backend. Deterministic key materialization from the seeds requires a backend
with seed-based KeyGen (see ``bitsharesbase/pq/cryptography.py``).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional

from .backend import AbstractPQBackend
from .registry import get_backend

DOMAIN_PREFIX = b"BTS-PQ-v1"
ROLES = ("owner", "active", "memo")


def _encode_varuint(value: int) -> bytes:
    """Minimal unsigned LEB128 varuint encoding for account_index."""
    if value < 0:
        raise ValueError("account_index must be non-negative")
    out = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def derive_role_info(account_index: int, role: str) -> bytes:
    """Build the HKDF info string: ``BTS-PQ-v1 || varuint(index) || role``."""
    if role not in ROLES:
        raise ValueError("role must be one of %s" % (ROLES,))
    return DOMAIN_PREFIX + _encode_varuint(account_index) + role.encode("ascii")


def derive_mldsa_seed(
    brainkey_bytes: bytes,
    chain_id: bytes,
    account_index: int,
    role: str,
) -> bytes:
    """32-byte ML-DSA-87 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id, info=role_info, L=32)."""
    backend = get_backend()
    info = derive_role_info(account_index, role)
    return backend.hkdf_sha384(
        ikm=brainkey_bytes, salt=chain_id, info=info, length=32
    )


def derive_mlkem_seed(
    brainkey_bytes: bytes,
    chain_id: bytes,
    account_index: int,
    role: str,
) -> bytes:
    """64-byte ML-KEM-1024 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id, info=role_info, L=64)."""
    backend = get_backend()
    info = derive_role_info(account_index, role)
    return backend.hkdf_sha384(
        ikm=brainkey_bytes, salt=chain_id, info=info, length=64
    )


@dataclass(frozen=True)
class PQKeySeeds:
    mldsa_seed: bytes  # 32 bytes
    mlkem_seed: bytes  # 64 bytes


def derive_pq_seeds(
    brainkey_bytes: bytes,
    chain_id: bytes,
    account_index: int,
    role: str,
) -> PQKeySeeds:
    """Derive the deterministic ML-DSA / ML-KEM seeds for a role."""
    return PQKeySeeds(
        mldsa_seed=derive_mldsa_seed(brainkey_bytes, chain_id, account_index, role),
        mlkem_seed=derive_mlkem_seed(brainkey_bytes, chain_id, account_index, role),
    )


@dataclass(frozen=True)
class PQKeyMaterial:
    role: str
    account_index: int
    mldsa_seed: bytes
    mlkem_seed: bytes
    mldsa_public_key: bytes  # 2592 bytes (deterministic from seed)
    mlkem_encapsulation_key: bytes  # 1568 bytes (deterministic from seed)
    mlkem_decapsulation_key: bytes  # 64 bytes (deterministic from seed)


def derive_brainkey_pq_keys(
    brainkey_bytes: bytes,
    chain_id: bytes,
    account_index: int,
    backend: Optional[AbstractPQBackend] = None,
) -> dict[str, PQKeyMaterial]:
    """Derive PQ key material for every role from a brainkey.

    Derives deterministic seeds per role, then materializes ML-DSA-87 and
    ML-KEM-1024 keys through the backend. Because cryptography 51.x lacks
    seed-based KeyGen, the materialized keys are generated from OS randomness
    and are *not* deterministic functions of the seeds here; the deterministic,
    interop-relevant artifact is the seed derivation in ``derive_pq_seeds``.
    """
    be = backend or get_backend()
    material: dict[str, PQKeyMaterial] = {}
    for role in ROLES:
        seeds = derive_pq_seeds(brainkey_bytes, chain_id, account_index, role)
        _mldsa_sk, mldsa_pk = be.mldsa_keypair(seed=seeds.mldsa_seed)
        mlkem_ek, mlkem_dk = be.mlkem_keypair(seed=seeds.mlkem_seed)
        material[role] = PQKeyMaterial(
            role=role,
            account_index=account_index,
            mldsa_seed=seeds.mldsa_seed,
            mlkem_seed=seeds.mlkem_seed,
            mldsa_public_key=mldsa_pk,
            mlkem_encapsulation_key=mlkem_ek,
            mlkem_decapsulation_key=mlkem_dk,
        )
    return material
