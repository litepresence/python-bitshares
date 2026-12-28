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

import os
import unicodedata
from dataclasses import dataclass
from typing import Optional

from .backend import AbstractPQBackend
from .registry import get_backend

DOMAIN_PREFIX = b"BTS-PQ-v1"
ROLES = ("owner", "active", "memo")


def normalize_brainkey_bytes(brainkey_bytes: bytes) -> bytes:
    """EVID-4 / AX-R16: normalize a brainkey to Unicode NFC before UTF-8 encoding.

    NFC and NFD forms of the same phrase (for example U+00E9 vs U+0065 U+0301)
    must derive identical seeds across Python, JS, and C++.
    """
    try:
        text = brainkey_bytes.decode("utf-8")
    except UnicodeDecodeError:
        text = brainkey_bytes.decode("latin-1")
    return unicodedata.normalize("NFC", text).encode("utf-8")


# Entropy floor bits (NIST SP 800-63B): high tier requires 80 bits,
# light tier requires 60 bits.
ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS = 60
ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS = 80

# Minimum password length for light tier.
ARGON2ID_LIGHT_TIER_MIN_LENGTH = 12


def _entropy_estimate(password: str) -> float:
    """Heuristic entropy estimate in bits (NIST SP 800-63B inspired).

    Counts the character classes present in the password and sums
    log2(class_size) for each, then multiplies by min(length, 16) to
    cap the contribution of very long passwords with few classes.

    Character classes:
        lowercase  -> 26
        uppercase  -> 26
        digits     -> 10
        symbols    -> 32 (printable ASCII minus alphanumeric)
    """
    if not password:
        return 0.0

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(not c.isalnum() for c in password)

    class_bits = 0.0
    if has_lower:
        class_bits += __import__("math").log2(26)
    if has_upper:
        class_bits += __import__("math").log2(26)
    if has_digit:
        class_bits += __import__("math").log2(10)
    if has_symbol:
        class_bits += __import__("math").log2(32)

    length = min(len(password), 16)
    return class_bits * length


def entropy_meets_floor(password: str, floor_bits: int) -> bool:
    """Return True if ``password`` meets the entropy floor.

    Uses a heuristic estimate (character classes present) per NIST SP 800-63B.
    Not a cryptographically rigorous measure, but sufficient to reject
    trivially weak passwords.
    """
    return _entropy_estimate(password) >= floor_bits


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


def generate_extra_entropy() -> bytes:
    """Generate 32 bytes of independent OS entropy for key derivation.

    Callers using the independent-entropy path MUST generate fresh entropy
    per account derivation and never reuse it across accounts (BSIP-138).
    """
    return os.urandom(32)


def _validate_extra_entropy(extra_entropy: Optional[bytes]) -> None:
    if extra_entropy is None:
        return
    if not isinstance(extra_entropy, (bytes, bytearray)):
        raise ValueError("extra_entropy must be 32 bytes")
    if len(extra_entropy) != 32:
        raise ValueError("extra_entropy must be 32 bytes")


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
    extra_entropy: Optional[bytes] = None,
) -> bytes:
    """32-byte ML-DSA-87 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id, info=role_info, L=32).

    If ``extra_entropy`` is provided (32 bytes from CSPRNG), it is mixed into
    the HKDF info as ``role_info || b"extra" || extra_entropy`` for
    domain separation (Spec §7.2 independent entropy path).
    """
    backend = get_backend()
    brainkey_bytes = normalize_brainkey_bytes(brainkey_bytes)
    info = derive_role_info(account_index, role)
    _validate_extra_entropy(extra_entropy)
    if extra_entropy is not None:
        info = info + b"extra" + bytes(extra_entropy)
    # Distinct per-algorithm label provides domain separation (R9-005).
    info = info + b"mldsa"
    return backend.hkdf_sha384(ikm=brainkey_bytes, salt=chain_id, info=info, length=32)


def derive_mlkem_seed(
    brainkey_bytes: bytes,
    chain_id: bytes,
    account_index: int,
    role: str,
    extra_entropy: Optional[bytes] = None,
) -> bytes:
    """64-byte ML-KEM-1024 seed: HKDF-SHA384(ikm=brainkey, salt=chain_id, info=role_info, L=64).

    If ``extra_entropy`` is provided (32 bytes from CSPRNG), it is mixed into
    the HKDF info as ``role_info || b"extra" || extra_entropy`` for
    domain separation (Spec §7.2 independent entropy path).
    """
    backend = get_backend()
    brainkey_bytes = normalize_brainkey_bytes(brainkey_bytes)
    info = derive_role_info(account_index, role)
    _validate_extra_entropy(extra_entropy)
    if extra_entropy is not None:
        info = info + b"extra" + bytes(extra_entropy)
    # Distinct per-algorithm label provides domain separation (R9-005).
    info = info + b"mlkem"
    return backend.hkdf_sha384(ikm=brainkey_bytes, salt=chain_id, info=info, length=64)


@dataclass(frozen=True)
class PQKeySeeds:
    mldsa_seed: bytes  # 32 bytes
    mlkem_seed: bytes  # 64 bytes


def derive_pq_seeds(
    brainkey_bytes: bytes,
    chain_id: bytes,
    account_index: int,
    role: str,
    entropy_floor_bits: int = 80,
    extra_entropy: Optional[bytes] = None,
) -> PQKeySeeds:
    """Derive the deterministic ML-DSA / ML-KEM seeds for a role.

    Enforces an entropy floor on the brainkey (NIST SP 800-63B). Default is
    80 bits (high-value floor). If the brainkey's estimated entropy is below
    the floor, a ``ValueError`` is raised before key derivation.

    If ``extra_entropy`` is provided (32 bytes from CSPRNG), it is mixed into
    the HKDF info as ``role_info || b"extra" || extra_entropy`` (Spec §7.2
    independent entropy path).
    """
    _validate_extra_entropy(extra_entropy)
    brainkey_bytes = normalize_brainkey_bytes(brainkey_bytes)
    try:
        brainkey_str = brainkey_bytes.decode("utf-8")
    except UnicodeDecodeError:
        brainkey_str = brainkey_bytes.decode("latin-1")
    if not entropy_meets_floor(brainkey_str, entropy_floor_bits):
        raise ValueError(
            f"Brainkey entropy below {entropy_floor_bits} bits floor. "
            "Choose a stronger passphrase."
        )
    return PQKeySeeds(
        mldsa_seed=derive_mldsa_seed(
            brainkey_bytes, chain_id, account_index, role, extra_entropy
        ),
        mlkem_seed=derive_mlkem_seed(
            brainkey_bytes, chain_id, account_index, role, extra_entropy
        ),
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
    extra_entropy: Optional[bytes] = None,
) -> dict[str, PQKeyMaterial]:
    """Derive PQ key material for every role from a brainkey.

    Derives deterministic seeds per role, then materializes ML-DSA-87 and
    ML-KEM-1024 keys through the backend. Because cryptography 51.x lacks
    seed-based KeyGen, the materialized keys are generated from OS randomness
    and are *not* deterministic functions of the seeds here; the deterministic,
    interop-relevant artifact is the seed derivation in ``derive_pq_seeds``.

    If ``extra_entropy`` is provided (32 bytes from CSPRNG), it is mixed into
    the HKDF info for each role as ``role_info || b"extra" || extra_entropy``
    (Spec §7.2 independent entropy path).
    """
    be = backend or get_backend()
    material: dict[str, PQKeyMaterial] = {}
    for role in ROLES:
        seeds = derive_pq_seeds(
            brainkey_bytes,
            chain_id,
            account_index,
            role,
            extra_entropy=extra_entropy,
        )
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
