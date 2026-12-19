# -*- coding: utf-8 -*-
"""Argon2id wallet key derivation function (WP-P0, subtask 4).

Memory-hard KDF for wallet v2 passphrase hardening. Two tiers are defined by
Spec 7.2: a light tier at 64 MiB, t=3, p=1 for browsers and low-value wallets,
and a high tier at 256 MiB, t=3, p=1 for high-value wallets and the protected
profile. Parameters are constants so every wallet derives keys identically and
the floor can be audited.

Salts are domain-separated and account-bound. A wallet salt is

    SHA-384( SHA-384("BTS-PQ-<TIER>/v1/" || account) || random16 )[:16]

so the same password never yields the same seed for two accounts, and the
stored salt stays unique per wallet through the fresh random half. The result
is deterministic given ``(account, tier, random)``, which lets the C++ and JS
SDKs reproduce the same vectors. ``new_salt()`` with no account keeps the
legacy random-only behaviour for callers that have no account context.

The derived key feeds AES-256-GCM wallet encryption.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Optional

from .backend import AbstractPQBackend
from .cryptography import (
    ARGON2ID_HIGH_MEMORY_COST,
    ARGON2ID_HIGH_PARALLELISM,
    ARGON2ID_HIGH_TIME_COST,
    ARGON2ID_MEMORY_COST,
    ARGON2ID_PARALLELISM,
    ARGON2ID_TIME_COST,
)
from .registry import get_backend

# Argon2id wallet KDF floor (BSIP-138 / Section 7.2).
# memory_cost is expressed in KiB by cryptography: 64 MiB = 65536 KiB.
ARGON2ID_SALT_LEN = 16
ARGON2ID_KEY_LEN = 32

# Tier names and their domain-separation prefixes (Spec 7.2).
ARGON2ID_TIER_LIGHT = "light"
ARGON2ID_TIER_HIGH = "high"
ARGON2ID_TIERS = (ARGON2ID_TIER_LIGHT, ARGON2ID_TIER_HIGH)
ARGON2ID_SALT_DOMAINS = {
    ARGON2ID_TIER_LIGHT: b"BTS-PQ-LIGHT/v1/",
    ARGON2ID_TIER_HIGH: b"BTS-PQ-HIGH/v1/",
}

# High tier Argon2id parameter floor (256 MiB = 262144 KiB).
ARGON2ID_HIGH_MEMORY_FLOOR = ARGON2ID_HIGH_MEMORY_COST


def normalize_tier(tier: str) -> str:
    """Validate and normalise an Argon2id tier name."""
    if not isinstance(tier, str):
        raise ValueError("tier must be a string")
    normalised = tier.lower()
    if normalised not in ARGON2ID_TIERS:
        raise ValueError("tier must be one of %s" % (ARGON2ID_TIERS,))
    return normalised


def salt_domain(tier: str = ARGON2ID_TIER_LIGHT) -> bytes:
    """Domain-separation prefix for ``tier`` (``BTS-PQ-LIGHT/v1/`` or ``BTS-PQ-HIGH/v1/``)."""
    return ARGON2ID_SALT_DOMAINS[normalize_tier(tier)]


def account_salt_prefix(account: str, tier: str = ARGON2ID_TIER_LIGHT) -> bytes:
    """SHA-384 of ``domain_prefix || account`` (48 bytes).

    The account identifier is bound into the salt so two accounts with the
    same password derive different wallet keys.
    """
    if not isinstance(account, str) or not account:
        raise ValueError("account must be a non-empty string")
    return hashlib.sha384(salt_domain(tier) + account.encode("utf8")).digest()


def new_salt(
    account: Optional[str] = None,
    tier: str = ARGON2ID_TIER_LIGHT,
    random: Optional[bytes] = None,
) -> bytes:
    """Generate a 16-byte Argon2id salt.

    With ``account``, the salt is account-bound and domain-separated:
    ``SHA-384(account_salt_prefix(account, tier) || random)[:16]``. Without an
    account, a plain random salt is returned (legacy callers).

    ``random`` must be 16 bytes when supplied and defaults to ``os.urandom``.
    The result is deterministic given ``(account, tier, random)``.
    """
    tier = normalize_tier(tier)
    if random is None:
        from os import urandom

        random_bytes = urandom(ARGON2ID_SALT_LEN)
    else:
        if not isinstance(random, (bytes, bytearray)):
            raise ValueError("random must be bytes")
        random_bytes = bytes(random)
        if len(random_bytes) != ARGON2ID_SALT_LEN:
            raise ValueError("random must be %d bytes" % ARGON2ID_SALT_LEN)
    if account is None:
        return random_bytes
    prefix = account_salt_prefix(account, tier)
    return hashlib.sha384(prefix + random_bytes).digest()[:ARGON2ID_SALT_LEN]


@dataclass(frozen=True)
class Argon2idParams:
    time_cost: int = ARGON2ID_TIME_COST
    memory_cost: int = ARGON2ID_MEMORY_COST
    parallelism: int = ARGON2ID_PARALLELISM
    length: int = ARGON2ID_KEY_LEN
    tier: str = ARGON2ID_TIER_LIGHT

    def __post_init__(self) -> None:
        object.__setattr__(self, "tier", normalize_tier(self.tier))
        if self.memory_cost < 65536:
            raise ValueError("memory_cost must be >= 65536 KiB (64 MiB)")
        if (
            self.tier == ARGON2ID_TIER_HIGH
            and self.memory_cost < ARGON2ID_HIGH_MEMORY_FLOOR
        ):
            raise ValueError(
                "high tier memory_cost must be >= %d KiB (256 MiB)"
                % ARGON2ID_HIGH_MEMORY_FLOOR
            )
        if self.time_cost < 1:
            raise ValueError("time_cost must be >= 1")
        if self.parallelism < 1:
            raise ValueError("parallelism must be >= 1")
        if self.length != 32:
            raise ValueError("length must be 32 bytes (AES-256-GCM key size)")

    @classmethod
    def for_tier(cls, tier: str = ARGON2ID_TIER_LIGHT) -> "Argon2idParams":
        """Return the normative parameters for ``tier`` (Spec 7.2)."""
        tier = normalize_tier(tier)
        if tier == ARGON2ID_TIER_HIGH:
            return cls(
                time_cost=ARGON2ID_HIGH_TIME_COST,
                memory_cost=ARGON2ID_HIGH_MEMORY_COST,
                parallelism=ARGON2ID_HIGH_PARALLELISM,
                tier=tier,
            )
        return cls(
            time_cost=ARGON2ID_TIME_COST,
            memory_cost=ARGON2ID_MEMORY_COST,
            parallelism=ARGON2ID_PARALLELISM,
            tier=tier,
        )


def derive_wallet_key(
    password: str | bytes,
    salt: bytes,
    params: Argon2idParams | None = None,
    backend: AbstractPQBackend | None = None,
) -> bytes:
    """Derive a 32-byte wallet encryption key from ``password`` and ``salt``.

    Uses Argon2id with the selected tier (light: >= 64 MiB, high: >= 256 MiB),
    t=3, p=1, then expands via HKDF-SHA-384 with fixed info string to produce
    the final 32-byte KEK (per Spec 7.2 / AD-9-125).
    """
    be = backend or get_backend()
    if isinstance(password, str):
        password = password.encode("utf8")
    if len(salt) != ARGON2ID_SALT_LEN:
        raise ValueError("salt must be %d bytes" % ARGON2ID_SALT_LEN)
    p = params or Argon2idParams()
    argon2id_output = be.argon2id(
        password=password,
        salt=salt,
        time_cost=p.time_cost,
        memory_cost=p.memory_cost,
        parallelism=p.parallelism,
        length=p.length,
    )
    # HKDF-SHA-384 expansion: Argon2id output -> 32-byte KEK
    info = b"BTS-PQ-WALLET-KEK/v1"
    return be.hkdf_sha384(ikm=argon2id_output, salt=b"", info=info, length=32)
