# -*- coding: utf-8 -*-
"""Argon2id wallet key derivation function (WP-P0, subtask 4).

Memory-hard KDF for wallet v2 passphrase hardening: at least 64 MiB memory,
t=3, p=1, targeting ~0.5 s on target hardware. Parameters are constants so
every wallet derives keys identically and the floor can be audited.

Derives a wallet encryption key from a passphrase and a random 16-byte salt.
The salt is stored alongside the ciphertext; the derived key feeds AES-256-GCM
wallet encryption.
"""

from __future__ import annotations

from dataclasses import dataclass

from .backend import AbstractPQBackend
from .cryptography import (
    ARGON2ID_MEMORY_COST,
    ARGON2ID_TIME_COST,
    ARGON2ID_PARALLELISM,
)
from .registry import get_backend

# Argon2id wallet KDF floor (BSIP-138 / Section 7.2).
# memory_cost is expressed in KiB by cryptography: 64 MiB = 65536 KiB.
ARGON2ID_SALT_LEN = 16
ARGON2ID_KEY_LEN = 32


@dataclass(frozen=True)
class Argon2idParams:
    time_cost: int = ARGON2ID_TIME_COST
    memory_cost: int = ARGON2ID_MEMORY_COST
    parallelism: int = ARGON2ID_PARALLELISM
    length: int = ARGON2ID_KEY_LEN

    def __post_init__(self) -> None:
        if self.memory_cost < 65536:
            raise ValueError("memory_cost must be >= 65536 KiB (64 MiB)")
        if self.time_cost < 1:
            raise ValueError("time_cost must be >= 1")
        if self.parallelism < 1:
            raise ValueError("parallelism must be >= 1")
        if self.length < 16:
            raise ValueError("length must be >= 16 bytes")


def derive_wallet_key(
    password: str | bytes,
    salt: bytes,
    params: Argon2idParams | None = None,
    backend: AbstractPQBackend | None = None,
) -> bytes:
    """Derive a 32-byte wallet encryption key from ``password`` and ``salt``.

    Uses Argon2id with the wallet KDF floor (>= 64 MiB, t=3, p=1).
    """
    be = backend or get_backend()
    if isinstance(password, str):
        password = password.encode("utf8")
    if len(salt) != ARGON2ID_SALT_LEN:
        raise ValueError("salt must be %d bytes" % ARGON2ID_SALT_LEN)
    p = params or Argon2idParams()
    return be.argon2id(
        password=password,
        salt=salt,
        time_cost=p.time_cost,
        memory_cost=p.memory_cost,
        parallelism=p.parallelism,
        length=p.length,
    )


def new_salt() -> bytes:
    """Generate a random 16-byte Argon2id salt."""
    from os import urandom

    return urandom(ARGON2ID_SALT_LEN)
