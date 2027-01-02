# -*- coding: utf-8 -*-
"""Wallet v2: Argon2id + AES-256-GCM encrypted key store (Section 7.2).

Replaces the weak single-pass-KDF wallet format with a versioned, memory-hard
design:

* file format version 2
* passphrase hardened with tiered Argon2id (light 64 MiB / high 256 MiB,
  t=3, p=1) from WP-P0
* account-bound, domain-separated salt: ``SHA-384(prefix(account,tier) ||
  random16)[:16]`` per Spec 7.2
* master key encrypted with AES-256-GCM under the Argon2id-derived KEK
* each private key (WIF) encrypted with AES-256-GCM under the master key
* v1 import path: unlock a v1 store, re-encrypt its keys under v2

File format (JSON)::

    {
      "version": 2,
      "kdf": "argon2id",
      "tier": "light" | "high",
      "account": "<account name or null>",
      "kdf_params": {memory_cost, time_cost, parallelism, length},
      "salt": "<hex>",
      "master_key": {"nonce": "<hex>", "ct": "<hex>", "tag": "<hex>"},
      "keys": { "<pubkey>": {"nonce": "<hex>", "ct": "<hex>", "tag": "<hex>"} }
    }
"""

from __future__ import annotations

import json
import os
from typing import Optional

from .backend import AbstractPQBackend
from .brainkey import (
    ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS,
    ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS,
    entropy_meets_floor,
)
from .kdf import (
    ARGON2ID_TIER_LIGHT,
    Argon2idParams,
    derive_wallet_key,
    new_salt,
    normalize_tier,
)
from .registry import get_backend

WALLET_VERSION = 2

# Minimum passphrase length for wallet v2. Shorter passphrases are rejected
# with WalletV2Error to prevent weak passphrase brute-force attacks.
# Spec §7.2: light tier requires 12 characters minimum.
MIN_PASSPHRASE_LEN = 12


def validate_passphrase(passphrase: str) -> None:
    """Reject passphrases that are too weak.

    Raises WalletV2Error if the passphrase is shorter than MIN_PASSPHRASE_LEN
    characters or contains no character variety (all same character).
    """
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise WalletV2Error(
            "passphrase too short: minimum %d characters required" % MIN_PASSPHRASE_LEN
        )
    if len(set(passphrase)) == 1:
        raise WalletV2Error("passphrase too weak: all characters are identical")


class WalletV2Error(Exception):
    """Raised on wallet v2 create/load/unlock failure."""


class WalletV2Locked(WalletV2Error):
    """Raised when operating on a locked wallet."""


class WalletV2:
    """File-backed wallet v2: Argon2id passphrase KDF + AES-256-GCM."""

    def __init__(self, backend: Optional[AbstractPQBackend] = None):
        self.be = backend or get_backend()
        self._locked = True
        self._master_key: Optional[bytes] = None
        self._salt: Optional[bytes] = None
        self._kdf_params: Optional[Argon2idParams] = None
        self._account: Optional[str] = None
        self._tier: str = ARGON2ID_TIER_LIGHT
        self._master_ct: Optional[dict] = None  # {nonce, ct, tag} hex
        self._keys: dict[str, dict] = {}  # pubkey -> {nonce, ct, tag} hex
        self._pq_keys: dict[str, dict] = {}  # pubkey -> {nonce, ct, tag} hex (PQ keys)
        self._pq_memo_key: Optional[str] = None  # BTSKEM-prefixed base58 PQ memo key
        self._path: Optional[str] = None

    # ---- creation ---------------------------------------------------------

    @classmethod
    def create(
        cls,
        passphrase: str,
        path: Optional[str] = None,
        backend: Optional[AbstractPQBackend] = None,
        params: Optional[Argon2idParams] = None,
        account: Optional[str] = None,
        tier: str = ARGON2ID_TIER_LIGHT,
        extra_entropy: Optional[bytes] = None,
    ) -> "WalletV2":
        """Create a new wallet v2, derive the master key, and (if ``path`` is
        given) write the encrypted file. The wallet is unlocked in memory.

        ``account`` binds the Argon2id salt to the account identifier per
        Spec 7.2; when omitted the salt is random-only. ``tier`` selects the
        light (64 MiB) or high (256 MiB) Argon2id parameters.

        If ``extra_entropy`` is provided (32 bytes from a CSPRNG), it is mixed
        into the KEK derivation as independent entropy beyond the passphrase.
        """
        self = cls(backend=backend)
        validate_passphrase(passphrase)
        tier = normalize_tier(tier)
        # Enforce entropy floor per Spec 7.2 / AD-9-126
        floor_bits = (
            ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS
            if tier == "high"
            else ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS
        )
        if not entropy_meets_floor(passphrase, floor_bits):
            raise WalletV2Error(
                "passphrase does not meet entropy floor: %d bits required for %s tier"
                % (floor_bits, tier)
            )
        self._tier = tier
        self._account = account
        self._salt = new_salt(account=account, tier=tier)
        # Reject caller-supplied params whose tier differs from the requested
        # tier (AD-9-127): a high-tier wallet must not use light-tier params.
        if params is not None and params.tier != tier:
            raise WalletV2Error(
                "Argon2idParams tier %s does not match requested tier %s"
                % (params.tier, tier)
            )
        self._kdf_params = params or Argon2idParams.for_tier(tier)
        kek = derive_wallet_key(
            passphrase,
            self._salt,
            params=self._kdf_params,
            backend=self.be,
            extra_entropy=extra_entropy,
        )
        master_key = os.urandom(32)
        self._master_key = master_key
        nonce = os.urandom(12)
        ct, tag = self.be.aes_gcm_encrypt(kek, nonce, master_key)
        self._master_ct = {"nonce": nonce.hex(), "ct": ct.hex(), "tag": tag.hex()}
        self._locked = False
        self._path = path
        if path:
            self.save(path)
        return self

    # ---- unlock / lock ----------------------------------------------------

    def unlock(
        self, passphrase: str, extra_entropy: Optional[bytes] = None
    ) -> None:
        """Unlock the wallet by deriving the KEK and decrypting the master key.

        If ``extra_entropy`` is provided (32 bytes from a CSPRNG), it is mixed
        into the wallet KEK derivation as independent entropy beyond the
        passphrase (per Spec 7.2 / AD-9-126).
        """
        if self._master_ct is None:
            raise WalletV2Error("wallet has no master key")
        validate_passphrase(passphrase)
        # Enforce entropy floor per Spec 7.2 / AD-9-126
        floor_bits = (
            ARGON2ID_HIGH_TIER_ENTROPY_FLOOR_BITS
            if self._tier == "high"
            else ARGON2ID_LIGHT_TIER_ENTROPY_FLOOR_BITS
        )
        if not entropy_meets_floor(passphrase, floor_bits):
            raise WalletV2Error(
                "passphrase does not meet entropy floor: %d bits required for %s tier"
                % (floor_bits, self._tier)
            )
        try:
            kek = derive_wallet_key(
                passphrase,
                self._salt,
                params=self._kdf_params,
                backend=self.be,
                extra_entropy=extra_entropy,
            )
            nonce = bytes.fromhex(self._master_ct["nonce"])
            ct = bytes.fromhex(self._master_ct["ct"])
            tag = bytes.fromhex(self._master_ct["tag"])
            self._master_key = bytearray(self.be.aes_gcm_decrypt(kek, nonce, ct, tag))
        except Exception as exc:  # wrong passphrase -> authentication failure
            self._master_key = None
            self._locked = True
            raise WalletV2Error("wrong passphrase") from exc
        self._locked = False

    def lock(self) -> None:
        """Clear the decrypted master key from memory (best-effort zeroize)."""
        if isinstance(self._master_key, bytearray):
            self._master_key[:] = b"\x00" * len(self._master_key)
        self._master_key = None
        self._locked = True

    @property
    def locked(self) -> bool:
        return self._locked

    @property
    def tier(self) -> str:
        """Argon2id tier this wallet was created with (``light`` or ``high``)."""
        return self._tier

    @property
    def account(self) -> Optional[str]:
        """Account identifier bound into the Argon2id salt, if any."""
        return self._account

    # ---- key store --------------------------------------------------------

    def _pub(self, public_key) -> str:
        # Use the base58 key string as the unique identifier (PublicKeyVariant
        # and graphenebase.PublicKey both provide to_public_key_string).
        to_str = getattr(public_key, "to_public_key_string", None)
        if to_str is not None:
            return to_str()
        return str(public_key)

    def add_key(self, wif: str, public_key) -> None:
        """Encrypt ``wif`` under the master key and store it keyed by pubkey."""
        if self._locked:
            raise WalletV2Locked("wallet is locked")
        if self._master_key is None:
            raise WalletV2Error("no master key")
        pub = self._pub(public_key)
        nonce = os.urandom(12)
        ct, tag = self.be.aes_gcm_encrypt(self._master_key, nonce, wif.encode("utf8"))
        self._keys[pub] = {"nonce": nonce.hex(), "ct": ct.hex(), "tag": tag.hex()}

    def get_private_key(self, public_key) -> str:
        """Decrypt and return the WIF stored for ``public_key``."""
        if self._locked:
            raise WalletV2Locked("wallet is locked")
        if self._master_key is None:
            raise WalletV2Error("no master key")
        pub = self._pub(public_key)
        entry = self._keys.get(pub)
        if entry is None:
            raise KeyError("no private key for %s" % pub)
        try:
            nonce = bytes.fromhex(entry["nonce"])
            ct = bytes.fromhex(entry["ct"])
            tag = bytes.fromhex(entry["tag"])
            wif = self.be.aes_gcm_decrypt(self._master_key, nonce, ct, tag)
        except Exception as exc:
            raise WalletV2Error("failed to decrypt private key") from exc
        return wif.decode("utf8")

    def get_public_keys(self):
        return list(self._keys.keys())

    def get_pq_keys(self):
        return list(self._pq_keys.keys())

    def add_pq_key(self, pq_private_key: bytes, public_key) -> None:
        """Encrypt a PQ private key (ML-DSA seed or ML-KEM decapsulation key)
        under the master key and store it keyed by public key string."""
        if self._locked:
            raise WalletV2Locked("wallet is locked")
        if self._master_key is None:
            raise WalletV2Error("no master key")
        pub = self._pub(public_key)
        nonce = os.urandom(12)
        ct, tag = self.be.aes_gcm_encrypt(self._master_key, nonce, pq_private_key)
        self._pq_keys[pub] = {"nonce": nonce.hex(), "ct": ct.hex(), "tag": tag.hex()}

    def get_pq_key(self, public_key) -> bytes:
        """Decrypt and return the PQ private key stored for ``public_key``."""
        if self._locked:
            raise WalletV2Locked("wallet is locked")
        if self._master_key is None:
            raise WalletV2Error("no master key")
        pub = self._pub(public_key)
        entry = self._pq_keys.get(pub)
        if entry is None:
            raise KeyError("no PQ private key for %s" % pub)
        try:
            nonce = bytes.fromhex(entry["nonce"])
            ct = bytes.fromhex(entry["ct"])
            tag = bytes.fromhex(entry["tag"])
            return self.be.aes_gcm_decrypt(self._master_key, nonce, ct, tag)
        except Exception as exc:
            raise WalletV2Error("failed to decrypt PQ private key") from exc

    def get_pq_private_key(self, public_key) -> bytes:
        """Alias for :meth:`get_pq_key` — returns the raw PQ private key
        (ML-DSA seed or ML-KEM decapsulation key) stored for ``public_key``."""
        return self.get_pq_key(public_key)

    def import_pq_key(self, pq_wif: str, public_key) -> None:
        """Import a PQ private key from PQ-WIF format.

        PQ-WIF is ``"PQ-WIF:" + base58(32-byte ML-DSA seed)``. The seed is
        stored encrypted under the master key, keyed by ``public_key``.

        :param pq_wif: PQ-WIF string ``"PQ-WIF:<base58>"``.
        :param public_key: Public key to associate with the imported key.
        """
        if not pq_wif.startswith("PQ-WIF:"):
            raise ValueError("PQ-WIF must start with 'PQ-WIF:' prefix")
        seed_b58 = pq_wif[len("PQ-WIF:"):]
        from graphenebase.base58 import b58decode
        seed_hex = b58decode(seed_b58)
        seed = bytes.fromhex(seed_hex)
        if len(seed) != 32:
            raise ValueError(
                "PQ-WIF seed must be 32 bytes, got %d" % len(seed)
            )
        self.add_pq_key(seed, public_key)

    def import_pq_memo_key(self, memo_key_b58: str) -> None:
        """Import a PQ memo key (BTSKEM-prefixed base58) into the wallet.

        Validates the BTSKEM prefix and checksum, then stores the key string
        for later export via :meth:`export_pq_memo_key`. The memo key is a
        public key (ML-KEM-1024 encapsulation key) — no private key is
        required.

        :param memo_key_b58: BTSKEM-prefixed base58 PQ memo key.
        :raises WalletV2Locked: if the wallet is locked.
        :raises ValueError: if the key string is not a valid BTSKEM key.
        """
        if self._locked:
            raise WalletV2Locked("wallet is locked")
        from .variants import KemKeyVariant

        # Validate the BTSKEM key format (prefix + SHA-384 checksum).
        KemKeyVariant.from_kem_string(memo_key_b58)
        self._pq_memo_key = memo_key_b58

    def export_pq_memo_key(self) -> Optional[str]:
        """Export the stored PQ memo key (BTSKEM-prefixed base58).

        Returns ``None`` if no PQ memo key has been imported.

        :raises WalletV2Locked: if the wallet is locked.
        """
        if self._locked:
            raise WalletV2Locked("wallet is locked")
        return self._pq_memo_key

    # ---- persistence ------------------------------------------------------

    def save(self, path: Optional[str] = None) -> None:
        """Write the encrypted wallet to ``path`` (JSON)."""
        path = path or self._path
        if path is None:
            raise WalletV2Error("no path to save to")
        data = {
            "version": WALLET_VERSION,
            "kdf": "argon2id",
            "tier": self._tier,
            "account": self._account,
            "kdf_params": {
                "memory_cost": self._kdf_params.memory_cost,
                "time_cost": self._kdf_params.time_cost,
                "parallelism": self._kdf_params.parallelism,
                "length": self._kdf_params.length,
            },
            "salt": self._salt.hex(),
            "master_key": self._master_ct,
            "keys": self._keys,
            "pq_keys": self._pq_keys,
            "pq_memo_key": self._pq_memo_key,
        }
        with open(path, "w") as f:
            json.dump(data, f)
        self._path = path

    @classmethod
    def load(cls, path: str, backend: Optional[AbstractPQBackend] = None) -> "WalletV2":
        """Load a locked wallet v2 from ``path``. Call ``unlock`` before use."""
        self = cls(backend=backend)
        with open(path) as f:
            data = json.load(f)
        if data.get("version") != WALLET_VERSION:
            raise WalletV2Error(
                "unsupported wallet version %r" % (data.get("version"),)
            )
        self._salt = bytes.fromhex(data["salt"])
        self._tier = normalize_tier(data.get("tier", ARGON2ID_TIER_LIGHT))
        self._account = data.get("account")
        kdf_params = dict(data["kdf_params"])
        kdf_params.setdefault("tier", self._tier)
        self._kdf_params = Argon2idParams(**kdf_params)
        self._master_ct = data["master_key"]
        self._keys = data.get("keys", {})
        self._pq_keys = data.get("pq_keys", {})
        self._pq_memo_key = data.get("pq_memo_key")
        self._locked = True
        self._master_key = None
        self._path = path
        return self

    # ---- v1 import --------------------------------------------------------

    @classmethod
    def import_v1(
        cls,
        v1_store,
        v1_passphrase: str,
        new_passphrase: str,
        path: Optional[str] = None,
        backend: Optional[AbstractPQBackend] = None,
        params: Optional[Argon2idParams] = None,
        account: Optional[str] = None,
        tier: str = ARGON2ID_TIER_LIGHT,
    ) -> "WalletV2":
        """Import keys from an unlocked v1 key store into a new v2 wallet.

        ``v1_store`` must expose ``getPublicKeys()`` and
        ``getPrivateKeyForPublicKey(pub)`` returning the decrypted WIF (the
        graphenestorage encrypted-key-store interface). The v1 store must be
        unlocked with ``v1_passphrase`` by the caller before importing.
        """
        self = cls.create(
            new_passphrase,
            path=path,
            backend=backend,
            params=params,
            account=account,
            tier=tier,
        )
        for pub in v1_store.getPublicKeys():
            wif = v1_store.getPrivateKeyForPublicKey(pub)
            self.add_key(wif, pub)
        return self
