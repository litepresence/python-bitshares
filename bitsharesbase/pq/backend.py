# -*- coding: utf-8 -*-
"""Abstract backend interface for post-quantum crypto operations.

Concrete backends (pyca/cryptography, liboqs-python) implement this interface.
The memo, KDF and brainkey modules depend only on this interface, never on a
particular crypto library, so implementations can be swapped or cross-checked
without changing call sites.
"""

from __future__ import annotations

from abc import ABC, abstractmethod


class BackendUnavailable(Exception):
    """Raised when a requested backend cannot be instantiated."""


class AbstractPQBackend(ABC):
    """Interface for post-quantum cryptographic operations.

    All byte strings are raw (unencoded) unless noted. Key sizes follow
    FIPS 203 / FIPS 204:

    * ML-KEM-1024: encapsulation key 1568 B, decapsulation key 64 B,
      shared secret 32 B, ciphertext 1568 B.
    * ML-DSA-87: secret key seed 32 B, public key 2592 B, signature 4627 B.
    """

    # ---- algorithm identification ---------------------------------------

    @property
    @abstractmethod
    def name(self) -> str:
        """Human-readable backend name (e.g. ``pyca/cryptography``)."""

    @property
    @abstractmethod
    def version(self) -> str:
        """Backend library version string."""

    # ---- ML-KEM-1024 (FIPS 203) -----------------------------------------

    @abstractmethod
    def mlkem_keypair(self) -> tuple[bytes, bytes]:
        """Generate an ML-KEM-1024 key pair.

        Returns ``(encapsulation_key, decapsulation_key)`` as raw bytes.
        """

    @abstractmethod
    def mlkem_encapsulate(self, ek: bytes) -> tuple[bytes, bytes]:
        """Encapsulate a shared secret to an ML-KEM-1024 encapsulation key.

        Returns ``(shared_secret, ciphertext)``.
        """

    @abstractmethod
    def mlkem_decapsulate(self, dk: bytes, ciphertext: bytes) -> bytes:
        """Decapsulate an ML-KEM-1024 ciphertext to the shared secret."""

    # ---- ML-DSA-87 (FIPS 204) -------------------------------------------

    @abstractmethod
    def mldsa_keypair(self) -> tuple[bytes, bytes]:
        """Generate an ML-DSA-87 key pair.

        Returns ``(secret_key_seed, public_key)`` as raw bytes.
        """

    @abstractmethod
    def mldsa_sign(self, sk: bytes, message: bytes, context: bytes = b"") -> bytes:
        """Sign ``message`` with ML-DSA-87 secret key ``sk`` under ``context``."""

    @abstractmethod
    def mldsa_verify(
        self, pk: bytes, message: bytes, signature: bytes, context: bytes = b""
    ) -> bool:
        """Verify an ML-DSA-87 signature. Returns ``True`` on success."""

    def mldsa_get_public_key(self, sk: bytes) -> bytes:
        """Derive the ML-DSA-87 public key from a secret key.

        Optional capability. Backends whose secret key format cannot be
        expanded to a public key (liboqs-python has no pk-from-sk API) keep
        this default, which raises ``NotImplementedError``. Signature
        verification never needs it; receive-code export does.
        """
        raise NotImplementedError(
            "%s does not support deriving an ML-DSA-87 public key from a "
            "secret key" % self.name
        )

    # ---- Classical secp256k1 ECDH (hybrid memo support) -------------------

    @abstractmethod
    def ecdh_shared_secret(self, sk: bytes, pk: bytes) -> bytes:
        """Compute ECDH shared secret from secp256k1 private key ``sk`` and
        public key ``pk``. Returns the raw shared secret bytes.
        """

    # ---- Symmetric encryption (AES-256-GCM) -----------------------------

    @abstractmethod
    def aes_gcm_encrypt(
        self, key: bytes, nonce: bytes, plaintext: bytes
    ) -> tuple[bytes, bytes]:
        """AES-256-GCM encrypt. Returns ``(ciphertext, tag)``."""

    @abstractmethod
    def aes_gcm_decrypt(
        self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes
    ) -> bytes:
        """AES-256-GCM decrypt and verify. Raises on authentication failure."""

    # ---- Key derivation -------------------------------------------------

    @abstractmethod
    def hkdf_sha384(self, ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
        """HKDF-SHA-384 extract-and-expand to ``length`` bytes."""

    @abstractmethod
    def argon2id(
        self,
        password: bytes,
        salt: bytes,
        time_cost: int = 3,
        memory_cost: int = 65536,
        parallelism: int = 1,
        length: int = 32,
    ) -> bytes:
        """Argon2id key derivation.

        Defaults match the wallet KDF floor: >= 64 MiB memory, t=3, p=1.
        """

    # ---- SLH-DSA (FIPS 205) ---------------------------------------------
    # Optional: not all backends support SLH-DSA (e.g., pyca/cryptography < 52)
    # Implementations should raise NotImplementedError if unavailable.

    @abstractmethod
    def slhdsa_keypair(self, variant: int = 0) -> tuple[bytes, bytes]:
        """Generate an SLH-DSA key pair.

        Args:
            variant: 0 for SLH-DSA-128s, 1 for SLH-DSA-256s.

        Returns ``(secret_key, public_key)`` as raw bytes.
        Public key includes the parameter set identifier as first byte.
        """

    @abstractmethod
    def slhdsa_sign(self, sk: bytes, message: bytes) -> bytes:
        """Sign ``message`` with SLH-DSA secret key ``sk``."""

    @abstractmethod
    def slhdsa_verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        """Verify an SLH-DSA signature. Returns ``True`` on success."""
