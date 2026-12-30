# -*- coding: utf-8 -*-
"""pyca/cryptography (>= 52) backend for post-quantum primitives.

ML-KEM-1024 and ML-DSA-87 are provided by cryptography's AWS-LC-based
post-quantum releases. cryptography 52.x supports FIPS 203 / FIPS 204
*seed-based* KeyGen via ``from_seed_bytes``, so keys can be derived
deterministically from caller-supplied seeds (BSIP-138 brainkey derivation).

Argon2id and HKDF-SHA-384 come from cryptography's KDF module; AES-256-GCM
from its AEAD module.
"""

from __future__ import annotations

try:  # cryptography >= 52 exposes mldsa / mlkem
    from cryptography.hazmat.primitives.asymmetric import mldsa as _mldsa, mlkem as _mlkem
except ImportError:  # pragma: no cover - backend unavailable on older cryptography
    _mldsa = None
    _mlkem = None
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id as _Argon2id
from cryptography.hazmat.primitives import hashes as _hashes

from ecdsa import SECP256k1, SigningKey, VerifyingKey

from .backend import AbstractPQBackend, BackendUnavailable

# Default Argon2id wallet KDF floor: >= 64 MiB memory, t=3, p=1.
# memory_cost is expressed in KiB by cryptography; 64 MiB = 65536 KiB.
ARGON2ID_MEMORY_COST = 65536
ARGON2ID_TIME_COST = 3
ARGON2ID_PARALLELISM = 1

# High-value / protected-profile Argon2id tier (Spec 7.2): 256 MiB, t=3, p=1.
ARGON2ID_HIGH_MEMORY_COST = 262144
ARGON2ID_HIGH_TIME_COST = 3
ARGON2ID_HIGH_PARALLELISM = 1


class CryptographyBackend(AbstractPQBackend):
    """PQ backend backed by pyca/cryptography."""

    name = "pyca/cryptography"

    def __init__(self) -> None:
        import cryptography

        self._version = cryptography.__version__

    @property
    def version(self) -> str:
        return self._version

    # ---- ML-KEM-1024 -----------------------------------------------------

    def mlkem_keypair(self, seed: bytes | None = None) -> tuple[bytes, bytes]:
        """Generate an ML-KEM-1024 key pair.

        If ``seed`` (64 bytes) is given, the key is derived deterministically
        from it (FIPS 203). Otherwise OS randomness is used.
        Returns ``(encapsulation_key, decapsulation_key)`` as raw bytes.
        """
        if _mlkem is None:
            raise BackendUnavailable(
                "cryptography backend missing ML-KEM support "
                "(cryptography >= 52 required)"
            )
        if seed is not None:
            dk = _mlkem.MLKEM1024PrivateKey.from_seed_bytes(seed)
        else:
            dk = _mlkem.MLKEM1024PrivateKey.generate()
        ek = dk.public_key()
        return ek.public_bytes_raw(), dk.private_bytes_raw()

    def mlkem_encapsulate(self, ek: bytes) -> tuple[bytes, bytes]:
        if _mlkem is None:
            raise BackendUnavailable(
                "cryptography backend missing ML-KEM support "
                "(cryptography >= 52 required)"
            )
        public_key = _mlkem.MLKEM1024PublicKey.from_public_bytes(ek)
        shared_secret, ciphertext = public_key.encapsulate()
        return shared_secret, ciphertext

    def mlkem_decapsulate(self, dk: bytes, ciphertext: bytes) -> bytes:
        if _mlkem is None:
            raise BackendUnavailable(
                "cryptography backend missing ML-KEM support "
                "(cryptography >= 52 required)"
            )
        private_key = _mlkem.MLKEM1024PrivateKey.from_seed_bytes(dk)
        return private_key.decapsulate(ciphertext)

    # ---- ML-DSA-87 -------------------------------------------------------

    def mldsa_keypair(self, seed: bytes | None = None) -> tuple[bytes, bytes]:
        """Generate an ML-DSA-87 key pair.

        If ``seed`` (32 bytes) is given, the key is derived deterministically
        from it (FIPS 204). Otherwise OS randomness is used.
        Returns ``(secret_key_seed, public_key)`` as raw bytes.
        """
        if _mldsa is None:
            raise BackendUnavailable(
                "cryptography backend missing ML-DSA support "
                "(cryptography >= 52 required)"
            )
        if seed is not None:
            sk = _mldsa.MLDSA87PrivateKey.from_seed_bytes(seed)
        else:
            sk = _mldsa.MLDSA87PrivateKey.generate()
        pk = sk.public_key()
        return sk.private_bytes_raw(), pk.public_bytes_raw()

    def mldsa_sign(self, sk: bytes, message: bytes, context: bytes = b"") -> bytes:
        if _mldsa is None:
            raise BackendUnavailable(
                "cryptography backend missing ML-DSA support "
                "(cryptography >= 52 required)"
            )
        private_key = _mldsa.MLDSA87PrivateKey.from_seed_bytes(sk)
        return private_key.sign(message, context)

    def mldsa_verify(
        self, pk: bytes, message: bytes, signature: bytes, context: bytes = b""
    ) -> bool:
        if _mldsa is None:
            raise BackendUnavailable(
                "cryptography backend missing ML-DSA support "
                "(cryptography >= 52 required)"
            )
        public_key = _mldsa.MLDSA87PublicKey.from_public_bytes(pk)
        try:
            public_key.verify(signature, message, context)
        except Exception:
            return False
        return True

    def mldsa_get_public_key(self, sk: bytes) -> bytes:
        """Derive the ML-DSA-87 public key from a seed-form secret key."""
        if _mldsa is None:
            raise BackendUnavailable(
                "cryptography backend missing ML-DSA support "
                "(cryptography >=52 required)"
            )
        private_key = _mldsa.MLDSA87PrivateKey.from_seed_bytes(sk)
        return private_key.public_key().public_bytes_raw()

    # ---- Classical secp256k1 ECDH -----------------------------------------

    def ecdh_shared_secret(self, sk: bytes, pk: bytes) -> bytes:
        """Compute ECDH shared secret from secp256k1 private key ``sk`` and
        public key ``pk``.
        """
        from .ecdsa_compat import verifying_key_from_bytes

        signing_key = SigningKey.from_string(sk, curve=SECP256k1)
        verifying_key = verifying_key_from_bytes(pk)
        shared_point = signing_key.privkey.secret_multiplier * verifying_key.pubkey.point
        # Use x-coordinate as shared secret (32 bytes)
        return shared_point.x().to_bytes(32, "big")

    # ---- AES-256-GCM -----------------------------------------------------

    def aes_gcm_encrypt(
        self, key: bytes, nonce: bytes, plaintext: bytes
    ) -> tuple[bytes, bytes]:
        aesgcm = _AESGCM(key)
        ct_and_tag = aesgcm.encrypt(nonce, plaintext, None)
        # cryptography returns ciphertext || tag concatenated.
        return ct_and_tag[:-16], ct_and_tag[-16:]

    def aes_gcm_decrypt(
        self, key: bytes, nonce: bytes, ciphertext: bytes, tag: bytes
    ) -> bytes:
        aesgcm = _AESGCM(key)
        return aesgcm.decrypt(nonce, ciphertext + tag, None)

    # ---- Key derivation --------------------------------------------------

    def hkdf_sha384(self, ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
        hkdf = _HKDF(
            algorithm=_hashes.SHA384(),
            length=length,
            salt=salt,
            info=info,
        )
        return hkdf.derive(ikm)

    def argon2id(
        self,
        password: bytes,
        salt: bytes,
        time_cost: int = ARGON2ID_TIME_COST,
        memory_cost: int = ARGON2ID_MEMORY_COST,
        parallelism: int = ARGON2ID_PARALLELISM,
        length: int = 32,
    ) -> bytes:
        kdf = _Argon2id(
            salt=salt,
            length=length,
            iterations=time_cost,
            lanes=parallelism,
            memory_cost=memory_cost,
        )
        return kdf.derive(password)

    # ---- SLH-DSA (FIPS 205) ---------------------------------------------
    # Not yet available in pyca/cryptography (requires >= 52 with AWS-LC FIPS provider)

    def slhdsa_keypair(self, variant: int = 0) -> tuple[bytes, bytes]:
        raise NotImplementedError("SLH-DSA not available in pyca/cryptography backend")

    def slhdsa_sign(self, sk: bytes, message: bytes) -> bytes:
        raise NotImplementedError("SLH-DSA not available in pyca/cryptography backend")

    def slhdsa_verify(self, pk: bytes, message: bytes, signature: bytes) -> bool:
        raise NotImplementedError("SLH-DSA not available in pyca/cryptography backend")
