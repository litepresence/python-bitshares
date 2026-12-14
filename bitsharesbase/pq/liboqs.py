# -*- coding: utf-8 -*-
"""Optional liboqs-python backend for testing and cross-validation.

Only registered when ``liboqs-python`` is installed. liboqs provides ML-KEM
and ML-DSA but not AES-GCM / HKDF / Argon2id, so this backend composes liboqs
for the KEM/signature primitives with pyca/cryptography for the symmetric and
KDF primitives. If cryptography is also absent, instantiation raises
``BackendUnavailable``.
"""

from __future__ import annotations

from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF as _HKDF
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id as _Argon2id
from cryptography.hazmat.primitives import hashes as _hashes

from .backend import AbstractPQBackend, BackendUnavailable
from .cryptography import (
    ARGON2ID_MEMORY_COST,
    ARGON2ID_TIME_COST,
    ARGON2ID_PARALLELISM,
)

try:  # liboqs-python is optional
    import oqs as _oqs
except ImportError:  # pragma: no cover - exercised only when liboqs-python present
    _oqs = None


class LibOQSBackend(AbstractPQBackend):
    """PQ backend backed by liboqs-python (KEM/signature) + cryptography (sym/KDF)."""

    name = "liboqs"

    def __init__(self) -> None:
        if _oqs is None:
            raise BackendUnavailable("liboqs-python is not installed")
        import cryptography

        self._version = (
            "liboqs-python + pyca/cryptography %s" % cryptography.__version__
        )

    @property
    def version(self) -> str:
        return self._version

    # ---- ML-KEM-1024 -----------------------------------------------------

    def mlkem_keypair(self) -> tuple[bytes, bytes]:
        with _oqs.KeyEncapsulation("ML-KEM-1024") as kem:
            ek = kem.generate_keypair()
            dk = kem.export_secret_key()
        return ek, dk

    def mlkem_encapsulate(self, ek: bytes) -> tuple[bytes, bytes]:
        with _oqs.KeyEncapsulation("ML-KEM-1024") as kem:
            ciphertext, shared_secret = kem.encap_secret(ek)
        return shared_secret, ciphertext

    def mlkem_decapsulate(self, dk: bytes, ciphertext: bytes) -> bytes:
        with _oqs.KeyEncapsulation("ML-KEM-1024") as kem:
            kem.import_secret_key(dk)
            return kem.decap_secret(ciphertext)

    # ---- ML-DSA-87 -------------------------------------------------------

    def mldsa_keypair(self) -> tuple[bytes, bytes]:
        with _oqs.Signature("ML-DSA-87") as sig:
            pk = sig.generate_keypair()
            sk = sig.export_secret_key()
        return sk, pk

    def mldsa_sign(self, sk: bytes, message: bytes, context: bytes = b"") -> bytes:
        # liboqs-python does not support prehash/context separation in this binding.
        with _oqs.Signature("ML-DSA-87") as sig:
            sig.import_secret_key(sk)
            return sig.sign(message)

    def mldsa_verify(
        self, pk: bytes, message: bytes, signature: bytes, context: bytes = b""
    ) -> bool:
        with _oqs.Signature("ML-DSA-87") as sig:
            try:
                return sig.verify(message, signature, pk)
            except Exception:
                return False

    # ---- AES-256-GCM -----------------------------------------------------

    def aes_gcm_encrypt(
        self, key: bytes, nonce: bytes, plaintext: bytes
    ) -> tuple[bytes, bytes]:
        aesgcm = _AESGCM(key)
        ct_and_tag = aesgcm.encrypt(nonce, plaintext, None)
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
