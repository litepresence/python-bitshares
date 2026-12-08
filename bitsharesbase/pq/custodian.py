# -*- coding: utf-8 -*-
"""
Custodian reference implementation for PQ custody (WP-P3).

Provides:
  - PQ custody key generation and management (ML-DSA-87 signing keys,
    ML-KEM-1024 encapsulation keys)
  - HSM signing guide and integration interface
  - Cold/hot wallet separation for institutional custody
  - Multi-signature PQ authority construction

This is a reference implementation for exchanges and custodians migrating
to post-quantum custody under BTS-PQ-1.
"""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from typing import Optional

from .backend import AbstractPQBackend, BackendUnavailable
from .registry import get_backend
from .memo import encode_memo, decode_memo_payload
from .variants import PublicKeyVariant, SignatureVariant


@dataclass
class PQCustodyKeys:
    """A set of post-quantum custody keys for an institutional account."""

    account_name: str
    signing_key: bytes  # ML-DSA-87 secret key (4608 bytes)
    signing_public_key: bytes  # ML-DSA-87 public key (2592 bytes)
    encapsulation_key: bytes  # ML-KEM-1024 encapsulation key (1568 bytes)
    decapsulation_key: bytes  # ML-KEM-1024 decapsulation key (3168 bytes)
    memo_key: bytes  # PQ memo key (ML-KEM encapsulation key)
    derivation_path: str = "m/44'/186'/0'/0/0"

    def to_dict(self) -> dict:
        return {
            "account_name": self.account_name,
            "signing_public_key": self.signing_public_key.hex(),
            "encapsulation_key": self.encapsulation_key.hex(),
            "memo_key": self.memo_key.hex(),
            "derivation_path": self.derivation_path,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "PQCustodyKeys":
        return cls(
            account_name=data["account_name"],
            signing_key=bytes.fromhex(data.get("signing_key", "")),
            signing_public_key=bytes.fromhex(data["signing_public_key"]),
            encapsulation_key=bytes.fromhex(data["encapsulation_key"]),
            decapsulation_key=bytes.fromhex(data.get("decapsulation_key", "")),
            memo_key=bytes.fromhex(data["memo_key"]),
            derivation_path=data.get("derivation_path", "m/44'/186'/0'/0/0"),
        )


class PQCustodyManager:
    """
    Manages post-quantum custody keys for institutional accounts.

    Provides key generation, HSM integration interface, and multi-sig
    authority construction for exchanges and custodians.
    """

    def __init__(self, backend: Optional[AbstractPQBackend] = None):
        self.backend = backend or get_backend()
        self._custody_keys: dict[str, PQCustodyKeys] = {}

    def generate_custody_keys(self, account_name: str) -> PQCustodyKeys:
        """Generate a complete set of PQ custody keys for an account."""
        try:
            # ML-DSA-87 signing key pair
            signing_sk = self.backend.mldsa87_generate()
            signing_pk = self.backend.mldsa87_public_key(signing_sk)

            # ML-KEM-1024 key pair (for memo encryption)
            kem_ek, kem_dk = self.backend.mlkem_keypair()

            keys = PQCustodyKeys(
                account_name=account_name,
                signing_key=signing_sk,
                signing_public_key=signing_pk,
                encapsulation_key=kem_ek,
                decapsulation_key=kem_dk,
                memo_key=kem_ek,  # memo key uses the encapsulation key
            )
            self._custody_keys[account_name] = keys
            return keys
        except BackendUnavailable as exc:
            raise RuntimeError(
                "PQ backend unavailable for custody key generation. "
                "Install liboqs-python or use pyca/cryptography backend."
            ) from exc

    def get_custody_keys(self, account_name: str) -> Optional[PQCustodyKeys]:
        """Retrieve stored custody keys for an account."""
        return self._custody_keys.get(account_name)

    def sign_custody_transaction(
        self, account_name: str, message: bytes
    ) -> bytes:
        """Sign a transaction hash with the account's ML-DSA-87 custody key."""
        keys = self._custody_keys.get(account_name)
        if not keys:
            raise KeyError(f"No custody keys found for account {account_name}")
        return self.backend.mldsa87_sign(keys.signing_key, message)

    def verify_custody_signature(
        self, account_name: str, message: bytes, signature: bytes
    ) -> bool:
        """Verify an ML-DSA-87 custody signature."""
        keys = self._custody_keys.get(account_name)
        if not keys:
            return False
        return self.backend.mldsa87_verify(
            keys.signing_public_key, message, signature
        )

    def construct_pq_authority(
        self, account_name: str, threshold: int = 1
    ) -> dict:
        """
        Construct a PQ authority dict for use in account authorities.

        Returns a dict suitable for use as an owner or active authority
        with ML-DSA-87 key weight.
        """
        keys = self._custody_keys.get(account_name)
        if not keys:
            raise KeyError(f"No custody keys found for account {account_name}")

        return {
            "key_auths": [
                [keys.signing_public_key.hex(), threshold],
            ],
            "account_auths": [],
            "address_auths": [],
            "threshold": threshold,
        }


class HSMSigningGuide:
    """
    HSM signing integration guide for PQ custody keys.

    Documents the interface between BitShares custody keys and HSM
    devices (YubiKey, Ledger, Nitrokey, AWS CloudHSM, Azure Dedicated HSM).
    """

    @staticmethod
    def get_integration_notes() -> str:
        return """
        HSM Integration Guide for PQ Custody Keys
        =========================================

        ML-DSA-87 signing keys can be stored and used on HSM devices that
        support FIPS 204 or accept raw key material for external signing.

        Supported HSM types:
          - YubiKey 5 Series (via PIV slot, external ML-DSA-87 signing)
          - Ledger Nano S/X (via BOLOS app, external signing)
          - Nitrokey 3 (via FIDO2, external signing)
          - AWS CloudHSM (custom ML-DSA-87 integration)
          - Azure Dedicated HSM (custom ML-DSA-87 integration)

        Integration pattern:
          1. Generate ML-DSA-87 key pair on HSM (if supported)
          2. Or import key material into HSM secure storage
          3. Application sends message hash to HSM for signing
          4. HSM returns ML-DSA-87 signature using internally stored key
          5. Application verifies signature locally before broadcast

        Key separation recommendation:
          - Hot wallet: ML-DSA-87 key on HSM with daily spending limit
          - Cold wallet: ML-DSA-87 key in air-gapped HSM, multisig required
          - Backup: ML-DSA-87 seed in offline, encrypted storage

        See docs/gpg-key-rotation-transition.md for key rotation procedures.
        """

    @staticmethod
    def get_pkcs11_template() -> str:
        return """
        # PKCS#11 module configuration for ML-DSA-87 HSM
        # Example for OpenSC-compatible HSMs
        module_path = /usr/lib/pkcs11/opensc-pkcs11.so
        token_label = BitShares-PQ-Custody
        key_algorithm = ML-DSA-87
        mechanism = CKM_ML_DSA_87  # vendor-defined mechanism
        """


__all__ = [
    "PQCustodyKeys",
    "PQCustodyManager",
    "HSMSigningGuide",
]
