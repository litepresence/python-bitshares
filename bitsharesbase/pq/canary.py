# -*- coding: utf-8 -*-
"""BTS-PQ-1 ECDSA Canary Verifier for python-bitshares SDK (BSIP-149).

Verifies the published ECDSA canary signature against the published seed
and public key. If verification fails, secp256k1 is cryptographically
compromised and the pq_emergency_sunset path is justified.

Per BSIP-149:
  seed_hash = SHA-256(CANARY_SEED)
  private_key = deterministic secp256k1 key from seed_hash (RFC 6979 keygen)
  public_key = private_key.get_public_key() (compressed, 33 bytes)
  signature = private_key.sign(CANARY_MESSAGE) (deterministic RFC 6979, 64-byte r||s)

The canary values are deterministic and reproduced here so the Python SDK
can independently verify that classical ECDSA still holds.

Published canary data (see docs/BSIP-149-ecdsa-canary.md):
  CANARY_SEED = "BTS-PQ-1 Canary Seed: 2026-12-08"
  CANARY_MESSAGE = "BTS-PQ-1 ECDSA Canary: The classical curve is broken"
  CANARY_PUBLIC_KEY_B58 = "BTS86ooEtMVyM2nnPKEgmHE66zoVjnkZUX4C9A3Nfx4mPHxFsahNT"
  CANARY_SIGNATURE_HEX = "75dd91b7e86828f804519c8651fb2fe722c31ce961836a29e6593074c751e5de1728baa22881c8a822144d7bb0e56f904c24ec3f49d3de1a4a9a3b49829da14e"
"""

import hashlib

import ecdsa

from .ecdsa_compat import compressed_pubkey

# --- Published canary data (see docs/BSIP-149-ecdsa-canary.md) ---
CANARY_SEED = "BTS-PQ-1 Canary Seed: 2026-12-08"
CANARY_MESSAGE = "BTS-PQ-1 ECDSA Canary: The classical curve is broken"
CANARY_PUBLIC_KEY_B58 = "BTS86ooEtMVyM2nnPKEgmHE66zoVjnkZUX4C9A3Nfx4mPHxFsahNT"
CANARY_SIGNATURE_HEX = "75dd91b7e86828f804519c8651fb2fe722c31ce961836a29e6593074c751e5de1728baa22881c8a822144d7bb0e56f904c24ec3f49d3de1a4a9a3b49829da14e"


def _bts58_decode_pubkey(b58_str: str) -> bytes:
    """Decode a BTS-prefixed base58 public key to raw 33-byte compressed key.

    BTS base58 format (standard): [33-byte key][4-byte SHA-256 checksum] - checksum LAST.
    Matches core's fc::ecc::public_key::from_base58.
    """
    from binascii import unhexlify

    from graphenebase.base58 import base58decode

    prefix = b"BTS"
    if not b58_str.startswith(prefix.decode("ascii")):
        raise ValueError("Public key missing BTS prefix")
    raw = unhexlify(base58decode(b58_str[len(prefix):]))
    if len(raw) < 37:
        raise ValueError("Public key too short for key + 4-byte checksum")
    # raw = [33-byte key][4-byte SHA-256 checksum] - checksum LAST
    key = raw[:33]
    checksum = raw[33:]
    # Verify SHA-256 checksum
    expected_check = hashlib.sha256(key).digest()[:4]
    if checksum != expected_check:
        raise ValueError("Public key checksum did not match")
    return key


def verify_canary() -> bool:
    """Verify the canary signature.

    Returns True if secp256k1 canary verifies (classical crypto still holds).
    Returns False if the canary fails (secp256k1 compromised).
    """
    # Derive the private key from the seed (deterministic keygen via SHA-256)
    seed_hash = hashlib.sha256(CANARY_SEED.encode("ascii")).digest()
    sk = ecdsa.SigningKey.from_string(seed_hash, curve=ecdsa.SECP256k1)

    # Reproduce the compressed public key (33 bytes)
    pub_key_bytes = compressed_pubkey(sk.get_verifying_key())

    # Verify against the published base58 key
    expected_pub = _bts58_decode_pubkey(CANARY_PUBLIC_KEY_B58)
    if pub_key_bytes != expected_pub:
        return False

    # Sign the message deterministically (RFC 6979), 64-byte r||s encoding
    sig = sk.sign_deterministic(
        CANARY_MESSAGE.encode("ascii"),
        hashfunc=hashlib.sha256,
        sigencode=ecdsa.util.sigencode_string,
    )

    # Compare with the published signature (64-byte r||s hex)
    return sig.hex() == CANARY_SIGNATURE_HEX


def is_secp256k1_compromised() -> bool:
    """Return True if the canary verification fails (secp256k1 compromised)."""
    return not verify_canary()
