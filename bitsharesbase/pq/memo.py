# -*- coding: utf-8 -*-
"""Post-quantum memo encryption (BSIP-139).

Replaces graphenebase's malleable secp256k1 ECIES (ECDH to SHA-512 to
AES-256-CBC with a 4-byte SHA-256 checksum) with ML-KEM-1024 encapsulation
plus AES-256-GCM, with an HKDF-SHA-384 hybrid combiner during the transition
window.

Canonical binary memo layout:

    offset  size   field
    0       1      version (0x01)
    1       1568   sender ephemeral ML-KEM-1024 encapsulation key
    1569    1568   ML-KEM-1024 ciphertext (encapsulated to recipient ek)
    3137    12     AES-GCM nonce (sequence number)
    3149    var    AES-256-GCM ciphertext || 16-byte tag

The GCM plaintext is the 4-byte SHA-256 checksum of the message followed by
the message itself. The checksum is now authenticated by GCM rather than being
a malleable append-only MAC.

During the hybrid window the shared secret is
HKDF-SHA-384(ss_classical || ss_pq, info=context, L=32); after sunset T only
ss_pq is used. This module implements the PQ path and exposes a ``hybrid``
flag that selects the hybrid context string.
"""

from __future__ import annotations

import hashlib
import os
from typing import Optional

from .backend import AbstractPQBackend
from .registry import get_backend

PQ_MEMO_VERSION = 0x01
PQ_MEMO_MAGIC = b"PQ1"  # no-fork interim prefix (BSIP-139 Section 5.3)
MLKEM_1024_EK_LEN = 1568
MLKEM_1024_CT_LEN = 1568
AES_GCM_NONCE_LEN = 12
AES_GCM_TAG_LEN = 16
CHECKSUM_LEN = 4
DERIVED_KEY_LEN = 32


class PQMemoError(Exception):
    """Raised on PQ memo encode/decode failure."""


def _context(sender_ek: bytes, recipient_ek: bytes, ciphertext: bytes, hybrid: bool) -> bytes:
    """Domain-separation context binding both keys and the ciphertext.

    Prevents key-unknown-key-share and re-encapsulation attacks.
    """
    h = hashlib.sha384()
    h.update(b"BTS-PQ-memo-v1" + (b"-hybrid" if hybrid else b"-pq"))
    h.update(sender_ek)
    h.update(recipient_ek)
    h.update(ciphertext)
    return h.digest()


def _derive_key(backend: AbstractPQBackend, shared_secret: bytes, context: bytes) -> bytes:
    """Derive the AES-256-GCM key from the shared secret via HKDF-SHA-384."""
    return backend.hkdf_sha384(ikm=shared_secret, salt=b"", info=context, length=DERIVED_KEY_LEN)


def encode_memo(
    recipient_ek: bytes,
    nonce: Optional[bytes] = None,
    message: bytes = b"",
    hybrid: bool = False,
    backend: Optional[AbstractPQBackend] = None,
) -> bytes:
    """Encrypt ``message`` for ``recipient_ek`` using an ephemeral ML-KEM key.

    Parameters
    ----------
    recipient_ek:
        Recipient's ML-KEM-1024 encapsulation key (published PQ memo key).
    nonce:
        12-byte AES-GCM nonce. Generated randomly if omitted.
    message:
        Plaintext memo bytes.
    hybrid:
        Selects the hybrid context string (hybrid transition window).
    backend:
        PQ backend to use. Defaults to the active backend.

    Returns
    -------
    bytes
        Canonical binary PQ memo payload (version + sender ek + ct + nonce +
        ciphertext || tag).
    """
    be = backend or get_backend()
    if nonce is None:
        nonce = os.urandom(AES_GCM_NONCE_LEN)
    if len(nonce) != AES_GCM_NONCE_LEN:
        raise PQMemoError("nonce must be %d bytes" % AES_GCM_NONCE_LEN)

    # Ephemeral sender key pair: encapsulate to recipient, embed sender ek.
    ek, _dk = be.mlkem_keypair()
    shared_secret, ciphertext = be.mlkem_encapsulate(recipient_ek)

    context = _context(ek, recipient_ek, ciphertext, hybrid=hybrid)
    key = _derive_key(be, shared_secret, context)

    plaintext = hashlib.sha256(message).digest()[:CHECKSUM_LEN] + message
    ciphertext_and_tag = be.aes_gcm_encrypt(key, nonce, plaintext)
    ct_and_tag = ciphertext_and_tag[0] + ciphertext_and_tag[1]

    return (
        bytes([PQ_MEMO_VERSION])
        + ek
        + ciphertext
        + nonce
        + ct_and_tag
    )


def decode_memo_payload(
    payload: bytes,
    recipient_dk: bytes,
    recipient_ek: bytes,
    hybrid: bool = False,
    backend: Optional[AbstractPQBackend] = None,
) -> bytes:
    """Decode a full canonical PQ memo payload to plaintext.

    Parses the version / sender ek / ciphertext / nonce / ct||tag layout,
    decapsulates the shared secret, decrypts with AES-256-GCM, and verifies
    the SHA-256 checksum authenticated by GCM.

    ``recipient_ek`` is the recipient's own ML-KEM-1024 encapsulation key; it
    is bound into the key-derivation context so both public keys participate
    (BSIP-139 binding requirement).
    """
    be = backend or get_backend()
    expected_len = (
        1 + MLKEM_1024_EK_LEN + MLKEM_1024_CT_LEN + AES_GCM_NONCE_LEN + AES_GCM_TAG_LEN
    )
    if len(payload) < expected_len:
        raise PQMemoError("payload too short")

    pos = 0
    version = payload[pos]
    pos += 1
    if version != PQ_MEMO_VERSION:
        raise PQMemoError("unsupported memo version %d" % version)

    sender_ek = payload[pos:pos + MLKEM_1024_EK_LEN]
    pos += MLKEM_1024_EK_LEN
    ciphertext = payload[pos:pos + MLKEM_1024_CT_LEN]
    pos += MLKEM_1024_CT_LEN
    nonce = payload[pos:pos + AES_GCM_NONCE_LEN]
    pos += AES_GCM_NONCE_LEN
    ciphertext_and_tag = payload[pos:]

    shared_secret = be.mlkem_decapsulate(recipient_dk, ciphertext)
    context = _context(sender_ek, recipient_ek, ciphertext, hybrid=hybrid)
    key = _derive_key(be, shared_secret, context)

    ct = ciphertext_and_tag[:-AES_GCM_TAG_LEN]
    tag = ciphertext_and_tag[-AES_GCM_TAG_LEN:]
    plaintext = be.aes_gcm_decrypt(key, nonce, ct, tag)

    checksum = plaintext[:CHECKSUM_LEN]
    message = plaintext[CHECKSUM_LEN:]
    expected = hashlib.sha256(message).digest()[:CHECKSUM_LEN]
    if checksum != expected:
        raise PQMemoError("checksum verification failure")
    return message


def encode_memo_dict(
    recipient_ek: bytes,
    nonce: Optional[bytes] = None,
    message: str = "",
    hybrid: bool = False,
) -> dict:
    """Encode a PQ memo to a dict suitable for transfer operations.

    Returns ``{"message": hex, "nonce": str, "version": int, "from_ek": hex,
    "to_ek": hex, "ct": hex}``.
    """
    be = get_backend()
    if nonce is None:
        nonce = os.urandom(AES_GCM_NONCE_LEN)
    ek, _dk = be.mlkem_keypair()
    shared_secret, ciphertext = be.mlkem_encapsulate(recipient_ek)
    context = _context(ek, recipient_ek, ciphertext, hybrid=hybrid)
    key = _derive_key(be, shared_secret, context)
    plaintext = (
        hashlib.sha256(message.encode("utf8")).digest()[:CHECKSUM_LEN]
        + message.encode("utf8")
    )
    ct_and_tag = be.aes_gcm_encrypt(key, nonce, plaintext)
    return {
        "message": (ct_and_tag[0] + ct_and_tag[1]).hex(),
        "nonce": str(int.from_bytes(nonce, "big")),
        "version": PQ_MEMO_VERSION,
        "from_ek": ek.hex(),
        "to_ek": recipient_ek.hex(),
        "ct": ciphertext.hex(),
    }
