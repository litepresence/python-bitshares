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
    3137    33     sender ephemeral classical secp256k1 public key
    3170    12     AES-GCM nonce
    3182    var    AES-256-GCM ciphertext || 16-byte tag

The GCM plaintext is the 4-byte SHA-256 checksum of the message followed by
the message itself. The checksum is now authenticated by GCM rather than being
a malleable append-only MAC.

During the hybrid window the shared secret is
HKDF-SHA-384(ss_classical || ss_pq, info=context, L=32); after sunset T only
ss_pq is used. ``ss_classical`` is computed via ephemeral secp256k1 ECDH to
the recipient's classical memo key.

When ``hybrid`` is False (pure PQ), the classical ephemeral key is 33 zero
bytes and only ``ss_pq`` is used for key derivation.
"""

from __future__ import annotations

import hashlib
import os
from typing import Optional

from ecdsa import SECP256k1, SigningKey, VerifyingKey

from .backend import AbstractPQBackend
from .ecdsa_compat import compressed_pubkey
from .pq_format import PQ_FORMAT_CURRENT, get_pq_format
from .registry import get_backend

PQ_MEMO_VERSION = 0x01
PQ_MEMO_MAGIC = b"PQ1"  # no-fork interim prefix (BSIP-139 Section 5.3)
MLKEM_1024_EK_LEN = 1568
MLKEM_1024_CT_LEN = 1568
SECP256K1_PUBKEY_LEN = 33
AES_GCM_NONCE_LEN = 12
AES_GCM_TAG_LEN = 16
CHECKSUM_LEN = 4
DERIVED_KEY_LEN = 32


class PQMemoError(Exception):
    """Raised on PQ memo encode/decode failure."""


def _context(
    sender_ek: bytes, recipient_ek: bytes, ciphertext: bytes,
    hybrid: bool, sender_classical_pub: Optional[bytes] = None
) -> bytes:
    """Domain-separation context binding both keys and the ciphertext.

    Prevents key-unknown-key-share and re-encapsulation attacks. Matches core's
    memo_context which includes sender_classical_pub (33 bytes, zero-filled in
    pure PQ mode).
    """
    h = hashlib.sha384()
    h.update(b"BTS-PQ-memo-v1" + (b"-hybrid" if hybrid else b"-pq"))
    h.update(sender_ek)
    h.update(recipient_ek)
    if sender_classical_pub:
        h.update(sender_classical_pub)
    elif hybrid:
        # In hybrid mode, sender_classical_pub is required.
        raise PQMemoError("sender_classical_pub required for hybrid memos")
    h.update(ciphertext)
    return h.digest()


def _derive_key(
    backend: AbstractPQBackend, shared_secret: bytes, context: bytes
) -> bytes:
    """Derive the AES-256-GCM key from the shared secret via HKDF-SHA-384."""
    return backend.hkdf_sha384(
        ikm=shared_secret, salt=b"", info=context, length=DERIVED_KEY_LEN
    )


def encode_memo(
    recipient_ek: bytes,
    nonce: Optional[bytes] = None,
    message: bytes = b"",
    hybrid: bool = False,
    backend: Optional[AbstractPQBackend] = None,
    recipient_classical_key: Optional[bytes] = None,
    sender_key_id: Optional[bytes] = None,
    recipient_key_id: Optional[bytes] = None,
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
        During the hybrid window, combine ``ss_classical`` (classical ECDH)
        with ``ss_pq`` (ML-KEM) via HKDF-SHA-384. After sunset, only
        ``ss_pq`` is used.
    backend:
        PQ backend to use. Defaults to the active backend.
    recipient_classical_key:
        Recipient's classical secp256k1 memo public key (33-byte compressed
        public key). Required when ``hybrid=True``; used to compute the
        classical ECDH shared secret. Ignored when ``hybrid=False``.
    sender_key_id:
        32-byte sender key id = SHA-384(tag || sender_memo_key_data)[:32].
        Appended to the payload per the canonical core wire layout. Defaults
        to 32 zero bytes when omitted (backward-compatible internal path).
    recipient_key_id:
        32-byte recipient key id = SHA-384(tag || recipient_memo_key_data)[:32].
        Appended to the payload per the canonical core wire layout. Defaults
        to 32 zero bytes when omitted.

    Returns
    -------
    bytes
        Canonical binary PQ memo payload:

        version(1) || sender_ek(1568) || kem_ct(1568) ||
        sender_classical_pub(33) || nonce(12) || ct+tag ||
        sender_key_id(32) || recipient_key_id(32).
    """
    be = backend or get_backend()
    if nonce is None:
        nonce = os.urandom(AES_GCM_NONCE_LEN)
    if len(nonce) != AES_GCM_NONCE_LEN:
        raise PQMemoError("nonce must be %d bytes" % AES_GCM_NONCE_LEN)

    if sender_key_id is not None and len(sender_key_id) != 32:
        raise PQMemoError("sender_key_id must be 32 bytes")
    if recipient_key_id is not None and len(recipient_key_id) != 32:
        raise PQMemoError("recipient_key_id must be 32 bytes")
    sender_key_id = sender_key_id or b"\x00" * 32
    recipient_key_id = recipient_key_id or b"\x00" * 32

    # Gated field: only emit PQ memos when PQ serialization is active.
    # Pre-activation, refuse to emit PQ-only payloads to avoid lost memos.
    if get_pq_format() != PQ_FORMAT_CURRENT:
        raise PQMemoError(
            "PQ memos require PQ serialization to be active; "
            "refusing to emit PQ-only payload in legacy format"
        )

    # Ephemeral sender ML-KEM key pair: encapsulate to recipient, embed sender ek.
    ek, _dk = be.mlkem_keypair()
    ss_pq, ciphertext = be.mlkem_encapsulate(recipient_ek)

    # Ephemeral classical secp256k1 key pair for hybrid ECDH.
    classical_sk = SigningKey.generate(curve=SECP256k1)
    classical_sk_bytes = classical_sk.to_string()
    classical_pk_bytes = compressed_pubkey(classical_sk.get_verifying_key())

    if hybrid:
        if recipient_classical_key is None:
            raise PQMemoError(
                "recipient_classical_key is required for hybrid memos"
            )
        if len(recipient_classical_key) != SECP256K1_PUBKEY_LEN:
            raise PQMemoError(
                "recipient_classical_key must be %d bytes"
                % SECP256K1_PUBKEY_LEN
            )
        ss_classical = be.ecdh_shared_secret(
            classical_sk_bytes, recipient_classical_key
        )
        # Combine ss_classical || ss_pq via HKDF-SHA-384.
        combined = ss_classical + ss_pq
        context = _context(ek, recipient_ek, ciphertext, hybrid=True,
                           sender_classical_pub=classical_pk_bytes)
        key = _derive_key(be, combined, context)
    else:
        # Pure PQ: classical ephemeral key is zero bytes, only ss_pq used.
        classical_pk_bytes = b"\x00" * SECP256K1_PUBKEY_LEN
        context = _context(ek, recipient_ek, ciphertext, hybrid=False,
                           sender_classical_pub=classical_pk_bytes)
        key = _derive_key(be, ss_pq, context)

    plaintext = hashlib.sha256(message).digest()[:CHECKSUM_LEN] + message
    ciphertext_and_tag = be.aes_gcm_encrypt(key, nonce, plaintext)
    ct_and_tag = ciphertext_and_tag[0] + ciphertext_and_tag[1]

    return (
        bytes([PQ_MEMO_VERSION])
        + ek
        + ciphertext
        + classical_pk_bytes
        + nonce
        + ct_and_tag
        + sender_key_id
        + recipient_key_id
    )


def decode_memo_payload(
    payload: bytes,
    recipient_dk: bytes,
    recipient_ek: bytes,
    hybrid: bool = False,
    backend: Optional[AbstractPQBackend] = None,
    recipient_classical_key: Optional[bytes] = None,
) -> bytes:
    """Decode a full canonical PQ memo payload to plaintext.

    Parses the version / sender ek / ciphertext / sender classical ephemeral
    pk / nonce / ct||tag layout, decapsulates the shared secret, decrypts with
    AES-256-GCM, and verifies the SHA-256 checksum authenticated by GCM.

    ``recipient_ek`` is the recipient's own ML-KEM-1024 encapsulation key; it
    is bound into the key-derivation context so both public keys participate
    (BSIP-139 binding requirement).

    ``recipient_classical_key`` is the recipient's classical secp256k1 memo
    private key (32-byte raw scalar). Required when ``hybrid=True``; used
    together with the sender's ephemeral classical public key (carried in the
    memo envelope) to recompute ``ss_classical``.
    """
    be = backend or get_backend()
    expected_len = (
        1
        + MLKEM_1024_EK_LEN
        + MLKEM_1024_CT_LEN
        + SECP256K1_PUBKEY_LEN
        + AES_GCM_NONCE_LEN
        + AES_GCM_TAG_LEN
    )
    # Canonical core layout appends sender_key_id(32) || recipient_key_id(32).
    # Legacy payloads omit them; accept both, read them when present.
    KEY_ID_LEN = 32
    KEY_IDS_LEN = 2 * KEY_ID_LEN
    if len(payload) < expected_len:
        raise PQMemoError("payload too short")

    pos = 0
    version = payload[pos]
    pos += 1
    if version != PQ_MEMO_VERSION:
        raise PQMemoError("unsupported memo version %d" % version)

    sender_ek = payload[pos : pos + MLKEM_1024_EK_LEN]
    pos += MLKEM_1024_EK_LEN
    ciphertext = payload[pos : pos + MLKEM_1024_CT_LEN]
    pos += MLKEM_1024_CT_LEN
    sender_classical_pk = payload[pos : pos + SECP256K1_PUBKEY_LEN]
    pos += SECP256K1_PUBKEY_LEN
    nonce = payload[pos : pos + AES_GCM_NONCE_LEN]
    pos += AES_GCM_NONCE_LEN

    # Canonical core layout appends sender_key_id(32) || recipient_key_id(32)
    # after ct+tag. Legacy payloads omit them; accept both, read when present.
    if len(payload) >= pos + KEY_IDS_LEN:
        ct_and_tag = payload[pos : len(payload) - KEY_IDS_LEN]
        sender_key_id = payload[len(payload) - KEY_IDS_LEN * 2 : len(payload) - KEY_IDS_LEN]
        recipient_key_id = payload[len(payload) - KEY_IDS_LEN :]
    else:
        ct_and_tag = payload[pos:]
        sender_key_id = None
        recipient_key_id = None

    ss_pq = be.mlkem_decapsulate(recipient_dk, ciphertext)

    if hybrid:
        if recipient_classical_key is None:
            raise PQMemoError(
                "recipient_classical_key is required for hybrid memos"
            )
        if len(recipient_classical_key) != 32:
            raise PQMemoError(
                "recipient_classical_key must be 32 bytes (secp256k1 private key)"
            )
        # Verify sender's classical ephemeral key is valid (non-zero).
        if all(b == 0 for b in sender_classical_pk):
            raise PQMemoError(
                "hybrid memo missing sender classical ephemeral key"
            )
        ss_classical = be.ecdh_shared_secret(
            recipient_classical_key, sender_classical_pk
        )
        # Combine ss_classical || ss_pq via HKDF-SHA-384.
        combined = ss_classical + ss_pq
        context = _context(sender_ek, recipient_ek, ciphertext, hybrid=True,
                           sender_classical_pub=sender_classical_pk)
        key = _derive_key(be, combined, context)
    else:
        # Pure PQ: classical key is zero bytes, only ss_pq used.
        if any(b != 0 for b in sender_classical_pk):
            raise PQMemoError(
                "pure-PQ memo must have zero classical ephemeral key"
            )
        context = _context(sender_ek, recipient_ek, ciphertext, hybrid=False,
                           sender_classical_pub=sender_classical_pk)
        key = _derive_key(be, ss_pq, context)

    ct = ct_and_tag[:-AES_GCM_TAG_LEN]
    tag = ct_and_tag[-AES_GCM_TAG_LEN:]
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
    recipient_classical_key: Optional[bytes] = None,
    sender_key_id: Optional[bytes] = None,
    recipient_key_id: Optional[bytes] = None,
) -> dict:
    """Encode a PQ memo to a dict suitable for transfer operations.

    Returns ``{"message": hex, "nonce": hex, "version": int, "from_ek": hex,
    "to_ek": hex, "ct": hex, "sender_key_id": hex, "recipient_key_id": hex}``.

    ``nonce`` is hex-encoded raw bytes (not a decimal string) so the wire
    bytes round-trip exactly. ``sender_key_id``/``recipient_key_id`` are the
    32-byte SHA-384(tag || memo_key_data)[:32] key ids from the canonical
    core wire layout; they default to 32 zero bytes when omitted.
    """
    be = get_backend()
    if nonce is None:
        nonce = os.urandom(AES_GCM_NONCE_LEN)
    if len(nonce) != AES_GCM_NONCE_LEN:
        raise PQMemoError("nonce must be %d bytes" % AES_GCM_NONCE_LEN)
    ek, _dk = be.mlkem_keypair()
    ss_pq, ciphertext = be.mlkem_encapsulate(recipient_ek)

    if hybrid:
        if recipient_classical_key is None:
            raise PQMemoError(
                "recipient_classical_key is required for hybrid memos"
            )
        classical_sk = SigningKey.generate(curve=SECP256k1)
        classical_sk_bytes = classical_sk.to_string()
        classical_pk_bytes = compressed_pubkey(classical_sk.get_verifying_key())
        ss_classical = be.ecdh_shared_secret(
            classical_sk_bytes, recipient_classical_key
        )
        combined = ss_classical + ss_pq
        context = _context(ek, recipient_ek, ciphertext, hybrid=True,
                           sender_classical_pub=classical_pk_bytes)
        key = _derive_key(be, combined, context)
        from_ek = classical_pk_bytes.hex()
    else:
        classical_pk_bytes = b"\x00" * SECP256K1_PUBKEY_LEN
        context = _context(ek, recipient_ek, ciphertext, hybrid=False,
                           sender_classical_pub=classical_pk_bytes)
        key = _derive_key(be, ss_pq, context)
        from_ek = ek.hex()

    plaintext = hashlib.sha256(message.encode("utf8")).digest()[
        :CHECKSUM_LEN
    ] + message.encode("utf8")
    ct_and_tag = be.aes_gcm_encrypt(key, nonce, plaintext)
    ct = ct_and_tag[0]
    tag = ct_and_tag[1]
    sender_key_id = sender_key_id or b"\x00" * 32
    recipient_key_id = recipient_key_id or b"\x00" * 32
    if len(sender_key_id) != 32:
        raise PQMemoError("sender_key_id must be 32 bytes")
    if len(recipient_key_id) != 32:
        raise PQMemoError("recipient_key_id must be 32 bytes")
    return {
        "message": (ct + tag).hex(),
        "nonce": nonce.hex(),
        "version": PQ_MEMO_VERSION,
        "from_ek": from_ek,
        "to_ek": recipient_ek.hex(),
        "ct": ciphertext.hex(),
        "sender_key_id": sender_key_id.hex(),
        "recipient_key_id": recipient_key_id.hex(),
    }