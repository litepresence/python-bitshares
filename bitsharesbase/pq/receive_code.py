# -*- coding: utf-8 -*-
"""RK-3: BTS-KA-RECEIVE/v1 signed receive-code codec (BTS-KA-1).

A receive code pairs a recipient's ML-DSA-87 identity key (the key the 20-byte
key address hashes) with the recipient's ML-KEM-1024 memo encapsulation key,
bound by an ML-DSA-87 signature over::

    "BTS-KA-RECEIVE/v1" || 0x01 || 0x00 || 0x00 || mldsa_pk || 0x00 || mlkem_ek

(empty FIPS 204 context). A sender verifies the code against the target
bts1 address before encrypting a BSIP-139 memo to the code's memo key, so
funds can move to a key address before the key ever touches the chain.

Canonical binary layout (8791 bytes, no length prefixes)::

    offset  size   field
    01      version (0x01)
   1       1 flags (0x00)
    21      identity tag (0x00 = ML-DSA-87)
   3       2592   ML-DSA-87 identity public key
  25951       memo tag (0x00 = ML-KEM-1024)
   2596    1568    ML-KEM-1024 memo encapsulation key
  41644627 ML-DSA-87 binding signature
   8791    total

Sender verification fails closed: any length/version/flag/tag mismatch,
address-hash mismatch, or signature failure rejects the code. Byte-for-byte
compatible with ``lib/ecc/src/receiveCode.js`` (bitshares-js) and the shared
golden vectors in ``build/fixtures/ka_receive_code_vectors.json``.
"""

from __future__ import annotations

import base64
from typing import Any, Optional, Union

from .address import derive_pq_address, parse_pq_address
from .registry import get_backend

VERSION = 0x01
FLAGS = 0x00
ID_TAG = 0x00 # ML-DSA-87 signing key
MEMO_TAG = 0x00 # ML-KEM-1024 encapsulation key

ML_DSA_87_PUBLIC_KEY_SIZE = 2592
ML_KEM_1024_ENCAP_KEY_SIZE = 1568
ML_DSA_87_SIGNATURE_SIZE = 4627

OFFSET_VERSION = 0
OFFSET_FLAGS = 1
OFFSET_ID_TAG = 2
OFFSET_ID_PK = 3
OFFSET_MEMO_TAG = OFFSET_ID_PK + ML_DSA_87_PUBLIC_KEY_SIZE  # 2595
OFFSET_MEMO_EK = OFFSET_MEMO_TAG + 1  # 2596
OFFSET_SIG = OFFSET_MEMO_EK + ML_KEM_1024_ENCAP_KEY_SIZE  # 4164

RECEIVE_CODE_SIZE = (
   1 + 1 +1 + ML_DSA_87_PUBLIC_KEY_SIZE
    + 1 + ML_KEM_1024_ENCAP_KEY_SIZE
    + ML_DSA_87_SIGNATURE_SIZE
)  # 8791

BINDING_DOMAIN = b"BTS-KA-RECEIVE/v1"


class ReceiveCodeError(ValueError):
    """Raised on structural (parse/export) failures.

    ``verify_receive_code`` never raises: bad input yields an ``ok=False``
    result with a ``reason`` and ``stage`` instead.
    """


def _binding_message(identity_pk: bytes, memo_ek: bytes) -> bytes:
    """Build the signed binding message (spec section 8.2). No NUL terminator."""
    return (
        BINDING_DOMAIN
        + bytes([VERSION, FLAGS, ID_TAG])
        + identity_pk
        + bytes([MEMO_TAG])
        + memo_ek
    )


def parse_receive_code(binary: Union[bytes, bytearray]) -> dict:
    """Parse a canonical receive code.

    Raises:
        ReceiveCodeError: on any structural or framing error (wrong size,
            version, flags, or key tags).
    """
    if not isinstance(binary, (bytes, bytearray)):
        raise ReceiveCodeError("receive code must be bytes")
    binary = bytes(binary)
    if len(binary) != RECEIVE_CODE_SIZE:
        raise ReceiveCodeError(
            "receive code must be %d bytes, got %d" % (RECEIVE_CODE_SIZE, len(binary))
        )

    version = binary[OFFSET_VERSION]
    flags = binary[OFFSET_FLAGS]
    id_tag = binary[OFFSET_ID_TAG]
    memo_tag = binary[OFFSET_MEMO_TAG]

    if version != VERSION:
        raise ReceiveCodeError(
            "unsupported receive-code version 0x%02x" % version
        )
    if flags != FLAGS:
        raise ReceiveCodeError(
            "unsupported receive-code flags 0x%02x" % flags
        )
    if id_tag != ID_TAG:
        raise ReceiveCodeError(
            "unsupported identity key tag 0x%02x" % id_tag
        )
    if memo_tag != MEMO_TAG:
        raise ReceiveCodeError("unsupported memo key tag 0x%02x" % memo_tag)

    identity_pk = binary[OFFSET_ID_PK : OFFSET_ID_PK + ML_DSA_87_PUBLIC_KEY_SIZE]
    memo_ek = binary[OFFSET_MEMO_EK : OFFSET_MEMO_EK + ML_KEM_1024_ENCAP_KEY_SIZE]
    binding_sig = binary[OFFSET_SIG : OFFSET_SIG + ML_DSA_87_SIGNATURE_SIZE]

    # The address is derivable from the identity key (spec section 6.2).
    address = derive_pq_address(identity_pk)

    return {
        "version": version,
        "flags": flags,
        "identity_pk": identity_pk,
        "memo_ek": memo_ek,
        "binding_sig": binding_sig,
        "address": address,
    }


def _addresses_equal(a: str, b: str) -> bool:
    """True iff two bech32m addresses decode to the same 20-byte hash."""
    try:
        return parse_pq_address(a) == parse_pq_address(b)
    except ValueError:
        return False


def _fail(stage: str, reason: str) -> dict:
    return {"ok": False, "stage": stage, "reason": reason}


def verify_receive_code(
    code: Union[bytes, bytearray, dict],
    target_address: str,
    backend=None,
) -> dict:
    """Sender-side verification, fail closed (spec section 8.3).

    Checks, in order: framing/version/flags/tags, the 20-byte address match
    between the code's identity key and the targeted address, then the
    ML-DSA-87 binding signature. Only on success is the memo encapsulation
    key returned. Never raises on bad input.

    Args:
        code: canonical 8791-byte binary, or a ``parse_receive_code`` dict.
        target_address: the bts1 address the sender is targeting.
        backend: optional PQ backend; defaults to the active backend.

    Returns:
        ``{"ok": True, "memo_ek": bytes}`` on success, otherwise
        ``{"ok": False, "stage": stage, "reason": str}`` where stage is one
        of ``"parse"``, ``"address"``, ``"signature"``. The stage tags drive
        the shared JS/Python interop matrix.
    """
    # Stage 1: framing.
    try:
        if isinstance(code, (bytes, bytearray)):
            parsed = parse_receive_code(code)
        elif isinstance(code, dict):
            required = ("identity_pk", "memo_ek", "binding_sig")
            missing = [k for k in required if not isinstance(code.get(k), (bytes, bytearray))]
            if missing:
                raise ReceiveCodeError(
                    "parsed receive code missing fields: %s" % ", ".join(missing)
                )
            parsed = {
                "identity_pk": bytes(code["identity_pk"]),
                "memo_ek": bytes(code["memo_ek"]),
                "binding_sig": bytes(code["binding_sig"]),
            }
        else:
            raise ReceiveCodeError("receive code must be bytes or a parsed dict")
    except ReceiveCodeError as err:
        return _fail("parse", str(err))

    # Stage 2: address binding. Recompute the address from the identity key
    # rather than trusting any pre-computed field (fail closed).
    if not isinstance(target_address, str):
        return _fail("address", "target address must be a string")
    try:
        code_address = derive_pq_address(parsed["identity_pk"])
    except ValueError as err:
        return _fail("parse", "identity key rejected: %s" % err)
    if not _addresses_equal(code_address, target_address):
        return _fail(
            "address",
            "receive code identity key does not match the target address",
        )

    # Stage 3: binding signature (empty FIPS 204 context).
    be = backend or get_backend()
    msg = _binding_message(parsed["identity_pk"], parsed["memo_ek"])
    try:
        valid = be.mldsa_verify(parsed["identity_pk"], msg, parsed["binding_sig"], b"")
    except Exception as err:  # backend errors are rejections, not crashes
        return _fail("signature", "signature verification error: %s" % err)
    if not valid:
        return _fail("signature", "binding signature verification failed")

    return {"ok": True, "memo_ek": parsed["memo_ek"]}


def export_receive_code(mldsa_sk: bytes, mlkem_ek: bytes, backend=None) -> bytes:
    """Recipient-side export: sign the binding message and wrap both keys.

    Args:
        mldsa_sk: ML-DSA-87 signing secret key (seed form for the
            pyca/cryptography backend).
        mlkem_ek: ML-KEM-1024 encapsulation key (1568 bytes).
        backend: optional PQ backend. Export requires a backend that supports
            ``mldsa_get_public_key`` (the liboqs backend does not).

    Returns:
       8791-byte canonical receive code.

    Raises:
        ReceiveCodeError: on bad argument types/sizes or signature size
            mismatch.
        NotImplementedError: on backends without pk-from-sk derivation.
    """
    be = backend or get_backend()
    if not isinstance(mldsa_sk, (bytes, bytearray)):
        raise ReceiveCodeError("mldsa_sk must be bytes")
    if not isinstance(mlkem_ek, (bytes, bytearray)) or len(mlkem_ek) != ML_KEM_1024_ENCAP_KEY_SIZE:
        raise ReceiveCodeError(
            "mlkem_ek must be %d bytes" % ML_KEM_1024_ENCAP_KEY_SIZE
        )

    identity_pk = be.mldsa_get_public_key(bytes(mldsa_sk))
    if len(identity_pk) != ML_DSA_87_PUBLIC_KEY_SIZE:
        raise ReceiveCodeError(
            "derived identity key must be %d bytes, got %d"
            % (ML_DSA_87_PUBLIC_KEY_SIZE, len(identity_pk))
        )

    msg = _binding_message(identity_pk, bytes(mlkem_ek))
    sig = be.mldsa_sign(bytes(mldsa_sk), msg, b"")
    if len(sig) != ML_DSA_87_SIGNATURE_SIZE:
        raise ReceiveCodeError(
            "unexpected signature length %d" % len(sig)
        )

    return (
        bytes([VERSION, FLAGS, ID_TAG])
        + identity_pk
        + bytes([MEMO_TAG])
        + bytes(mlkem_ek)
        + sig
    )


def export_receive_code_text(code: bytes) -> str:
    """Encode a receive code as unpadded base64url for text/URI transport."""
    if not isinstance(code, (bytes, bytearray)):
        raise ReceiveCodeError("receive code must be bytes")
    return base64.urlsafe_b64encode(bytes(code)).decode("ascii").rstrip("=")


def import_receive_code_text(text: str) -> bytes:
    """Decode an unpadded base64url receive code back to canonical bytes.

    Raises:
        ReceiveCodeError: on non-string input or standard-base64 characters
            (``+``, ``/``, ``=``), which the canonical text form never uses.
    """
    if not isinstance(text, str):
        raise ReceiveCodeError("receive code text must be a string")
    if any(c in text for c in "+/="):
        raise ReceiveCodeError("receive code text must be unpadded base64url")
    pad = (-len(text)) % 4
    try:
        return base64.urlsafe_b64decode(text + "=" * pad)
    except Exception as err:
        raise ReceiveCodeError("invalid base64url receive code: %s" % err)