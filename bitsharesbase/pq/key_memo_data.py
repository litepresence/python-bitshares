# -*- coding: utf-8 -*-
"""FS-1A key_memo_data container for Universal Memo (BTS-KA-1 Fork 3).

key_memo_data is a self-contained memo container for key-hash and stealth
recipients. It carries the recipient's full ML-KEM-1024 key inside the memo
so no op needs a new recipient-key field.

Canonical wire layout (byte-identical across C++ / JS / Python, matching
fc::raw::pack of the FC_REFLECT'd struct):

    offset  size   field
    0       1      version (0x01)
    1       1      recipient_kem tag (0x00 = ML-KEM-1024)
    2       1568   recipient_kem data (ML-KEM-1024 encapsulation key)
    1570    2      varint32 length of sender_ek (0xA0 0x0C = 1568)
    1572    1568   sender_ek (ephemeral ML-KEM-1024 key)
    3140    2      varint32 length of kem_ct (0xA0 0x0C = 1568)
    3142    1568   kem_ct (ML-KEM-1024 ciphertext to recipient_kem)
    4710    12     nonce (AES-256-GCM nonce)
    4722    1      varint32 length of aead_ct
    4723    var    aead_ct (AES-256-GCM ciphertext || 16-byte GCM tag)

The GCM plaintext is {message: bytes, amount_check: optional(asset)} inside
AEAD. Consensus max plaintext is 512 bytes (FS-1 §5).
"""

from __future__ import annotations

from collections import OrderedDict
from typing import Optional

from graphenebase.objects import GrapheneObject
from graphenebase.types import Uint8, Bytes

from .variants import KemKeyVariant
from .memo import MLKEM_1024_EK_LEN, MLKEM_1024_CT_LEN, AES_GCM_NONCE_LEN, PQ_MEMO_VERSION

# Consensus maximum plaintext size for a key memo AEAD payload (FS-1 §5)
KEY_MEMO_MAX_PLAINTEXT = 512
# AES-256-GCM tag size
AES_GCM_TAG_LEN = 16


def _read_varint(data: bytes, pos: int) -> tuple:
    """Read a varint32 from data at pos. Returns (value, new_pos)."""
    result = 0
    shift = 0
    while True:
        if pos >= len(data):
            raise ValueError("key_memo: truncated varint")
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
        if shift > 28:
            raise ValueError("key_memo: varint too long")
    return result, pos


def _write_varint(n: int) -> bytes:
    """Encode an integer as varint32 bytes."""
    data = b""
    while n >= 0x80:
        data += bytes([(n & 0x7F) | 0x80])
        n >>= 7
    data += bytes([n])
    return data


class KeyMemoData(GrapheneObject):
    """key_memo_data — self-contained memo for key-hash and stealth recipients.

    Wire-serializes as raw concatenation matching C++ fc::raw::pack of the
    FC_REFLECT'd struct, with varint32 length prefixes on all vector<char>
    fields (sender_ek, kem_ct, aead_ct).
    """

    def __init__(self, *args, **kwargs):
        if _is_args_this_class(self, args):
            self.data = args[0].data
        else:
            if len(args) == 1 and len(kwargs) == 0:
                kwargs = args[0]

            version = kwargs.get("version", PQ_MEMO_VERSION)
            recipient_kem = kwargs["recipient_kem"]  # KemKeyVariant or bytes
            sender_ek = kwargs["sender_ek"]          # bytes (1568)
            kem_ct = kwargs["kem_ct"]                # bytes (1568)
            nonce = kwargs["nonce"]                   # bytes (12)
            aead_ct = kwargs["aead_ct"]               # bytes (var)

            # Normalize hex strings to bytes
            if isinstance(sender_ek, str):
                sender_ek = bytes.fromhex(sender_ek)
            if isinstance(kem_ct, str):
                kem_ct = bytes.fromhex(kem_ct)
            if isinstance(nonce, str):
                nonce = bytes.fromhex(nonce)
            if isinstance(aead_ct, str):
                aead_ct = bytes.fromhex(aead_ct)
            if isinstance(recipient_kem, str):
                recipient_kem = KemKeyVariant.from_kem_string(recipient_kem)
            elif isinstance(recipient_kem, tuple):
                recipient_kem = KemKeyVariant(recipient_kem)
            elif not isinstance(recipient_kem, KemKeyVariant):
                recipient_kem = KemKeyVariant(recipient_kem)

            super().__init__(
                OrderedDict(
                    [
                        ("version", Uint8(version)),
                        ("recipient_kem", recipient_kem),
                        ("sender_ek", Bytes(sender_ek.hex())),
                        ("kem_ct", Bytes(kem_ct.hex())),
                        ("nonce", nonce),
                        ("aead_ct", Bytes(aead_ct.hex())),
                    ]
                )
            )

    def validate(self):
        """Consensus validation: version==1, ML-KEM-1024 tag 0, correct sizes."""
        version = self.data["version"]
        if isinstance(version, Uint8):
            version = version.data
        if version != PQ_MEMO_VERSION:
            raise ValueError("key_memo: unsupported version")

        kem = self.data["recipient_kem"]
        if not isinstance(kem, KemKeyVariant):
            kem = KemKeyVariant(kem)
        # KemKeyVariant always serializes with tag 0x00 on wire;
        # a non-zero tag cannot be constructed via this class.
        if hasattr(kem, "type_id") and kem.type_id != 0:
            raise ValueError("key_memo: only ML-KEM-1024 EK (tag 0) supported")

        sender_ek = self.data["sender_ek"]
        if isinstance(sender_ek, str):
            sender_ek = bytes.fromhex(sender_ek)
        elif hasattr(sender_ek, "data"):
            sender_ek = bytes.fromhex(sender_ek.data)
        if len(sender_ek) != MLKEM_1024_EK_LEN:
            raise ValueError("key_memo: sender_ek must be 1568 bytes")

        kem_ct = self.data["kem_ct"]
        if isinstance(kem_ct, str):
            kem_ct = bytes.fromhex(kem_ct)
        elif hasattr(kem_ct, "data"):
            kem_ct = bytes.fromhex(kem_ct.data)
        if len(kem_ct) != MLKEM_1024_CT_LEN:
            raise ValueError("key_memo: kem_ct must be 1568 bytes")

        nonce = self.data["nonce"]
        if isinstance(nonce, str):
            nonce = bytes.fromhex(nonce)
        if len(nonce) != AES_GCM_NONCE_LEN:
            raise ValueError("key_memo: nonce must be 12 bytes")

        aead_ct = self.data["aead_ct"]
        if isinstance(aead_ct, str):
            aead_ct = bytes.fromhex(aead_ct)
        elif hasattr(aead_ct, "data"):
            aead_ct = bytes.fromhex(aead_ct.data)
        if not aead_ct:
            raise ValueError("key_memo: aead_ct must not be empty")
        if len(aead_ct) > KEY_MEMO_MAX_PLAINTEXT + AES_GCM_TAG_LEN:
            raise ValueError("key_memo: aead_ct exceeds 512-byte plaintext bound")

    @classmethod
    def from_bytes(cls, data: bytes):
        """Parse a canonical flat key_memo_data payload.

        Expected layout: version(1) || recipient_kem(tag+1568) ||
        varint(sender_ek.len)+sender_ek(1568) || varint(kem_ct.len)+kem_ct(1568) ||
        nonce(12) || varint(aead_ct.len)+aead_ct(var)
        """
        pos = 0

        version = data[pos]
        pos += 1
        if version != PQ_MEMO_VERSION:
            raise ValueError("key_memo: unsupported version")

        # recipient_kem: tag byte + 1568 bytes
        kem_tag = data[pos]
        pos += 1
        if kem_tag != 0:
            raise ValueError("key_memo: only ML-KEM-1024 EK (tag 0) supported")
        kem_data = data[pos : pos + MLKEM_1024_EK_LEN]
        pos += MLKEM_1024_EK_LEN
        recipient_kem = KemKeyVariant(kem_data)

        # sender_ek: varint32 length + data
        sender_ek_len, pos = _read_varint(data, pos)
        sender_ek = data[pos : pos + sender_ek_len]
        pos += sender_ek_len

        # kem_ct: varint32 length + data
        kem_ct_len, pos = _read_varint(data, pos)
        kem_ct = data[pos : pos + kem_ct_len]
        pos += kem_ct_len

        # nonce: exact 12 bytes
        nonce = data[pos : pos + AES_GCM_NONCE_LEN]
        pos += AES_GCM_NONCE_LEN

        # aead_ct: varint32 length + data
        aead_ct_len, pos = _read_varint(data, pos)
        aead_ct = data[pos : pos + aead_ct_len]

        return cls(
            version=version,
            recipient_kem=recipient_kem,
            sender_ek=sender_ek,
            kem_ct=kem_ct,
            nonce=nonce,
            aead_ct=aead_ct,
        )

    def __bytes__(self):
        """Serialize to canonical wire format matching C++ fc::raw::pack."""
        b = b""
        b += bytes(self.data["version"])  # Uint8(1)
        b += bytes(self.data["recipient_kem"])  # KemKeyVariant: tag + data
        b += bytes(self.data["sender_ek"])  # Bytes: varint + data
        b += bytes(self.data["kem_ct"])  # Bytes: varint + data
        b += bytes(self.data["nonce"])  # raw 12 bytes
        b += bytes(self.data["aead_ct"])  # Bytes: varint + data
        return b

    def __repr__(self):
        return f"KeyMemoData(version={self.data['version']}, recipient_kem_tag={self.data['recipient_kem'].type_id})"


def _is_args_this_class(instance, args):
    """Check if args[0] is an instance of this class."""
    return (
        len(args) == 1
        and isinstance(args[0], instance.__class__)
        and hasattr(args[0], "data")
    )
