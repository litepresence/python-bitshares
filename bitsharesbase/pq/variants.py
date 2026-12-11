# -*- coding: utf-8 -*-
"""PQ variant key and signature serialization (BSIP-137 / WP-P1).

Wire format (varbytes): ``[varint type][varint length][raw data]``,
byte-identical to core's ``fc::static_variant`` serialization for
``public_key_type`` / ``signature_type`` (S-1/S-2).

Base58 strings carry a prefix that implies the key type:

* ``BTSMLD``          -> ML-DSA-87 key (tag 0), SHA-384-truncated checksum
* ``BTSMLD65``        -> ML-DSA-65 key (tag 1), SHA-384-truncated checksum
* ``BTSLHS``          -> SLH-DSA key (tag 2), SHA-384-truncated checksum
* ``BTSCOM``          -> SHA-256 commitment key (tag 3), SHA-384-truncated checksum
* ``BTSKEM``          -> ML-KEM encapsulation key, SHA-384-truncated checksum

Longer prefixes are matched first during decoding so ``BTSMLD65`` takes
precedence over ``BTSMLD``.
"""

from __future__ import annotations

import hashlib
from binascii import hexlify, unhexlify
from typing import Optional, Union

from graphenebase.base58 import base58decode, base58encode
from graphenebase.types import varint

# Stable variant tags mirroring C++ pq_public_key_type (types.hpp). These tags
# are part of the consensus format and must never change once in use.
#
#   0 = ML-DSA-87 (2592 B public key)
#   1 = ML-DSA-65 (1952 B public key, reserved, not implemented)
#   2 = SLH-DSA (32/64 B key, agility registry only)
#   3 = SHA-256 key commitment (32 B)
#
# Legacy secp256k1 is NOT part of the PQ namespace; pq_public_key_type has no
# legacy tag.
KEY_TYPE_MLDSA_87 = 0  # 2592-byte ML-DSA-87 public key / signature
KEY_TYPE_MLDSA_65 = 1  # 1952-byte ML-DSA-65 public key / signature
KEY_TYPE_SLH_DSA = 2  # SLH-DSA public key / signature (crypto-agility slot)
KEY_TYPE_SHA256_COMMITMENT = 3  # 32-byte SHA-256 commitment

PREFIX_LEGACY = "BTS"
PREFIX_MLDSA_87 = "BTSMLD"
PREFIX_MLDSA_65 = "BTSMLD65"
PREFIX_SLH_DSA = "BTSLHS"
PREFIX_SHA256_COMMITMENT = "BTSCOM"
PREFIX_KEM = "BTSKEM"

# Backward-compatible alias: PREFIX_MLD was the old shared PQ prefix.
PREFIX_MLD = PREFIX_MLDSA_87

# Informational raw byte sizes for fixed-size variants. Serialization is
# varbytes-driven (never hard-coded); these sizes are validation hints only.
KEY_TYPE_SIZES = {
    KEY_TYPE_MLDSA_87: 2592,
    KEY_TYPE_MLDSA_65: 1952,
    KEY_TYPE_SHA256_COMMITMENT: 32,
}

PREFIX_BY_TYPE = {
    KEY_TYPE_MLDSA_87: PREFIX_MLDSA_87,
    KEY_TYPE_MLDSA_65: PREFIX_MLDSA_65,
    KEY_TYPE_SLH_DSA: PREFIX_SLH_DSA,
    KEY_TYPE_SHA256_COMMITMENT: PREFIX_SHA256_COMMITMENT,
}

# Reverse mapping: base58 prefix -> variant type. Used by
# from_public_key_string to recover the tag from the encoded string.
TYPE_BY_PREFIX = {
    PREFIX_MLDSA_87: KEY_TYPE_MLDSA_87,
    PREFIX_MLDSA_65: KEY_TYPE_MLDSA_65,
    PREFIX_SLH_DSA: KEY_TYPE_SLH_DSA,
    PREFIX_SHA256_COMMITMENT: KEY_TYPE_SHA256_COMMITMENT,
    PREFIX_KEM: KEY_TYPE_MLDSA_87,
}

ALL_KEY_TYPES = (
    KEY_TYPE_MLDSA_87,
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_SLH_DSA,
    KEY_TYPE_SHA256_COMMITMENT,
)


def _read_varint(buffer: bytes, pos: int) -> tuple[int, int]:
    """Read an unsigned LEB128 varint from ``buffer`` at ``pos``.

    Returns ``(value, next_pos)``. Identical to graphenebase's wire varint
    and to bytebuffer::readVarint32 for non-negative values.
    """
    result = 0
    shift = 0
    while True:
        if pos >= len(buffer):
            raise ValueError("truncated varint")
        byte = buffer[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            break
        shift += 7
    return result, pos


def _checksum(data: bytes, use_sha384: bool) -> bytes:
    """4-byte checksum: SHA-384 truncated for PQ types, RIPEMD-160 for legacy."""
    if use_sha384:
        return hashlib.sha384(data).digest()[:4]
    return hashlib.new("ripemd160", data).digest()[:4]


def _base58_check_encode(data: bytes, prefix: str, use_sha384: bool) -> str:
    checksum = _checksum(data, use_sha384)
    return prefix + base58encode(hexlify(data + checksum).decode("ascii"))


def _base58_check_decode(body: str, use_sha384: bool) -> bytes:
    raw = unhexlify(base58decode(body))
    if len(raw) < 5:
        raise ValueError("base58 payload too short for checksum")
    data = raw[:-4]
    checksum = raw[-4:]
    expected = _checksum(data, use_sha384)
    if checksum != expected:
        raise ValueError("base58 checksum did not match")
    return data


class PublicKeyVariant:
    """Post-quantum capable public key mirroring ``fc::static_variant public_key_type``.

    Instances are created from ``(type, data)`` where ``type`` is a stable
    variant tag and ``data`` is the raw key bytes (or a hex string).
    Serializes as ``[varint type][varint length][data]``.
    """

    # All five tags carry variable-length payloads; varbytes (not a fixed size)
    # is the source of truth. Sizes in KEY_TYPE_SIZES are validation hints only.
    def __init__(self, o):
        if isinstance(o, PublicKeyVariant):
            type_id = o.type
            raw = o.data
        elif isinstance(o, (tuple, list)) and len(o) == 2:
            type_id, raw = o
        else:
            raise ValueError(
                "PublicKeyVariant expects (type, data) or another PublicKeyVariant"
            )
        if type_id not in ALL_KEY_TYPES:
            raise ValueError("unknown public key type %r" % (type_id,))
        if isinstance(raw, str):
            raw = unhexlify(raw)
        elif not isinstance(raw, (bytes, bytearray)):
            raise ValueError("public key data must be bytes or hex string")
        self._type = int(type_id)
        self._raw = bytes(raw)

    @property
    def type(self) -> int:
        return self._type

    @property
    def data(self) -> bytes:
        return self._raw

    def __bytes__(self) -> bytes:
        return varint(self._type) + varint(len(self._raw)) + self._raw

    def to_buffer(self) -> bytes:
        return bytes(self)

    @classmethod
    def from_buffer(cls, buffer: Union[bytes, str]) -> "PublicKeyVariant":
        if isinstance(buffer, str):
            buffer = unhexlify(buffer)
        pos = 0
        type_id, pos = _read_varint(buffer, pos)
        length, pos = _read_varint(buffer, pos)
        data = buffer[pos : pos + length]
        if len(data) != length:
            raise ValueError("PublicKeyVariant: truncated data in from_buffer")
        return cls((type_id, data))

    @classmethod
    def from_hex(cls, hex_str: str) -> "PublicKeyVariant":
        return cls.from_buffer(unhexlify(hex_str))

    def to_hex(self) -> str:
        return hexlify(self.to_buffer()).decode("ascii")

    def to_public_key_string(self, address_prefix: Optional[str] = None) -> str:
        prefix = (
            PREFIX_BY_TYPE[self.type] if address_prefix is None else address_prefix
        )
        use_sha384 = True
        return _base58_check_encode(self._raw, prefix, use_sha384)

    def to_string(self, address_prefix: Optional[str] = None) -> str:
        return self.to_public_key_string(address_prefix)

    def to_kem_string(self) -> str:
        return _base58_check_encode(self._raw, PREFIX_KEM, True)

    @classmethod
    def from_public_key_string(
        cls, public_key: str, address_prefix: Optional[str] = None
    ) -> "PublicKeyVariant":
        prefix = address_prefix
        if prefix is None:
            # Match the longest PQ prefix first so "BTSMLD65" wins over
            # "BTSMLD". Legacy "BTS" keys are not part of the PQ namespace.
            prefix = None
            for candidate in sorted(TYPE_BY_PREFIX, key=len, reverse=True):
                if public_key.startswith(candidate):
                    prefix = candidate
                    break
            if prefix is None:
                raise ValueError(
                    "unknown base58 key prefix for %r" % (public_key,)
                )
        if not public_key.startswith(prefix):
            raise ValueError(
                "Expecting key to begin with %s, got %r" % (prefix, public_key)
            )
        body = public_key[len(prefix) :]
        use_sha384 = True
        data = _base58_check_decode(body, use_sha384)
        if prefix not in TYPE_BY_PREFIX:
            raise ValueError("unknown base58 key prefix %r" % (prefix,))
        type_id = TYPE_BY_PREFIX[prefix]
        return cls((type_id, data))

    @classmethod
    def from_kem_string(cls, s: str) -> "PublicKeyVariant":
        return cls.from_public_key_string(s, PREFIX_KEM)

    @classmethod
    def from_kem_public_key(cls, data: bytes) -> "PublicKeyVariant":
        return cls((KEY_TYPE_MLDSA_87, data))

    def is_pq(self) -> bool:
        return True

    def __eq__(self, other) -> bool:
        if not isinstance(other, PublicKeyVariant):
            return NotImplemented
        return self.type == other.type and self.data == other.data

    def __repr__(self) -> str:
        return "PublicKeyVariant(type=%d, len=%d)" % (self.type, len(self.data))


class SignatureVariant(PublicKeyVariant):
    """Post-quantum capable signature mirroring ``fc::static_variant signature_type``.

    Same wire format as PublicKeyVariant; a distinct type for clarity and for
    authority/signature separation. ML-DSA signatures are not recoverable, so
    the public key is resolved from the account authority rather than the
    signature.
    """
