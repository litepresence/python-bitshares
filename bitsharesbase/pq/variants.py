# -*- coding: utf-8 -*-
"""PQ variant key and signature serialization (BSIP-137 / WP-P1).

Wire format (exact-size, no length prefix): ``[tag byte][raw data]``,
byte-identical to core's pq_key.hpp / pq_signature.hpp pack:
``uint8(tag) || data(N bytes)``. This is NOT varbytes — there is no
length prefix between tag and data.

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

# Signature type tags matching core's pq_signature_type and Spec v2.0 Appendix F.3:
#   tag 0 = ML-DSA-87, tag 1 = ML-DSA-65, tag 2 = SLH-DSA, tag 3 = Hybrid.
SIG_TYPE_MLDSA_87 = 0
SIG_TYPE_MLDSA_65 = 1
SIG_TYPE_SLH_DSA = 2
SIG_TYPE_HYBRID = 3

PREFIX_LEGACY = "BTS"
PREFIX_MLDSA_87 = "BTSMLD"
PREFIX_MLDSA_65 = "BTSMLD65"
PREFIX_SLH_DSA = "BTSLHS"
PREFIX_SHA256_COMMITMENT = "BTSCOM"
PREFIX_KEM = "BTSKEM"

# Backward-compatible alias: PREFIX_MLD was the old shared PQ prefix.
PREFIX_MLD = PREFIX_MLDSA_87

# Informational raw byte sizes for fixed-size variants. Serialization is
# exact-size (never hard-coded); these sizes are used in validation via
# KEY_TYPE_SIZES.
KEY_TYPE_SIZES = {
    KEY_TYPE_MLDSA_87: 2592,
    KEY_TYPE_MLDSA_65: 1952,
    KEY_TYPE_SLH_DSA: None,  # variable: 32/64 B key + 1 B pset (33/65 B wire)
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
#
# NOTE: PREFIX_KEM (BTSKEM) is deliberately NOT in this map. BTSKEM keys use
# a separate memo key namespace handled by from_kem_string/to_kem_string,
# not the pq_public_key_type static_variant (BSIP-137).
TYPE_BY_PREFIX = {
    PREFIX_MLDSA_87: KEY_TYPE_MLDSA_87,
    PREFIX_MLDSA_65: KEY_TYPE_MLDSA_65,
    PREFIX_SLH_DSA: KEY_TYPE_SLH_DSA,
    PREFIX_SHA256_COMMITMENT: KEY_TYPE_SHA256_COMMITMENT,
}

ALL_KEY_TYPES = (
    KEY_TYPE_MLDSA_87,
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_SLH_DSA,
    KEY_TYPE_SHA256_COMMITMENT,
    0xFF,  # KEM sentinel tag (not a valid pq_public_key_type tag)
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
    """Encode data with checksum. For PQ keys, data MUST include the tag byte as first byte.
    Matches core: SHA-384(tag || data) truncated to 4 bytes, then base58(tag || data || checksum)."""
    checksum = _checksum(data, use_sha384)
    return prefix + base58encode(hexlify(data + checksum).decode("ascii"))


def _base58_check_decode(body: str, use_sha384: bool) -> bytes:
    """Decode base58 with checksum verification. Returns the full payload including tag byte.
    Matches core: payload is [tag][data][checksum], verify SHA-384(tag||data)[:4] == checksum."""
    raw = unhexlify(base58decode(body))
    if len(raw) < 5:
        raise ValueError("base58 payload too short for checksum")
    payload = raw[:-4]
    checksum = raw[-4:]
    expected = _checksum(payload, use_sha384)
    if checksum != expected:
        raise ValueError("base58 checksum did not match")
    return payload


class PublicKeyVariant:
    """Post-quantum capable public key mirroring ``fc::static_variant public_key_type``.

    Instances are created from ``(type, data)`` where ``type`` is a stable
    variant tag and ``data`` is the raw key bytes (or a hex string).
    Serializes as ``[tag byte][raw data]`` — exact-size, NO length prefix.
    """

    # All tags carry variable-length payloads; exact-size serialization (no
    # length prefix) is the source of truth. Sizes in KEY_TYPE_SIZES are
    # validation references.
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

        # Validate data size against KEY_TYPE_SIZES
        expected_size = KEY_TYPE_SIZES.get(type_id)
        if expected_size is not None and len(raw) != expected_size:
            raise ValueError(
                "Public key data for tag %r must be %d bytes, got %d"
                % (type_id, expected_size, len(raw))
            )

        # SLH-DSA: normalize data to include parameter-set byte (pset).
        # FIPS 205: SLH-DSA key data = pset byte (0x03=128s, 0x07=256s) + key.
        # Matches core's pq_key.hpp SLH-DSA parameter-set values.
        # If raw data is just the key bytes (32 or 64), prepend the pset byte
        # derived from length so wire→object→string→object round-trips are
        # byte-identical with from_buffer / from_public_key_string.
        # SLH-DSA parameter-set bytes per core pq_key.hpp:
        #   0x03 = SLH-DSA-128s (32-byte key)
        #   0x07 = SLH-DSA-256s (64-byte key)
        if type_id == KEY_TYPE_SLH_DSA:
            if len(raw) == 32:
                raw = bytes([0x03]) + raw
            elif len(raw) == 64:
                raw = bytes([0x07]) + raw
            elif len(raw) < 1:
                raise ValueError(
                    "SLH-DSA key data must include parameter-set byte"
                )
            elif raw[0] not in (0x03, 0x07):
                raise ValueError(
                    "SLH-DSA parameter-set byte must be 0x03 (128s) or 0x07 (256s)"
                )

        self._raw = bytes(raw)

    @property
    def type(self) -> int:
        return self._type

    @property
    def data(self) -> bytes:
        return self._raw

    def __bytes__(self) -> bytes:
        # Wire format: bytes([tag]) + data — exact-size, NO length prefix.
        # Matches core's pq_key.hpp pack: uint8(tag) || data(N bytes).
        return bytes([self._type]) + self._raw

    def key_id(self) -> bytes:
        # Core pq_public_key_type::key_id() = SHA-384(tag || data)[:32]
        # Matches C++ pq_key.cpp:115-122 exactly.
        return hashlib.sha384(bytes([self._type]) + self._raw).digest()[:32]

    def to_buffer(self) -> bytes:
        return bytes(self)

    @classmethod
    def from_object(cls, obj) -> "PublicKeyVariant":
        """Create a PublicKeyVariant from a serializer/plain-object form.

        Accepts:
          * a base58 PQ key string (BTSMLD, BTSMLD65, BTSLHS, BTSCOM prefix) —
            decoded via ``_base58_check_decode`` into ``(type_id, data)``;
          * a ``(type_id, data)`` tuple/list (serializer static_variant form);
          * another ``PublicKeyVariant`` (returned as-is).

        Rejects reserved tag 1 (ML-DSA-65). Validates exact data sizes via
        ``__init__`` (KEY_TYPE_SIZES).
        """
        if isinstance(obj, PublicKeyVariant):
            return obj
        if isinstance(obj, str):
            # Match longest PQ prefix first so BTSMLD65 wins over BTSMLD.
            prefix = None
            for candidate in sorted(TYPE_BY_PREFIX, key=len, reverse=True):
                if obj.startswith(candidate):
                    prefix = candidate
                    break
            if prefix is None:
                raise ValueError(
                    "unknown base58 key prefix for %r. "
                    "Expected BTSMLD, BTSMLD65, BTSLHS, or BTSCOM."
                    % (obj,)
                )
            if not obj.startswith(prefix):
                raise ValueError(
                    "Expecting key to begin with %s, got %r" % (prefix, obj)
                )
            body = obj[len(prefix) :]
            use_sha384 = True
            payload = _base58_check_decode(body, use_sha384)
            if len(payload) < 1:
                raise ValueError("decoded payload too short (missing tag)")
            type_id = payload[0]
            data = payload[1:]

            if prefix not in TYPE_BY_PREFIX:
                raise ValueError("unknown base58 key prefix %r" % (prefix,))
            expected_type = TYPE_BY_PREFIX[prefix]
            if type_id != expected_type:
                raise ValueError(
                    "PQ public key prefix %s does not match tag %d"
                    % (prefix, type_id)
                )

            # Reject reserved tag 1 (ML-DSA-65) — not implemented
            if type_id == KEY_TYPE_MLDSA_65:
                raise ValueError(
                    "PublicKeyVariant: reserved tag %r (ML-DSA-65) must not be decoded from base58"
                    % (type_id,)
                )

            return cls((type_id, data))
        if isinstance(obj, (tuple, list)) and len(obj) == 2:
            return cls(obj)
        raise ValueError(
            "PublicKeyVariant.from_object expects a base58 PQ key string, "
            "(type, data) tuple/list, or another PublicKeyVariant"
        )

    @classmethod
    def from_buffer(cls, buffer: Union[bytes, str]) -> "PublicKeyVariant":
        if isinstance(buffer, str):
            buffer = unhexlify(buffer)
        pos = 0
        if pos >= len(buffer):
            raise ValueError("PublicKeyVariant: truncated tag in from_buffer")
        type_id = buffer[pos]
        pos += 1
        # Reject reserved tag 1 (ML-DSA-65) - not implemented
        if type_id == KEY_TYPE_MLDSA_65:
            raise ValueError(
                "PublicKeyVariant: reserved tag %r (ML-DSA-65) must not be decoded"
                % (type_id,)
            )
        # Read exact-size data based on tag (no varint length prefix).
        prefix = b""
        if type_id == KEY_TYPE_MLDSA_87:
            data_size = KEY_TYPE_SIZES[KEY_TYPE_MLDSA_87]
        elif type_id == KEY_TYPE_SLH_DSA:
            # SLH-DSA: the parameter-set byte is part of the key payload.
            # 0x03 = SLH-DSA-128s (32-byte key), 0x07 = SLH-DSA-256s (64-byte key)
            if pos >= len(buffer):
                raise ValueError("PublicKeyVariant: truncated SLH-DSA pset")
            pset = buffer[pos]
            pos += 1
            if pset == 0x03:
                data_size = 32  # 128s key follows the pset byte
            elif pset == 0x07:
                data_size = 64  # 256s key follows the pset byte
            else:
                raise ValueError("unsupported SLH-DSA parameter set")
            prefix = bytes([pset])
        elif type_id == KEY_TYPE_SHA256_COMMITMENT:
            data_size = 32
        else:
            raise ValueError("unknown public key type %r" % (type_id,))
        body = buffer[pos : pos + data_size]
        if len(body) != data_size:
            raise ValueError("PublicKeyVariant: truncated data in from_buffer")
        # Reject trailing bytes: wire format is exact-size, no extra data
        if pos + data_size != len(buffer):
            raise ValueError(
                "PublicKeyVariant: trailing bytes after key data"
            )
        return cls((type_id, prefix + body))

    @classmethod
    def from_hex(cls, hex_str: str) -> "PublicKeyVariant":
        return cls.from_buffer(unhexlify(hex_str))

    def to_hex(self) -> str:
        return hexlify(self.to_buffer()).decode("ascii")

    def to_public_key_string(self, address_prefix: Optional[str] = None) -> str:
        if self.type == 0xFF:
            # KEM keys don't have a public key prefix; use KEM string encoding
            return self.to_kem_string()
        prefix = PREFIX_BY_TYPE[self.type] if address_prefix is None else address_prefix
        use_sha384 = True
        # Core format: [tag][data] -> SHA-384 checksum -> base58([tag][data][checksum])
        payload = bytes([self._type]) + self._raw
        return _base58_check_encode(payload, prefix, use_sha384)

    def to_string(self, address_prefix: Optional[str] = None) -> str:
        return self.to_public_key_string(address_prefix)

    def to_kem_string(self) -> str:
        # KEM keys use sentinel tag 0xFF; include tag in checksum per core convention
        payload = bytes([0xFF]) + self._raw
        return _base58_check_encode(payload, PREFIX_KEM, True)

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
                    "unknown base58 key prefix for %r. "
                    "BTSKEM keys use from_kem_string(), not from_public_key_string()"
                    % (public_key,)
                )
        if not public_key.startswith(prefix):
            raise ValueError(
                "Expecting key to begin with %s, got %r" % (prefix, public_key)
            )
        body = public_key[len(prefix) :]
        use_sha384 = True
        # Core format: base58 decodes to [tag][data][checksum], _base58_check_decode returns [tag][data]
        payload = _base58_check_decode(body, use_sha384)
        if len(payload) < 1:
            raise ValueError("decoded payload too short (missing tag)")
        type_id = payload[0]
        data = payload[1:]

        if prefix not in TYPE_BY_PREFIX:
            raise ValueError("unknown base58 key prefix %r" % (prefix,))
        expected_type = TYPE_BY_PREFIX[prefix]
        if type_id != expected_type:
            raise ValueError(
                "PQ public key prefix %s does not match tag %d" % (prefix, type_id)
            )

        # SLH-DSA: normalize data to include the parameter-set byte so that
        # wire→object→string→object round-trips are byte-identical. from_buffer
        # stores pset+body; from_public_key_string must re-add the pset byte
        # derived from key length (32 → 0x03/128s, 64 → 0x07/256s).
        if type_id == KEY_TYPE_SLH_DSA:
            if len(data) == 33 and data[0] == 0x03:
                pass  # already has pset byte
            elif len(data) == 65 and data[0] == 0x07:
                pass  # already has pset byte
            elif len(data) == 32:
                data = bytes([0x03]) + data
            elif len(data) == 64:
                data = bytes([0x07]) + data
            else:
                raise ValueError(
                    "SLH-DSA key data must be 32 (128s) or 64 (256s) bytes, got %d"
                    % len(data)
                )

        return cls((type_id, data))

    @classmethod
    def from_kem_string(cls, s: str) -> "PublicKeyVariant":
        # BTSKEM keys use a separate memo key namespace — parse directly
        # without going through TYPE_BY_PREFIX.
        prefix = PREFIX_KEM
        if not s.startswith(prefix):
            raise ValueError("Expecting key to begin with %s, got %r" % (prefix, s))
        body = s[len(prefix) :]
        use_sha384 = True
        # Core format: base58 decodes to [tag][data][checksum], _base58_check_decode returns [tag][data]
        payload = _base58_check_decode(body, use_sha384)
        if len(payload) < 1 or payload[0] != 0xFF:
            raise ValueError("KEM key payload must start with tag 0xFF")
        data = payload[1:]
        return cls((0xFF, data))

    @classmethod
    def from_kem_public_key(cls, data: bytes) -> "PublicKeyVariant":
        # KEM keys use sentinel tag 0xFF (not a valid pq_public_key_type tag)
        return cls((0xFF, data))

    def is_pq(self) -> bool:
        return True

    def __eq__(self, other) -> bool:
        if not isinstance(other, PublicKeyVariant):
            return NotImplemented
        return self.type == other.type and self.data == other.data

    def __hash__(self) -> int:
        return hash((self._type, self._raw))

    def __repr__(self) -> str:
        return "PublicKeyVariant(type=%d, len=%d)" % (self.type, len(self.data))


class KemKeyVariant:
    """ML-KEM-1024 encapsulation key (BSIP-137 / WP-P1).

    Wire format: bytes([0x00]) + data (1568 bytes) — exact-size, NO length prefix.
    Matches core's pq_kem_key_type tag 0x00 (1568-byte ML-KEM-1024 EK).
    Uses BTSKEM base58 prefix: base58(tag || data || SHA-384(tag||data)[0:4]).
    """

    KEY_REF_SIZE = 32
    PREFIX_KEM = "BTSKEM"

    def __init__(self, data):
        # Accept either raw bytes (1568) or [tag, data] tuple/list where tag=0
        if isinstance(data, (list, tuple)) and len(data) == 2:
            tag, raw_data = data
            if tag != 0:
                raise ValueError("KEM key variant expects tag 0, got %d" % tag)
            data = raw_data
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("KEM key data must be bytes")
        if len(data) != 1568:
            raise ValueError(
                "ML-KEM-1024 encapsulation key must be 1568 bytes, got %d"
                % len(data)
            )
        self._data = bytes(data)

    @property
    def data(self) -> bytes:
        return self._data

    def __bytes__(self) -> bytes:
        # Wire format: tag(0x00) + data (matching core pq_kem_key_type)
        return bytes([0x00]) + self._data

    def to_buffer(self) -> bytes:
        return bytes(self)

    @classmethod
    def from_buffer(cls, buffer: Union[bytes, str]) -> "KemKeyVariant":
        if isinstance(buffer, str):
            buffer = unhexlify(buffer)
        if len(buffer) != 1569:
            raise ValueError(
                "KemKeyVariant: expected 1569 bytes (tag + 1568 data), got %d"
                % len(buffer)
            )
        if buffer[0] != 0x00:
            raise ValueError(
                "KemKeyVariant: expected tag 0x00, got 0x%02x" % buffer[0]
            )
        return cls(buffer[1:])

    @classmethod
    def from_hex(cls, hex_str: str) -> "KemKeyVariant":
        return cls.from_buffer(unhexlify(hex_str))

    def to_hex(self) -> str:
        return hexlify(self.to_buffer()).decode("ascii")

    def to_kem_string(self) -> str:
        # Core format: tag(0x00) + data -> SHA-384 checksum -> base58(BTSKEM + payload)
        payload = bytes(self)
        return _base58_check_encode(payload, self.PREFIX_KEM, True)

    @classmethod
    def from_kem_string(cls, s: str) -> "KemKeyVariant":
        prefix = cls.PREFIX_KEM
        if not s.startswith(prefix):
            raise ValueError("Expecting key to begin with %s, got %r" % (prefix, s))
        body = s[len(prefix) :]
        use_sha384 = True
        payload = _base58_check_decode(body, use_sha384)
        if len(payload) != 1569 or payload[0] != 0x00:
            raise ValueError("KEM key payload must start with tag 0x00")
        return cls(payload[1:])

    def is_pq(self) -> bool:
        return True

    def __eq__(self, other) -> bool:
        if not isinstance(other, KemKeyVariant):
            return NotImplemented
        return self.data == other.data

    def __repr__(self) -> str:
        return "KemKeyVariant(len=%d)" % len(self.data)


def pq_key_id(key_type: int, key_data: bytes) -> bytes:
    # Spec Appendix F.1: key_id = SHA-384(tag || data)[:32].
    # Matches C++ pq_public_key_type::key_id() exactly.
    return hashlib.sha384(bytes([key_type]) + key_data).digest()[:32]


class SignatureVariant:
    """Post-quantum capable signature mirroring core's ``pq_signature_type``.

    Wire format: ``bytes([tag]) + key_ref(32 bytes) + sig(N bytes)`` — exact-size,
    NO length prefix. Matches core's pq_signature.hpp pack:
    uint8(tag) || key_ref(32) || sig(N).

    Tags match core's pq_signature_type and Spec v2.0 Appendix F.3:
      tag 0 = ML-DSA-87, tag 1 = ML-DSA-65, tag 2 = SLH-DSA,
      tag 3 = Hybrid.
    """

    KEY_REF_SIZE = 32

    # Expected exact signature sizes per tag (matches core pq_signature.hpp)
    SIG_SIZES = {
        SIG_TYPE_MLDSA_87: 4627,       # ML-DSA-87
        SIG_TYPE_MLDSA_65: 3309,       # ML-DSA-65 (reserved)
        SIG_TYPE_HYBRID: 4692,         # Hybrid [65-byte classical][4627-byte PQ]
        # SLH-DSA (tag 2) validated via parameter-set byte
    }
    
    SIG_TYPE_ABSENT = 0xFF  # Absent signature (tag 0xFF): empty sig

    def __init__(self, type_id: int, key_ref: bytes, sig: bytes):
        if not isinstance(type_id, int):
            raise ValueError("signature type must be an int")
        if type_id == SIG_TYPE_MLDSA_65:
            raise ValueError(
                "reserved signature type %r (ML-DSA-65) must not be used"
                % (type_id,)
            )
        if not isinstance(key_ref, (bytes, bytearray)) or len(key_ref) != 32:
            raise ValueError("key_ref must be 32 bytes")
        if not isinstance(sig, (bytes, bytearray)):
            raise ValueError("sig must be bytes")
        sig = bytes(sig)
        # Validate exact signature size per tag (AD-9-111)
        if type_id == SIG_TYPE_SLH_DSA:
            if len(sig) < 1:
                raise ValueError(
                    "SignatureVariant: SLH-DSA missing parameter-set byte"
                )
            pset = sig[0]
            if pset == 0x03:
                expected = 7856
            elif pset == 0x07:
                expected = 29792
            else:
                raise ValueError(
                    "SignatureVariant: unsupported SLH-DSA parameter set 0x%02x"
                    % pset
                )
            if len(sig) != expected:
                raise ValueError(
                    "SignatureVariant: SLH-DSA signature must be %d bytes (including pset), got %d"
                    % (expected, len(sig))
                )
        elif type_id == 0xFF:  # SIG_TYPE_ABSENT
            if len(sig) != 0:
                raise ValueError(
                    "SignatureVariant: absent signature must have empty sig bytes"
                )
        elif type_id in type(self).SIG_SIZES:
            expected = type(self).SIG_SIZES[type_id]
            if len(sig) != expected:
                raise ValueError(
                    "SignatureVariant: wrong signature length for tag %r: "
                    "expected %d bytes, got %d" % (type_id, expected, len(sig))
                )
        self._type = int(type_id)
        self._key_ref = bytes(key_ref)
        self._sig = sig

    @property
    def type(self) -> int:
        return self._type

    @property
    def key_ref(self) -> bytes:
        return self._key_ref

    @property
    def sig(self) -> bytes:
        return self._sig

    def __bytes__(self) -> bytes:
        # Wire format: bytes([tag]) + key_ref(32) + sig(N) — exact-size, no length prefix.
        return bytes([self._type]) + self._key_ref + self._sig

    def to_buffer(self) -> bytes:
        return bytes(self)

    @classmethod
    def from_buffer(cls, buffer: Union[bytes, str]) -> "SignatureVariant":
        if isinstance(buffer, str):
            buffer = unhexlify(buffer)
        pos = 0
        if pos >= len(buffer):
            raise ValueError("SignatureVariant: truncated tag")
        type_id = buffer[pos]
        pos += 1
        if type_id == SIG_TYPE_MLDSA_65:
            raise ValueError(
                "SignatureVariant: reserved tag %r (ML-DSA-65) must not be decoded"
                % (type_id,)
            )
        if pos + cls.KEY_REF_SIZE > len(buffer):
            raise ValueError("SignatureVariant: truncated key_ref")
        key_ref = buffer[pos : pos + cls.KEY_REF_SIZE]
        pos += cls.KEY_REF_SIZE
        sig = buffer[pos:]
        # Absent signature (tag 0xFF): empty sig bytes allowed
        if type_id == cls.SIG_TYPE_ABSENT:
            if len(sig) != 0:
                raise ValueError("SignatureVariant: absent signature must have empty sig")
            return cls(type_id, key_ref, sig)
        if len(sig) == 0:
            raise ValueError("SignatureVariant: missing signature bytes")
        # Validate exact signature size per tag
        if type_id == SIG_TYPE_SLH_DSA:
            if len(sig) < 1:
                raise ValueError("SignatureVariant: SLH-DSA missing parameter-set byte")
            pset = sig[0]
            if pset == 0x03:
                expected = 7856
            elif pset == 0x07:
                expected = 29792
            else:
                raise ValueError(
                    "SignatureVariant: unsupported SLH-DSA parameter set 0x%02x" % pset
                )
            if len(sig) != expected:
                raise ValueError(
                    "SignatureVariant: SLH-DSA signature must be %d bytes (including pset), got %d"
                    % (expected, len(sig))
                )
        elif type_id in cls.SIG_SIZES:
            expected = cls.SIG_SIZES[type_id]
            if len(sig) != expected:
                raise ValueError(
                    "SignatureVariant: tag %d signature must be %d bytes, got %d"
                    % (type_id, expected, len(sig))
                )
        else:
            raise ValueError("SignatureVariant: unknown tag %d" % type_id)
        # Reject trailing bytes - we must consume the entire buffer
        if pos + len(sig) != len(buffer):
            raise ValueError(
                "SignatureVariant: trailing bytes after signature data"
            )
        return cls(type_id, key_ref, sig)

    @classmethod
    def from_hex(cls, hex_str: str) -> "SignatureVariant":
        return cls.from_buffer(unhexlify(hex_str))

    def to_hex(self) -> str:
        return hexlify(self.to_buffer()).decode("ascii")

    def is_pq(self) -> bool:
        return True

    def __eq__(self, other) -> bool:
        if not isinstance(other, SignatureVariant):
            return NotImplemented
        return (
            self.type == other.type
            and self.key_ref == other.key_ref
            and self.sig == other.sig
        )

    def __repr__(self) -> str:
        return "SignatureVariant(type=%d, key_ref=%s, sig_len=%d)" % (
            self.type,
            self.key_ref.hex(),
            len(self.sig),
        )
