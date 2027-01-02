# -*- coding: utf-8 -*-
"""PQ key-address codec (BTS-KA-1, spec section 6.2).

A key-addressed transfer targets a ``bts1`` bech32m address derived from the
recipient's ML-DSA-87 identity public key::

    address = bech32m("bts", SHA-384(0x00 || mldsa_pk)[0:20])

The address is 42 characters: HRP ``bts`` + separator + 32 five-bit data
characters (20-byte payload) + 6 checksum characters. Byte-for-byte identical
to ``lib/ecc/src/pqAddress.js`` and ``tooling/gen_receive_code_vectors.py``.
"""

from __future__ import annotations

import hashlib

# BIP-350 bech32m parameters.
_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_GENERATOR = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
_BECH32M_CONST = 0x2BC830A3

HRP = "bts"
HRP_FULLKEY = "bts1k"
ADDRESS_SIZE = 20
ML_DSA_87_PUBLIC_KEY_SIZE = 2592
ML_KEM_1024_ENCAP_KEY_SIZE = 1568
FULLKEY_MLDSA_SIZE = ML_DSA_87_PUBLIC_KEY_SIZE
FULLKEY_MLKEM_SIZE = ML_KEM_1024_ENCAP_KEY_SIZE
FULLKEY_SIZE = FULLKEY_MLDSA_SIZE + FULLKEY_MLKEM_SIZE + 2  # +2 for tag bytes


def _polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        top = chk >> 25
        chk = (chk & 0x1FFFFFF) << 5 ^ v
        for i in range(5):
            if (top >> i) & 1:
                chk ^= _GENERATOR[i]
    return chk


def _hrp_expand(hrp: str) -> list[int]:
    return [ord(c) >> 5 for c in hrp] + [0] + [ord(c) & 31 for c in hrp]


def _convertbits(data: bytes, frombits: int, tobits: int, pad: bool = True) -> list[int]:
    acc = 0
    bits = 0
    out: list[int] = []
    for value in data:
        acc = (acc << frombits) | value
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            out.append((acc >> bits) & ((1 << tobits) - 1))
    if pad and bits > 0:
        # Pad the final group with zero bits so the checksum covers the same
        # 5-bit stream as every conformant bech32m encoder.
        out.append((acc << (tobits - bits)) & ((1 << tobits) -1))
    return out


def _bech32m_encode(hrp: str, data: bytes) -> str:
    five_bit = _convertbits(data, 8,5)
    combined = _hrp_expand(hrp) + five_bit + [0] * 6
    checksum = [
        ((_polymod(combined) ^ _BECH32M_CONST) >> (5 * (5 - i))) & 31
        for i in range(6)
    ]
    return hrp + "1" + "".join(_CHARSET[d] for d in five_bit + checksum)


def _bech32m_decode(addr: str) -> tuple[str, bytes]:
    """Decode a bech32m string. Raises ValueError on any framing failure."""
    if not isinstance(addr, str):
        raise ValueError("address must be a string")
    lower = addr.lower()
    sep = lower.rfind("1")
    if sep < 1:
        raise ValueError("missing bech32m separator")
    hrp = lower[:sep]
    data_part = lower[sep + 1:]
    if len(data_part) < 6:
        raise ValueError("data part too short")
    values: list[int] = []
    for c in data_part:
        v = _CHARSET.find(c)
        if v == -1:
            raise ValueError("invalid bech32m character: %r" % c)
        values.append(v)
    if _polymod(_hrp_expand(hrp) + values) != _BECH32M_CONST:
        raise ValueError("bech32m checksum mismatch")
    return hrp, bytes(_convertbits(values[:-6], 5,8, pad=False))


def derive_pq_address(mldsa_pk: bytes) -> str:
    """Derive the bts1 deposit address from an ML-DSA-87 public key.

    ``address = bech32m("bts", SHA-384(0x00 || mldsa_pk)[0:20])`` (spec 6.2).

    Args:
        mldsa_pk: 2592-byte ML-DSA-87 public key (raw bytes).

    Returns:
       42-character bech32m address with HRP ``bts``.

    Raises:
        ValueError: if ``mldsa_pk`` is not exactly 2592 bytes.
    """
    if not isinstance(mldsa_pk, (bytes, bytearray)):
        raise ValueError("mldsa_pk must be bytes")
    if len(mldsa_pk) != ML_DSA_87_PUBLIC_KEY_SIZE:
        raise ValueError(
            "mldsa_pk must be %d bytes, got %d" % (ML_DSA_87_PUBLIC_KEY_SIZE, len(mldsa_pk))
        )
    digest = hashlib.sha384(b"\x00" + bytes(mldsa_pk)).digest()[:ADDRESS_SIZE]
    return _bech32m_encode(HRP, digest)


def parse_pq_address(addr: str) -> bytes:
    """Parse a bts1 address back to its 20-byte hash payload.

    Raises:
        ValueError: on wrong HRP, wrong payload length, bad characters, or
            checksum mismatch. Never returns partial data.
    """
    hrp, data = _bech32m_decode(addr)
    if hrp != HRP:
        raise ValueError('expected HRP "%s", got "%s"' % (HRP, hrp))
    if len(data) != ADDRESS_SIZE:
        raise ValueError(
            "expected %d-byte payload, got %d" % (ADDRESS_SIZE, len(data))
        )
    return data


def derive_fullkey_address(mldsa_pk: bytes, mlkem_ek: bytes) -> str:
    """Derive the bts1k full-key address from ML-DSA-87 public key + ML-KEM-1024 ek.

    ``address = bech32m("bts1k", 0x00 || mldsa_pk || 0x00 || mlkem_ek)``.

    Args:
        mldsa_pk: 2592-byte ML-DSA-87 public key (raw bytes).
        mlkem_ek: 1568-byte ML-KEM-1024 encapsulation key (raw bytes).

    Returns:
        bech32m address with HRP ``bts1k``.

    Raises:
        ValueError: if inputs are not the expected lengths.
    """
    if not isinstance(mldsa_pk, (bytes, bytearray)):
        raise ValueError("mldsa_pk must be bytes")
    if not isinstance(mlkem_ek, (bytes, bytearray)):
        raise ValueError("mlkem_ek must be bytes")
    if len(mldsa_pk) != ML_DSA_87_PUBLIC_KEY_SIZE:
        raise ValueError(
            "mldsa_pk must be %d bytes, got %d" % (ML_DSA_87_PUBLIC_KEY_SIZE, len(mldsa_pk))
        )
    if len(mlkem_ek) != ML_KEM_1024_ENCAP_KEY_SIZE:
        raise ValueError(
            "mlkem_ek must be %d bytes, got %d" % (ML_KEM_1024_ENCAP_KEY_SIZE, len(mlkem_ek))
        )

    payload = b"\x00" + bytes(mldsa_pk) + b"\x00" + bytes(mlkem_ek)
    return _bech32m_encode(HRP_FULLKEY, payload)


def parse_fullkey_address(addr: str) -> tuple[bytes, bytes]:
    """Parse a bts1k full-key address back to its ML-DSA-87 pk and ML-KEM-1024 ek.

    Args:
        addr: bech32m address with HRP ``bts1k``.

    Returns:
        Tuple of (mldsa_pk, mlkem_ek) as bytes.

    Raises:
        ValueError: on wrong HRP, wrong payload length, bad characters, or
            checksum mismatch.
    """
    hrp, data = _bech32m_decode(addr)
    if hrp != HRP_FULLKEY:
        raise ValueError('expected HRP "%s", got "%s"' % (HRP_FULLKEY, hrp))
    expected_len = FULLKEY_MLDSA_SIZE + FULLKEY_MLKEM_SIZE + 2  # +2 for tag bytes
    if len(data) != expected_len:
        raise ValueError(
            "expected %d-byte payload (tags + keys), got %d" % (expected_len, len(data))
        )

    # payload format: 0x00 || mldsa_pk(2592) || 0x00 || mlkem_ek(1568)
    if data[0] != 0x00:
        raise ValueError("expected ML-DSA-87 tag 0x00")
    mldsa_pk = data[1 : 1 + FULLKEY_MLDSA_SIZE]
    tag_idx = 1 + FULLKEY_MLDSA_SIZE
    if data[tag_idx] != 0x00:
        raise ValueError("expected ML-KEM-1024 tag 0x00")
    mlkem_ek = data[tag_idx + 1 : tag_idx + 1 + FULLKEY_MLKEM_SIZE]

    return mldsa_pk, mlkem_ek