# -*- coding: utf-8 -*-
"""secp256k1 encoding helpers for the ecdsa package.

ecdsa 0.13 exposes VerifyingKey.to_string() without an encoding argument and
returns the raw 64-byte x||y form. BTS-PQ memo/ECDH/canary code needs the
33-byte compressed form (prefix 0x02/0x03 || x) and needs to parse it back.
"""

from __future__ import annotations

from ecdsa import SECP256k1, VerifyingKey
from ecdsa.ellipticcurve import Point


def compressed_pubkey(verifying_key: VerifyingKey) -> bytes:
    """Return the 33-byte compressed secp256k1 public key."""
    raw = verifying_key.to_string()
    if len(raw) == 33 and raw[0] in (2, 3):
        return raw
    if len(raw) == 64:
        y = int.from_bytes(raw[32:], "big")
        prefix = b"\x02" if y % 2 == 0 else b"\x03"
        return prefix + raw[:32]
    if len(raw) == 65 and raw[0] == 4:
        y = int.from_bytes(raw[33:], "big")
        prefix = b"\x02" if y % 2 == 0 else b"\x03"
        return prefix + raw[1:33]
    raise ValueError("unexpected secp256k1 public key encoding length %d" % len(raw))


def verifying_key_from_bytes(pk: bytes) -> VerifyingKey:
    """Parse a 33-byte compressed, 64-byte raw, or 65-byte uncompressed key."""
    if len(pk) == 33 and pk[0] in (2, 3):
        x = int.from_bytes(pk[1:], "big")
        curve = SECP256k1.curve
        p = curve.p()
        rhs = (pow(x, 3, p) + curve.a() * x + curve.b()) % p
        y = pow(rhs, (p + 1) // 4, p)
        if y % 2 != pk[0] % 2:
            y = p - y
        point = Point(curve, x, y, SECP256k1.order)
        return VerifyingKey.from_public_point(point, curve=SECP256k1)
    if len(pk) == 64:
        return VerifyingKey.from_string(pk, curve=SECP256k1)
    if len(pk) == 65 and pk[0] == 4:
        return VerifyingKey.from_string(pk[1:], curve=SECP256k1)
    raise ValueError("invalid secp256k1 public key length %d" % len(pk))
