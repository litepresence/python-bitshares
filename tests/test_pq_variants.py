# -*- coding: utf-8 -*-
"""Post-quantum variant key/signature serialization tests (WP-P1 subtask 1).

Golden wire bytes mirror the JS PQVariant golden fixtures
(bitshares-js/test/ecc/PQVariantGolden.js) and stand in for core-generated
vectors until WP-C2 produces them (WP-X3 swaps in the real core fixtures).

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_variants.py -v
"""

from __future__ import annotations

import unittest

from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_MLDSA_87,
    KEY_TYPE_SHA256_COMMITMENT,
    KEY_TYPE_SLH_DSA,
    PublicKeyVariant,
    SignatureVariant,
)


class TestPublicKeyVariantWire(unittest.TestCase):
    """Golden wire bytes: [varint type][varint length][raw data]."""

    def test_mldsa87_type_0_golden(self):
        data = bytes.fromhex("02" * 33)
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, data))
        # varint(0) = 00, varint(33) = 21
        self.assertEqual(pk.to_hex(), "0021" + data.hex())
        self.assertEqual(len(pk.to_buffer()), 1 + 1 + 33)

    def test_sha256_commitment_type_3_golden(self):
        data = bytes.fromhex("06" * 32)
        pk = PublicKeyVariant((KEY_TYPE_SHA256_COMMITMENT, data))
        # varint(3) = 03, varint(32) = 20
        self.assertEqual(pk.to_hex(), "0320" + data.hex())
        back = PublicKeyVariant.from_buffer(pk.to_buffer())
        self.assertEqual(back.to_hex(), pk.to_hex())

    def test_mldsa87_tag_zero_golden(self):
        data = bytes([0x03]) * 2592
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, data))
        hex_ = pk.to_hex()
        self.assertEqual(hex_[0:2], "00")
        self.assertEqual(hex_[2:6], "a014")  # varint(2592) = a0 14
        self.assertEqual(len(hex_), 2 + 4 + len(data) * 2)
        self.assertEqual(hex_[6:], data.hex())

    def test_mldsa65_type_1_golden(self):
        data = bytes([0x04]) * 1952
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_65, data))
        hex_ = pk.to_hex()
        self.assertEqual(hex_[0:2], "01")
        self.assertEqual(hex_[2:6], "a00f")  # varint(1952) = a0 0f
        self.assertEqual(len(hex_), 2 + 4 + len(data) * 2)
        self.assertEqual(hex_[6:], data.hex())

    def test_mldsa87_signature_type_0_golden(self):
        data = bytes([0x08]) * 4627
        sig = SignatureVariant((KEY_TYPE_MLDSA_87, data))
        hex_ = sig.to_hex()
        self.assertEqual(hex_[0:2], "00")
        self.assertEqual(hex_[2:6], "9324")  # varint(4627) = 93 24
        self.assertEqual(len(hex_), 2 + 4 + len(data) * 2)
        self.assertEqual(hex_[6:], data.hex())
        self.assertEqual(len(sig.to_buffer()), 4630)

    def test_all_four_key_types_round_trip(self):
        cases = [
            (KEY_TYPE_MLDSA_87, bytes([0x01]) * 2592),
            (KEY_TYPE_MLDSA_65, bytes([0x02]) * 1952),
            (KEY_TYPE_SLH_DSA, bytes([0x05]) * 64),
            (KEY_TYPE_SHA256_COMMITMENT, bytes.fromhex("06" * 32)),
        ]
        for type_id, data in cases:
            pk = PublicKeyVariant((type_id, data))
            back = PublicKeyVariant.from_hex(pk.to_hex())
            self.assertEqual(back.type, type_id)
            self.assertEqual(back.data, data)
            self.assertEqual(back.to_hex(), pk.to_hex())

    def test_from_buffer_round_trip(self):
        cases = [
            (KEY_TYPE_MLDSA_87, bytes([0x02]) * 2592),
            (KEY_TYPE_MLDSA_65, bytes([0x03]) * 1952),
            (KEY_TYPE_SLH_DSA, bytes([0x04]) * 64),
            (KEY_TYPE_SHA256_COMMITMENT, bytes([0x05]) * 32),
        ]
        for type_id, data in cases:
            pk = PublicKeyVariant((type_id, data))
            back = PublicKeyVariant.from_buffer(pk.to_buffer())
            self.assertEqual(back.type, type_id)
            self.assertEqual(back.data, data)

    def test_unknown_type_rejected(self):
        with self.assertRaises(ValueError):
            PublicKeyVariant((99, b"\x00" * 33))


class TestPublicKeyVariantBase58(unittest.TestCase):
    """Base58 strings: BTSMLD / BTSKEM + SHA-384, legacy BTS + RIPEMD-160."""

    def test_mld_base58_uses_sha384(self):
        data = bytes([0x01]) * 2592
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, data))
        s = pk.to_public_key_string()
        self.assertEqual(s[:6], "BTSMLD")
        back = PublicKeyVariant.from_public_key_string(s)
        self.assertEqual(back.type, KEY_TYPE_MLDSA_87)
        self.assertEqual(back.data, data)
        self.assertEqual(s, back.to_public_key_string())

    def test_mldsa65_base58_round_trip(self):
        data = bytes([0x02]) * 1952
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_65, data))
        s = pk.to_public_key_string()
        self.assertEqual(s[:8], "BTSMLD65")
        back = PublicKeyVariant.from_public_key_string(s)
        self.assertEqual(back.type, KEY_TYPE_MLDSA_65)
        self.assertEqual(back.data, data)
        self.assertEqual(s, back.to_public_key_string())

    def test_slh_dsa_base58_round_trip(self):
        data = bytes([0x05]) * 64
        pk = PublicKeyVariant((KEY_TYPE_SLH_DSA, data))
        s = pk.to_public_key_string()
        self.assertEqual(s[:6], "BTSLHS")
        back = PublicKeyVariant.from_public_key_string(s)
        self.assertEqual(back.type, KEY_TYPE_SLH_DSA)
        self.assertEqual(back.data, data)
        self.assertEqual(s, back.to_public_key_string())

    def test_sha256_commitment_base58_round_trip(self):
        data = bytes.fromhex("06" * 32)
        pk = PublicKeyVariant((KEY_TYPE_SHA256_COMMITMENT, data))
        s = pk.to_public_key_string()
        self.assertEqual(s[:6], "BTSCOM")
        back = PublicKeyVariant.from_public_key_string(s)
        self.assertEqual(back.type, KEY_TYPE_SHA256_COMMITMENT)
        self.assertEqual(back.data, data)
        self.assertEqual(s, back.to_public_key_string())

    def test_btsmld65_prefix_not_confused_with_btsmld(self):
        # The bug fixed by FIXME-ses-20261211-000103: a BTSMLD65-encoded
        # ML-DSA-65 key must not be decoded as ML-DSA-87 (tag 1).
        data = bytes([0x02]) * 1952
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_65, data))
        s = pk.to_public_key_string()
        back = PublicKeyVariant.from_public_key_string(s)
        self.assertEqual(back.type, KEY_TYPE_MLDSA_65, "BTSMLD65 must decode as ML-DSA-65, not ML-DSA-87")
        self.assertNotEqual(back.type, KEY_TYPE_MLDSA_87)

    def test_all_pq_types_base58_round_trip(self):
        cases = [
            (KEY_TYPE_MLDSA_87, bytes([0x01]) * 2592, "BTSMLD"),
            (KEY_TYPE_MLDSA_65, bytes([0x02]) * 1952, "BTSMLD65"),
            (KEY_TYPE_SLH_DSA, bytes([0x05]) * 64, "BTSLHS"),
            (KEY_TYPE_SHA256_COMMITMENT, bytes.fromhex("06" * 32), "BTSCOM"),
        ]
        for type_id, data, expected_prefix in cases:
            pk = PublicKeyVariant((type_id, data))
            s = pk.to_public_key_string()
            self.assertTrue(s.startswith(expected_prefix), s)
            back = PublicKeyVariant.from_public_key_string(s)
            self.assertEqual(back.type, type_id)
            self.assertEqual(back.data, data)
            self.assertEqual(s, back.to_public_key_string())

    def test_kem_base58_uses_sha384(self):
        kem = PublicKeyVariant.from_kem_public_key(bytes([0x07]) * 1568)
        s = kem.to_kem_string()
        self.assertEqual(s[:6], "BTSKEM")
        back = PublicKeyVariant.from_kem_string(s)
        self.assertEqual(back.data, kem.data)
        self.assertEqual(s, back.to_kem_string())

    def test_wrong_checksum_rejected(self):
        data = bytes([0x01]) * 2592
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, data))
        s = pk.to_public_key_string()
        corrupted = s[:-1] + ("2" if s[-1] == "1" else "1")
        with self.assertRaises(ValueError):
            PublicKeyVariant.from_public_key_string(corrupted)

    def test_mismatched_prefix_rejected(self):
        data = bytes([0x01]) * 2592
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, data))
        s = pk.to_public_key_string("BTSMLD")
        with self.assertRaises(ValueError):
            PublicKeyVariant.from_public_key_string(s, "BTSKEM")

    def test_kem_key_implied_type(self):
        kem = PublicKeyVariant.from_kem_public_key(bytes([0x02]) * 1568)
        self.assertTrue(kem.is_pq())
        self.assertEqual(kem.type, KEY_TYPE_MLDSA_87)
        self.assertEqual(kem.to_kem_string()[:6], "BTSKEM")

    def test_is_pq(self):
        self.assertTrue(PublicKeyVariant((KEY_TYPE_MLDSA_87, b"\x00" * 2592)).is_pq())
        self.assertTrue(PublicKeyVariant((KEY_TYPE_MLDSA_65, b"\x00" * 1952)).is_pq())
        self.assertTrue(PublicKeyVariant((KEY_TYPE_SLH_DSA, b"\x00" * 64)).is_pq())
        self.assertTrue(PublicKeyVariant((KEY_TYPE_SHA256_COMMITMENT, b"\x00" * 32)).is_pq())
        self.assertTrue(SignatureVariant((KEY_TYPE_MLDSA_87, b"\x00" * 4627)).is_pq())


if __name__ == "__main__":
    unittest.main()
