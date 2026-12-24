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
    """Golden wire bytes: tag (1 byte) + data (exact size for the tag).

    BSIP-137 S-1 and the A3 repair spec forbid a length prefix on PQ value
    types: ``FC_REFLECT`` is removed so reflection cannot append one. Core's
    ``pq_key.hpp`` writes ``uint8(tag) || data(N)``; this file pins the same
    format so the two serializers stay byte-identical.
    """

    def test_mldsa87_type_0_golden(self):
        data = bytes.fromhex("02") * 2592
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, data))
        self.assertEqual(pk.to_hex(), "00" + data.hex())
        self.assertEqual(len(pk.to_buffer()), 1 + 2592)

    def test_sha256_commitment_type_3_golden(self):
        data = bytes.fromhex("06" * 32)
        pk = PublicKeyVariant((KEY_TYPE_SHA256_COMMITMENT, data))
        self.assertEqual(pk.to_hex(), "03" + data.hex())
        back = PublicKeyVariant.from_buffer(pk.to_buffer())
        self.assertEqual(back.to_hex(), pk.to_hex())

    def test_mldsa87_tag_zero_golden(self):
        data = bytes([0x03]) * 2592
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, data))
        self.assertEqual(pk.to_hex(), "00" + data.hex())

    def test_mldsa65_type_1_golden(self):
        data = bytes([0x04]) * 1952
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_65, data))
        self.assertEqual(pk.to_hex(), "01" + data.hex())

    def test_pq_key_has_no_length_prefix(self):
        # A length prefix would put 0xa0 (varint 2592 high byte) at offset 1.
        data = bytes([0x00]) * 2592
        wire = PublicKeyVariant((KEY_TYPE_MLDSA_87, data)).to_buffer()
        self.assertEqual(wire[0], 0x00)
        self.assertEqual(wire[1], 0x00)
        self.assertEqual(len(wire), 2593)

    def test_mldsa87_signature_type_0_golden(self):
        # Envelope: tag (1) + key_ref (32) + signature (4627).
        key_ref = bytes(range(32))
        data = bytes([0x08]) * 4627
        sig = SignatureVariant(KEY_TYPE_MLDSA_87, key_ref, data)
        self.assertEqual(sig.to_hex(), "00" + key_ref.hex() + data.hex())
        self.assertEqual(len(sig.to_buffer()), 1 + 32 + 4627)
        back = SignatureVariant.from_buffer(sig.to_buffer())
        self.assertEqual(back.type, KEY_TYPE_MLDSA_87)
        self.assertEqual(back.key_ref, key_ref)
        self.assertEqual(back.sig, data)

    def test_hybrid_signature_layout(self):
        key_ref = bytes([0xAA]) * 32
        compact = bytes([0x11]) * 65
        mldsa = bytes([0x22]) * 4627
        sig = SignatureVariant(3, key_ref, compact + mldsa)
        wire = sig.to_buffer()
        self.assertEqual(wire[0], 3)
        self.assertEqual(wire[1:33], key_ref)
        self.assertEqual(wire[33:98], compact)
        self.assertEqual(wire[98:], mldsa)
        self.assertEqual(len(wire), 1 + 32 + 4692)

    def test_three_key_types_round_trip(self):
        cases = [
            (KEY_TYPE_MLDSA_87, bytes([0x01]) * 2592),
            # SLH-DSA data starts with the parameter-set byte: 0x03 = 128s (32-byte key).
            (KEY_TYPE_SLH_DSA, b"\x03" + bytes([0x05]) * 32),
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
            # ML-DSA-65 (tag 1) is reserved and rejected - not included in round-trip
            (KEY_TYPE_SLH_DSA, b"\x07" + bytes([0x04]) * 64),  # 0x07 = SLH-DSA-256s (64-byte key)
            (KEY_TYPE_SHA256_COMMITMENT, bytes([0x05]) * 32),
        ]
        for type_id, data in cases:
            pk = PublicKeyVariant((type_id, data))
            back = PublicKeyVariant.from_buffer(pk.to_buffer())
            self.assertEqual(back.type, type_id)
            self.assertEqual(back.data, data)

    def test_mldsa65_tag_rejected(self):
        """ML-DSA-65 (tag 1) is reserved and must be rejected during decode."""
        with self.assertRaises(ValueError):
            PublicKeyVariant.from_buffer(
                bytes([KEY_TYPE_MLDSA_65]) + bytes([0x03]) * 1952
            )
        with self.assertRaises(ValueError):
            PublicKeyVariant.from_hex(
                "01" + "03" * 1952
            )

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
        # SLH-DSA-256s: pset byte 0x07 + 64-byte key
        data = b"\x07" + bytes([0x05]) * 64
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
        self.assertEqual(
            back.type,
            KEY_TYPE_MLDSA_65,
            "BTSMLD65 must decode as ML-DSA-65, not ML-DSA-87",
        )
        self.assertNotEqual(back.type, KEY_TYPE_MLDSA_87)

    def test_all_pq_types_base58_round_trip(self):
        cases = [
            (KEY_TYPE_MLDSA_87, bytes([0x01]) * 2592, "BTSMLD"),
            (KEY_TYPE_MLDSA_65, bytes([0x02]) * 1952, "BTSMLD65"),
            # SLH-DSA: input 64 bytes (256s) -> constructor adds pset byte 0x07 -> stored as 65 bytes
            (KEY_TYPE_SLH_DSA, bytes([0x07]) + bytes([0x05]) * 64, "BTSLHS"),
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
        self.assertEqual(kem.type, 0xFF)  # KEM sentinel tag
        self.assertEqual(kem.to_kem_string()[:6], "BTSKEM")

    def test_is_pq(self):
        self.assertTrue(PublicKeyVariant((KEY_TYPE_MLDSA_87, b"\x00" * 2592)).is_pq())
        self.assertTrue(PublicKeyVariant((KEY_TYPE_MLDSA_65, b"\x00" * 1952)).is_pq())
        self.assertTrue(PublicKeyVariant((KEY_TYPE_SLH_DSA, b"\x00" * 64)).is_pq())
        self.assertTrue(
            PublicKeyVariant((KEY_TYPE_SHA256_COMMITMENT, b"\x00" * 32)).is_pq()
        )
        self.assertTrue(
            SignatureVariant(KEY_TYPE_MLDSA_87, b"\x00" * 32, b"\x00" * 4627).is_pq()
        )


if __name__ == "__main__":
    unittest.main()
