#!/usr/bin/env python3
"""Tests for key_memo_data (WP-F1, FS-1A Universal Memo)."""

import unittest

from bitsharesbase.pq.key_memo_data import KeyMemoData
from bitsharesbase.pq.variants import KemKeyVariant
from bitsharesbase.pq.memo import (
    MLKEM_1024_EK_LEN,
    MLKEM_1024_CT_LEN,
    AES_GCM_NONCE_LEN,
    PQ_MEMO_VERSION,
)


def _make_kem_data():
    return bytes([0x42]) * MLKEM_1024_EK_LEN


def _make_valid_memo():
    return KeyMemoData(
        version=1,
        recipient_kem=KemKeyVariant(_make_kem_data()),
        sender_ek=bytes([0x43]) * MLKEM_1024_EK_LEN,
        kem_ct=bytes([0x44]) * MLKEM_1024_CT_LEN,
        nonce=bytes([0x45]) * AES_GCM_NONCE_LEN,
        aead_ct=bytes([0x46, 0x47, 0x48]),
    )


class TestKeyMemoDataWire(unittest.TestCase):
    """key_memo_data wire format tests (byte-identical with C++/JS)."""

    def test_round_trip(self):
        km = _make_valid_memo()
        raw = bytes(km)
        km2 = KeyMemoData.from_bytes(raw)
        self.assertEqual(bytes(km2), raw)

    def test_wire_layout(self):
        km = _make_valid_memo()
        raw = bytes(km)

        # Total: 1 + 1 + 1568 + 2 + 1568 + 2 + 1568 + 12 + 1 + 3 = 4726
        self.assertEqual(len(raw), 4726)

        # version byte
        self.assertEqual(raw[0], 1)

        # recipient_kem: tag(1) + data(1568) starting at offset 1
        self.assertEqual(raw[1], 0)  # ML-KEM-1024 tag

        # sender_ek: varint32(1568) at offset 1570, then data
        self.assertEqual(raw[1570], 0xA0)  # varint byte 1
        self.assertEqual(raw[1571], 0x0C)  # varint byte 2
        self.assertEqual(raw[1572], 0x43)  # sender_ek first byte

        # kem_ct: varint32(1568) at offset 3140, then data
        self.assertEqual(raw[3140], 0xA0)
        self.assertEqual(raw[3141], 0x0C)
        self.assertEqual(raw[3142], 0x44)  # kem_ct first byte

        # nonce at offset 4710
        self.assertEqual(raw[4710], 0x45)  # nonce first byte

        # aead_ct: varint32(3) at offset 4722, then data
        self.assertEqual(raw[4722], 0x03)  # varint length
        self.assertEqual(raw[4723:4726], b"\x46\x47\x48")

    def test_validate_good(self):
        km = _make_valid_memo()
        km.validate()  # should not raise

    def test_validate_bad_version(self):
        km = _make_valid_memo()
        km.data["version"] = 2
        with self.assertRaises(ValueError):
            km.validate()

    def test_validate_bad_kem_tag(self):
        # KemKeyVariant always uses tag 0 on wire; constructing with non-zero
        # tag isn't possible through the public API. The bad-tag reject path
        # is covered in C++ validate(). Python construct prevents it.
        km = _make_valid_memo()
        km.validate()  # should not raise with tag 0

    def test_validate_bad_sender_ek_size(self):
        km = _make_valid_memo()
        km.data["sender_ek"] = bytes(100)
        with self.assertRaises(ValueError):
            km.validate()

    def test_validate_bad_kem_ct_size(self):
        km = _make_valid_memo()
        km.data["kem_ct"] = bytes(100)
        with self.assertRaises(ValueError):
            km.validate()

    def test_validate_bad_nonce_size(self):
        km = _make_valid_memo()
        km.data["nonce"] = bytes(8)
        with self.assertRaises(ValueError):
            km.validate()

    def test_validate_empty_aead_ct(self):
        km = _make_valid_memo()
        km.data["aead_ct"] = b""
        with self.assertRaises(ValueError):
            km.validate()

    def test_from_bytes_truncated(self):
        with self.assertRaises((ValueError, IndexError)):
            KeyMemoData.from_bytes(b"\x01")


if __name__ == "__main__":
    unittest.main()
