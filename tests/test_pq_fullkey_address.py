#!/usr/bin/env python3
"""Tests for bts1k full-key codec (WP-F3)."""

import unittest

from bitsharesbase.pq.address import (
    derive_fullkey_address,
    parse_fullkey_address,
    HRP_FULLKEY,
    ML_DSA_87_PUBLIC_KEY_SIZE,
    ML_KEM_1024_ENCAP_KEY_SIZE,
)


class TestFullKeyCodec(unittest.TestCase):
    """bts1k full-key bech32m codec tests."""

    def test_derive_fullkey_address(self):
        mldsa_pk = bytes([0x42]) * ML_DSA_87_PUBLIC_KEY_SIZE
        mlkem_ek = bytes([0x43]) * 1568

        addr = derive_fullkey_address(mldsa_pk, mlkem_ek)

        self.assertTrue(addr.startswith("bts1k"))
        self.assertGreater(len(addr), 42)

    def test_parse_fullkey_address(self):
        mldsa_pk = bytes([0x42]) * ML_DSA_87_PUBLIC_KEY_SIZE
        mlkem_ek = bytes([0x43]) * 1568

        addr = derive_fullkey_address(mldsa_pk, mlkem_ek)
        parsed_pk, parsed_ek = parse_fullkey_address(addr)

        self.assertEqual(len(parsed_pk), ML_DSA_87_PUBLIC_KEY_SIZE)
        self.assertEqual(len(parsed_ek), 1568)

    def test_round_trip(self):
        mldsa_pk = bytes([0x42]) * ML_DSA_87_PUBLIC_KEY_SIZE
        mlkem_ek = bytes([0x43]) * 1568

        addr = derive_fullkey_address(mldsa_pk, mlkem_ek)
        parsed_pk, parsed_ek = parse_fullkey_address(addr)

        self.assertEqual(parsed_pk, mldsa_pk)
        self.assertEqual(parsed_ek, mlkem_ek)

    def test_rejects_wrong_hrp(self):
        mldsa_pk = bytes([0x42]) * ML_DSA_87_PUBLIC_KEY_SIZE
        mlkem_ek = bytes([0x43]) * 1568

        addr = derive_fullkey_address(mldsa_pk, mlkem_ek)
        bad_addr = "bc1k" + addr[5:]

        with self.assertRaises(ValueError):
            parse_fullkey_address(bad_addr)

    def test_rejects_wrong_payload_length(self):
        with self.assertRaises(ValueError):
            parse_fullkey_address("bts1k" + "0" * 100)

    def test_rejects_wrong_mldsa_tag(self):
        mldsa_pk = bytes([0x42]) * ML_DSA_87_PUBLIC_KEY_SIZE
        mlkem_ek = bytes([0x43]) * 1568

        addr = derive_fullkey_address(mldsa_pk, mlkem_ek)

        from bitsharesbase.pq.address import _bech32m_decode, _bech32m_encode
        hrp, data = _bech32m_decode(addr)
        bad_data = bytes([0x01]) + data[1:]
        bad_addr = _bech32m_encode("bts1k", bad_data)

        with self.assertRaises(ValueError):
            parse_fullkey_address(bad_addr)

    def test_rejects_wrong_mlkem_tag(self):
        mldsa_pk = bytes([0x42]) * ML_DSA_87_PUBLIC_KEY_SIZE
        mlkem_ek = bytes([0x43]) * 1568

        addr = derive_fullkey_address(mldsa_pk, mlkem_ek)

        from bitsharesbase.pq.address import _bech32m_decode, _bech32m_encode
        hrp, data = _bech32m_decode(addr)
        tag_idx = 1 + ML_DSA_87_PUBLIC_KEY_SIZE
        bad_data = bytearray(data)
        bad_data[tag_idx] = 0x01
        bad_addr = _bech32m_encode("bts1k", bytes(bad_data))

        with self.assertRaises(ValueError):
            parse_fullkey_address(bad_addr)

    def test_rejects_wrong_mldsa_key_size(self):
        short_pk = bytes([0x42]) * (ML_DSA_87_PUBLIC_KEY_SIZE - 1)
        mlkem_ek = bytes([0x43]) * 1568

        with self.assertRaises(ValueError):
            derive_fullkey_address(short_pk, mlkem_ek)

    def test_rejects_wrong_mlkem_key_size(self):
        mldsa_pk = bytes([0x42]) * ML_DSA_87_PUBLIC_KEY_SIZE
        short_ek = bytes([0x43]) * 1567

        with self.assertRaises(ValueError):
            derive_fullkey_address(mldsa_pk, short_ek)


if __name__ == "__main__":
    unittest.main()
