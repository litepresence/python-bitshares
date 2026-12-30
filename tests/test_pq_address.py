# -*- coding: utf-8 -*-
"""RK-3: PQ key-address codec tests (Python).

Cross-checks the bech32m address derivation against the shared golden
vector corpus produced by ``tooling/gen_receive_code_vectors.py``.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_address.py -v
"""

from __future__ import annotations

import hashlib
import json
import os
import unittest

from bitsharesbase.pq.address import derive_pq_address, parse_pq_address

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "build", "fixtures", "ka_receive_code_vectors.json"
)


def load_vectors() -> dict:
    with open(FIXTURE_PATH) as f:
        return json.load(f)


class PQAddressTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = load_vectors()

    def test_derives_bts1_address_from_vector_keys(self):
        """derive_pq_address must reproduce the fixture addresses exactly."""
        for entry in self.vectors["valid"]:
            with self.subTest(case_id=entry["case_id"]):
                pk = bytes.fromhex(entry["identity_pk"])
                self.assertEqual(derive_pq_address(pk), entry["address"])

    def test_address_shape(self):
        pk = bytes.fromhex(self.vectors["valid"][0]["identity_pk"])
        addr = derive_pq_address(pk)
        self.assertTrue(addr.startswith("bts1"))
        self.assertEqual(len(addr), 42, "20-byte payload + hrp + separator + checksum")

    def test_address_hashes_identity_key_with_tag_zero(self):
        """address = bech32m("bts", SHA-384(0x00 || mldsa_pk)[0:20]) (spec 6.2)."""
        pk = bytes.fromhex(self.vectors["valid"][0]["identity_pk"])
        expected_hash = hashlib.sha384(b"\x00" + pk).digest()[:20]
        self.assertEqual(parse_pq_address(derive_pq_address(pk)), expected_hash)

    def test_round_trip_parse_derive(self):
        for entry in self.vectors["valid"]:
            with self.subTest(case_id=entry["case_id"]):
                pk = bytes.fromhex(entry["identity_pk"])
                payload = parse_pq_address(entry["address"])
                self.assertEqual(len(payload), 20)
                self.assertEqual(
                    payload,
                    hashlib.sha384(b"\x00" + pk).digest()[:20],
                )

    def test_rejects_wrong_hrp(self):
        addr = derive_pq_address(
            bytes.fromhex(self.vectors["valid"][0]["identity_pk"])
        )
        wrong_hrp = "xtc" + addr[3:]
        with self.assertRaises(ValueError):
            parse_pq_address(wrong_hrp)

    def test_rejects_tampered_checksum(self):
        addr = derive_pq_address(
            bytes.fromhex(self.vectors["valid"][0]["identity_pk"])
        )
        # Flip the last character within the bech32m charset.
        tampered = addr[:-1] + ("q" if addr[-1] != "q" else "p")
        with self.assertRaises(ValueError):
            parse_pq_address(tampered)

    def test_rejects_invalid_character(self):
        addr = derive_pq_address(
            bytes.fromhex(self.vectors["valid"][0]["identity_pk"])
        )
        with self.assertRaises(ValueError):
            parse_pq_address(addr[:-1] + "!")

    def test_rejects_wrong_key_length(self):
        with self.assertRaises(ValueError):
            derive_pq_address(b"\x00" *2591)
        with self.assertRaises(ValueError):
            derive_pq_address(b"\x00" *2593)

    def test_rejects_non_string_address(self):
        with self.assertRaises(ValueError):
            parse_pq_address(b"bts1notanaddress")


if __name__ == "__main__":
    unittest.main()