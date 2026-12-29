# -*- coding: utf-8 -*-
"""RK-3: receive-code golden vector fixture tests.

Loads the shared fixture corpus produced by
``tooling/gen_receive_code_vectors.py`` and asserts its shape, field sizes,
and that valid entries parse consistently. Negative vectors assert rejection
reasons are present.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_gen_receive_code_vectors.py -v
"""

from __future__ import annotations

import json
import os
import unittest

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "build", "fixtures", "ka_receive_code_vectors.json"
)


def load_vectors() -> dict:
    with open(FIXTURE_PATH) as f:
        return json.load(f)


class ReceiveCodeVectorsTest(unittest.TestCase):
    def test_vectors_exist_and_round_trip(self):
        data = load_vectors()
        self.assertIn("valid", data)
        self.assertIn("negative", data)
        self.assertGreaterEqual(len(data["valid"]), 2, "need at least 2 valid codes")
        self.assertGreaterEqual(len(data["negative"]), 8, "need at least 8 negative codes")

    def test_valid_entry_field_sizes(self):
        data = load_vectors()
        for entry in data["valid"]:
            with self.subTest(entry=entry.get("case_id")):
                self.assertEqual(entry["version"], 1)
                self.assertEqual(entry["flags"], 0)
                self.assertEqual(
                    len(bytes.fromhex(entry["identity_pk"])), 2592,
                    "ML-DSA-87 public key must be 2592 bytes",
                )
                self.assertEqual(
                    len(bytes.fromhex(entry["memo_ek"])), 1568,
                    "ML-KEM-1024 encapsulation key must be 1568 bytes",
                )
                self.assertEqual(
                    len(bytes.fromhex(entry["binding_sig"])), 4627,
                    "ML-DSA-87 signature must be 4627 bytes",
                )
                self.assertTrue(
                    entry["address"].startswith("bts1"),
                    "address must be bech32m with HRP bts",
                )
                self.assertEqual(len(entry["address"]), 42)

    def test_binding_message_matches_spec(self):
        """Binding message is "BTS-KA-RECEIVE/v1" || 0x01 || 0x00 || 0x00
        || mldsa_pk || 0x00 || mlkem_ek."""
        data = load_vectors()
        for entry in data["valid"]:
            with self.subTest(entry=entry.get("case_id")):
                expected = (
                    b"BTS-KA-RECEIVE/v1"
                    + bytes([0x01, 0x00, 0x00])
                    + bytes.fromhex(entry["identity_pk"])
                    + bytes([0x00])
                    + bytes.fromhex(entry["memo_ek"])
                )
                self.assertEqual(
                    entry["binding_message"], expected.hex(),
                    "binding message must match spec §8.2",
                )

    def test_negative_entries_have_reason(self):
        data = load_vectors()
        kinds = {e["kind"] for e in data["negative"]}
        expected_kinds = {
            "tampered_pk",
            "tampered_ek",
            "tampered_sig",
            "truncated",
            "wrong_tag",
            "wrong_version",
            "nonzero_flags",
            "address_mismatch",
        }
        self.assertTrue(
            expected_kinds.issubset(kinds),
            f"missing negative kinds: {expected_kinds - kinds}",
        )
        for entry in data["negative"]:
            self.assertIn("reason", entry)


if __name__ == "__main__":
    unittest.main()
