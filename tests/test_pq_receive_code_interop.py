# -*- coding: utf-8 -*-
"""RK-3: receive-code interop matrix (Python).

Loads the shared golden vectors and asserts that Python's verify_receive_code
produces identical ok/reason/stage results as JS's verifyReceiveCode (which
uses the same EXPECTED_STAGE mapping).

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_receive_code_interop.py -v
"""

from __future__ import annotations

import json
import os
import unittest

from bitsharesbase.pq.receive_code import verify_receive_code

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "build", "fixtures", "ka_receive_code_vectors.json"
)

# Expected failure stage per negative-vector kind. Must match JS
# test/ecc/PQReceiveCodeInterop.js EXPECTED_STAGE.
EXPECTED_STAGE = {
    "tampered_pk": "address",
    "tampered_ek": "signature",
    "tampered_sig": "signature",
    "truncated": "parse",
    "wrong_tag": "parse",
    "wrong_version": "parse",
    "nonzero_flags": "parse",
    "address_mismatch": "address",
}


def load_vectors() -> dict:
    with open(FIXTURE_PATH) as f:
        return json.load(f)


class ReceiveCodeInteropTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = load_vectors()

    def test_valid_vectors_all_ok(self):
        for entry in self.vectors["valid"]:
            with self.subTest(case_id=entry["case_id"]):
                code = bytes.fromhex(entry["full_binary"])
                result = verify_receive_code(code, entry["address"])
                self.assertTrue(result["ok"])
                self.assertEqual(result["memo_ek"].hex(), entry["memo_ek"])
                self.assertNotIn("stage", result, "stage should be absent on success")

    def test_negative_vectors_all_reject_with_correct_stage(self):
        base_address = self.vectors["valid"][0]["address"]
        for entry in self.vectors["negative"]:
            with self.subTest(case_id=entry["case_id"]):
                code = bytes.fromhex(entry["full_binary"])
                target = entry["address"] if entry["kind"] == "address_mismatch" else base_address
                result = verify_receive_code(code, target)
                self.assertFalse(result["ok"])
                self.assertIn("reason", result)
                self.assertTrue(result["reason"])
                self.assertEqual(
                    result["stage"],
                    EXPECTED_STAGE[entry["kind"]],
                    f"failure stage must match shared interop matrix for {entry['kind']}",
                )

    def test_rejects_non_string_address(self):
        code = bytes.fromhex(self.vectors["valid"][0]["full_binary"])
        result = verify_receive_code(code, 12345)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "address")


if __name__ == "__main__":
    unittest.main()