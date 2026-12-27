# -*- coding: utf-8 -*-
"""PY-WIRE: Wire corpus interop tests against core's shared cases.json.

Reads the shared cases.json fixture (produced by the C++ serializer in core)
and verifies the Python serializer produces identical hex for each case.
"""

from __future__ import annotations

import json
import os
import unittest

from bitsharesbase.operations import Operations
from bitsharesbase.pq.pq_format import pq_format, PQ_FORMAT_CURRENT, PQ_FORMAT_LEGACY

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "wire", "cases.json"
)


def load_cases():
    with open(FIXTURE_PATH) as f:
        return json.load(f)["cases"]


class WireCorpusInteropTest(unittest.TestCase):
    """AX-PY-1: byte-identical wire format between core and Python serializer."""

    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases()
        cls.ops = Operations()

    def _assert_not_all_zero(self, case, expected):
        all_zero = all(ch == "0" for ch in expected)
        self.assertFalse(
            all_zero,
            f"Case {case['id']} ({case['name']}) expected_hex is all-zero placeholder",
        )

    def test_all_cases_have_expected_hex(self):
        """Every case has a non-empty, non-zero expected_hex."""
        for case in self.cases:
            self.assertIn("expected_hex", case)
            self.assertNotEqual(case["expected_hex"], "")
            self._assert_not_all_zero(case, case["expected_hex"])

    def test_legacy_transfer_operation(self):
        case = self.cases[0]  # legacy_transfer_operation
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        with pq_format(PQ_FORMAT_LEGACY):
            result = self.ops.transfer_operation(
                fee={"amount": case["fields"]["fee"]["amount"],
                     "asset_id": case["fields"]["fee"]["asset_id"]},
                from_id="1.2.1",
                to_id="1.2.2",
                amount={"amount": case["fields"]["amount"]["amount"],
                        "asset_id": case["fields"]["amount"]["asset_id"]},
            )
        # Compare hex output
        self.assertEqual(result.hex(), expected)

    def test_authority_with_pq_key_auths(self):
        case = self.cases[10]  # authority_with_pq_key_auths
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        with pq_format(PQ_FORMAT_CURRENT):
            result = self.ops.authority(
                weight_threshold=1,
                account_auths=[],
                key_auths=[],
                address_auths=[],
                pq_key_auths=[[[0, b"\x42" * 32], 1]],
            )
        self.assertEqual(result.hex(), expected)

    def test_account_migrate_pq_operation(self):
        case = self.cases[8]  # account_migrate_pq_operation
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        with pq_format(PQ_FORMAT_CURRENT):
            result = self.ops.account_migrate_pq(
                fee={"amount": 0, "asset_id": "1.3.0"},
                account="1.2.3",
                new_memo_key=[0, b"\x42" * 1568],
            )
        self.assertEqual(result.hex(), expected)

    def test_unblind_to_pq_account_operation(self):
        case = self.cases[9]  # unblind_to_pq_account_operation
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        with pq_format(PQ_FORMAT_CURRENT):
            result = self.ops.unblind_to_pq_account(
                fee={"amount": 0, "asset_id": "1.3.0"},
                amount={"amount": 1000000, "asset_id": "1.3.0"},
                inputs=[],
                to="1.2.3",
                pq_memo_key=[0, b"\x42" * 1568],
                blinding_factor=b"\x00" * 32,
            )
        self.assertEqual(result.hex(), expected)

    def test_pq_public_key_mldsa87(self):
        case = self.cases[6]  # pq_public_key_mldsa87
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        with pq_format(PQ_FORMAT_CURRENT):
            result = self.ops.pq_public_key_type(tag=0, data=b"\x42" * 32)
        self.assertEqual(result.hex(), expected)

    def test_pq_signature_mldsa87(self):
        case = self.cases[7]  # pq_signature_mldsa87
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        with pq_format(PQ_FORMAT_CURRENT):
            result = self.ops.pq_signature_type(
                tag=0,
                key_ref=b"\x00" * 32,
                sig=b"\x42" * 64,
            )
        self.assertEqual(result.hex(), expected)


if __name__ == "__main__":
    unittest.main()
