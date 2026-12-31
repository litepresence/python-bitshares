# -*- coding: utf-8 -*-
"""PY-WIRE: Wire corpus interop tests against core's shared cases.json.

Reads the shared cases.json fixture (produced by the C++ serializer in core)
and verifies the Python serializer produces identical hex for each case.
"""

from __future__ import annotations

import json
import os
import unittest

from bitsharesbase.signedtransactions import Signed_Transaction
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

        from bitsharesbase.operations import Transfer
        with pq_format(PQ_FORMAT_LEGACY):
            result = Transfer(case["fields"])
        self.assertEqual(bytes(result).hex(), expected)

    def test_authority_with_pq_key_auths(self):
        case = self.cases[10]  # authority_with_pq_key_auths
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        from bitsharesbase.operations import Permission
        from bitsharesbase.pq.variants import PublicKeyVariant
        fields = case["fields"]
        pq_key_b58 = fields["pq_key_auths"][0][0]
        pk = PublicKeyVariant.from_object(pq_key_b58)
        with pq_format(PQ_FORMAT_CURRENT):
            result = Permission(
                weight_threshold=fields["weight_threshold"],
                account_auths=[],
                key_auths=[],
                address_auths=[],
                pq_key_auths=[[pk, fields["pq_key_auths"][0][1]]],
            )
            self.assertEqual(bytes(result).hex(), expected)

    def test_account_migrate_pq_operation(self):
        case = self.cases[8]  # account_migrate_pq_operation
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        from bitsharesbase.operations import Account_migrate_pq_operation
        with pq_format(PQ_FORMAT_CURRENT):
            result = Account_migrate_pq_operation(
                fee={"amount": 0, "asset_id": "1.3.0"},
                account="1.2.3",
                new_memo_key=[0, b"\x42" * 1568],
            )
        self.assertEqual(bytes(result).hex(), expected)

    def test_unblind_to_pq_account_operation(self):
        case = self.cases[9]  # unblind_to_pq_account_operation
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        from bitsharesbase.operations import Unblind_to_pq_account_operation
        fields = case["fields"].copy()
        # Convert pq_memo_key from {"tag": 0, "data": "hex"} to [0, bytes]
        pq_key = fields["pq_memo_key"]
        fields["pq_memo_key"] = [pq_key["tag"], bytes.fromhex(pq_key["data"])]
        # blinding_factor is already hex string in fixture
        with pq_format(PQ_FORMAT_CURRENT):
            result = Unblind_to_pq_account_operation(fields)
        self.assertEqual(bytes(result).hex(), expected)

    def test_transaction_with_pq_signatures(self):
        case = self.cases[11]  # transaction_with_pq_signatures
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        with pq_format(PQ_FORMAT_CURRENT):
            tx = Signed_Transaction(case["fields"])
            result = bytes(tx).hex()
        self.assertEqual(result, expected)

    def test_pq_public_key_mldsa87(self):
        case = self.cases[6]  # pq_public_key_mldsa87
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        from bitsharesbase.pq.variants import PublicKeyVariant
        with pq_format(PQ_FORMAT_CURRENT):
            result = PublicKeyVariant((0, b"\x42" * 2592))
        self.assertEqual(bytes(result).hex(), expected)

    def test_pq_signature_mldsa87(self):
        case = self.cases[7]  # pq_signature_mldsa87
        expected = case["expected_hex"]
        self._assert_not_all_zero(case, expected)

        from bitsharesbase.pq.variants import SignatureVariant
        with pq_format(PQ_FORMAT_CURRENT):
            result = SignatureVariant(
                type_id=0,
                key_ref=b"\x00" * 32,
                sig=b"\x42" * 4627,
            )
        self.assertEqual(bytes(result).hex(), expected)


if __name__ == "__main__":
    unittest.main()
