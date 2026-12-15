# -*- coding: utf-8 -*-
"""TransactionBuilder PQ path tests (WP-P1 subtask 2).

Self-contained: no live node required. Covers add_pq_signature,
add_account_migrate_pq_operation, and PQ signer recording.
"""

from __future__ import annotations

import unittest

from bitshares.transactionbuilder import TransactionBuilder
from bitsharesbase.operationids import operations
from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_MLDSA_87,
    PublicKeyVariant,
    SignatureVariant,
)


class FakeBlockchain:
    """Minimal in-memory blockchain instance for offline builder tests."""

    prefix = "BTS"
    expiration = 30


class TestTransactionBuilderPQ(unittest.TestCase):
    def _builder(self):
        return TransactionBuilder(blockchain_instance=FakeBlockchain())

    def test_add_pq_signature_stores_variant(self):
        tb = self._builder()
        sig = SignatureVariant(
            KEY_TYPE_MLDSA_87, bytes([0x01]) * 32, bytes([0x05]) * 4627
        )
        tb.add_pq_signature(sig)
        self.assertEqual(len(tb.pq_signatures), 1)
        self.assertEqual(tb.pq_signatures[0].type, KEY_TYPE_MLDSA_87)
        self.assertEqual(tb.pq_signatures[0].key_ref, bytes([0x01]) * 32)
        self.assertEqual(tb.pq_signatures[0].sig, bytes([0x05]) * 4627)

    def test_add_pq_signature_rejects_non_variant(self):
        tb = self._builder()
        with self.assertRaises(TypeError):
            tb.add_pq_signature(
                {"type": 1, "key_ref": b"\x00" * 32, "sig": b"\x00" * 5}
            )

    def test_add_pq_signature_rejects_after_signed(self):
        tb = self._builder()
        tb.signed = True
        sig = SignatureVariant(
            KEY_TYPE_MLDSA_87, bytes([0x01]) * 32, bytes([0x05]) * 4627
        )
        with self.assertRaises(RuntimeError):
            tb.add_pq_signature(sig)

    def test_add_signer_records_pq_variant(self):
        tb = self._builder()
        tb.add_signer(PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x09]) * 2592)))
        self.assertEqual(len(tb.pq_signers), 1)
        self.assertEqual(tb.pq_signers[0].type, KEY_TYPE_MLDSA_87)

    def test_add_account_migrate_pq_operation(self):
        tb = self._builder()
        tb.add_account_migrate_pq_operation(
            "1.2.123",
            {
                "owner": {
                    "weight_threshold": 1,
                    "account_auths": [],
                    "key_auths": [
                        [PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x01]) * 2592)), 1]
                    ],
                },
                "active": {
                    "weight_threshold": 1,
                    "account_auths": [],
                    "key_auths": [
                        [PublicKeyVariant((KEY_TYPE_MLDSA_65, bytes([0x02]) * 1952)), 1]
                    ],
                },
                "new_memo_key": PublicKeyVariant(
                    (KEY_TYPE_MLDSA_87, bytes([0x03]) * 2592)
                ),
                "migrate_address_auths": False,
            },
        )
        self.assertEqual(len(tb.ops), 1)
        op = tb.ops[0]
        self.assertEqual(op.__class__.__name__, "Account_migrate_pq_operation")
        self.assertEqual(operations[op.__class__.__name__.lower()], 79)
        self.assertEqual(str(op["account"]), "1.2.123")

    def test_clear_resets_pq_state(self):
        tb = self._builder()
        tb.add_pq_signature(
            SignatureVariant(
                KEY_TYPE_MLDSA_87, bytes([0x05]) * 32, bytes([0x05]) * 4627
            )
        )
        tb.add_signer(PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x09]) * 2592)))
        tb.clear()
        self.assertEqual(tb.pq_signatures, [])
        self.assertEqual(tb.pq_signers, [])
        self.assertFalse(tb.signed)


if __name__ == "__main__":
    unittest.main()
