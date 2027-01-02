# -*- coding: utf-8 -*-
"""WP-R2 (F-02, F-18): Python sidepath op builder + signing tests."""
from __future__ import annotations

import hashlib
import unittest

from bitsharesbase.operations import (
    Key_to_key_transfer_operation,
    Key_to_blind_transfer_operation,
    Blind_to_key_transfer_operation,
    Key_to_account_transfer_operation,
)
from bitsharesbase.pq.variants import PublicKeyVariant
from bitshares.transactionbuilder import (
    _pack_sidechain_message,
)


def make_pk(tag=0, data=b"\x11" * 2592):
    return PublicKeyVariant((tag, data))


class SidepathBuilderTest(unittest.TestCase):
    def test_add_key_to_key_transfer_fields(self):
        # Simulate what add_key_to_key_transfer_operation builds
        pk = make_pk()
        from_hash = (
            hashlib.sha384(b"\x00" + bytes(pk.data))
            .digest()[:20]
            .hex()
        )
        op = Key_to_key_transfer_operation(
            {
                "fee": {"amount": 0, "asset_id": "1.3.0"},
                "from": from_hash,
                "from_key": pk,
                "to": "00" * 20,
                "amount": 1000,
                "from_nonce": 1,
                "signature": b"",
            }
        )
        self.assertEqual(
            op["from"].data,
            hashlib.sha384(b"\x00" + bytes(pk.data)).digest()[:20].hex(),
        )
        self.assertEqual(op["from_key"], pk)
        self.assertEqual(op["to"].data, "00" * 20)
        self.assertEqual(op["amount"].data, 1000)
        self.assertEqual(op["from_nonce"].data, 1)
        self.assertEqual(op["signature"].data, b"")

    def test_add_key_to_blind_transfer_fields(self):
        pk = make_pk()
        from_hash = (
            hashlib.sha384(b"\x00" + bytes(pk.data))
            .digest()[:20]
            .hex()
        )
        op = Key_to_blind_transfer_operation(
            {
                "fee": {"amount": 0, "asset_id": "1.3.0"},
                "from": from_hash,
                "from_key": pk,
                "amount": {"amount": 1000, "asset_id": "1.3.0"},
                "blinding_factor": "22" * 32,
                "outputs": [],
                "from_nonce": 2,
                "signature": b"",
            }
        )
        self.assertEqual(
            op["from"].data,
            hashlib.sha384(b"\x00" + bytes(pk.data)).digest()[:20].hex(),
        )
        self.assertEqual(op["amount"]["amount"].data, 1000)
        self.assertEqual(int(str(op["amount"]["asset_id"].instance)), 0)
        self.assertEqual(op["blinding_factor"].data, "22" * 32)
        self.assertEqual(op["outputs"].data, [])
        self.assertEqual(op["from_nonce"].data, 2)
        self.assertEqual(op["signature"].data, b"")

    def test_add_blind_to_key_transfer_no_signature(self):
        pk = make_pk()
        op = Blind_to_key_transfer_operation(
            {
                "fee": {"amount": 0, "asset_id": "1.3.0"},
                "inputs": [],
                "to_key": pk,
                "to": "44" * 20,
                "amount": 1000,
                "excess": "55" * 32,
                "to_nonce": 3,
            }
        )
        # Op 93 has NO signature field
        self.assertNotIn("signature", op)
        self.assertEqual(op["to"].data, "44" * 20)
        self.assertEqual(op["excess"].data, "55" * 32)
        self.assertEqual(op["to_nonce"].data, 3)

    def test_add_key_to_account_transfer_fields(self):
        pk = make_pk()
        from_hash = (
            hashlib.sha384(b"\x00" + bytes(pk.data))
            .digest()[:20]
            .hex()
        )
        op = Key_to_account_transfer_operation(
            {
                "fee": {"amount": 0, "asset_id": "1.3.0"},
                "from": from_hash,
                "from_key": pk,
                "to": "1.2.99",
                "amount": 5000,
                "from_nonce": 4,
                "signature": b"",
            }
        )
        self.assertEqual(
            op["from"].data,
            hashlib.sha384(b"\x00" + bytes(pk.data)).digest()[:20].hex(),
        )
        self.assertEqual(int(str(op["to"].instance)), 99)
        self.assertEqual(op["amount"].data, 5000)
        self.assertEqual(op["from_nonce"].data, 4)
        self.assertEqual(op["signature"].data, b"")


class SidechainMessageTest(unittest.TestCase):
    def test_pack_op91_canonical(self):
        op = Key_to_key_transfer_operation(
            {
                "fee": {"amount": 100, "asset_id": "1.3.0"},
                "from": "00" * 20,
                "from_key": make_pk(),
                "to": "11" * 20,
                "amount": 1000,
                "from_nonce": 7,
                "signature": "",
            }
        )
        msg = _pack_sidechain_message(91, op)
        self.assertTrue(msg.startswith(b"\x12BTS-PQ-K2K/v1"))
        self.assertEqual(len(msg), 1 + 13 + 20 + 20 + 8 + 1 + 8 + 8)

    def test_pack_op92_canonical(self):
        op = Key_to_blind_transfer_operation(
            {
                "fee": {"amount": 100, "asset_id": "1.3.0"},
                "from": "00" * 20,
                "from_key": make_pk(),
                "amount": {"amount": 1000, "asset_id": "1.3.0"},
                "blinding_factor": "22" * 32,
                "outputs": [],
                "from_nonce": 8,
                "signature": "",
            }
        )
        msg = _pack_sidechain_message(92, op)
        self.assertTrue(msg.startswith(b"\x12BTS-PQ-K2B/v1"))

    def test_pack_op94_canonical(self):
        op = Key_to_account_transfer_operation(
            {
                "fee": {"amount": 100, "asset_id": "1.3.0"},
                "from": "00" * 20,
                "from_key": make_pk(),
                "to": "1.2.99",
                "amount": 5000,
                "from_nonce": 9,
                "signature": "",
            }
        )
        msg = _pack_sidechain_message(94, op)
        self.assertTrue(msg.startswith(b"\x12BTS-PQ-K2A/v1"))


if __name__ == "__main__":
    unittest.main()
