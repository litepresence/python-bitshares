#!/usr/bin/env python3
"""Tests for key_memo_data op fields (WP-F2, FS-1B)."""

import unittest

from bitsharesbase.operations import (
    Key_transfer_operation,
    Key_account_create_operation,
)
from bitsharesbase.pq.key_memo_data import KeyMemoData
from bitsharesbase.pq.variants import KemKeyVariant, PublicKeyVariant
from bitsharesbase.pq.memo import (
    MLKEM_1024_EK_LEN,
    MLKEM_1024_CT_LEN,
    AES_GCM_NONCE_LEN,
)


def _make_key_memo():
    return KeyMemoData(
        version=1,
        recipient_kem=KemKeyVariant(bytes([0x42]) * MLKEM_1024_EK_LEN),
        sender_ek=bytes([0x43]) * MLKEM_1024_EK_LEN,
        kem_ct=bytes([0x44]) * MLKEM_1024_CT_LEN,
        nonce=bytes([0x45]) * AES_GCM_NONCE_LEN,
        aead_ct=bytes([0x46, 0x47, 0x48]),
    )


class TestKeyMemoOpsWire(unittest.TestCase):
    """key_memo/memo field wire format tests for ops."""

    def test_key_transfer_with_key_memo(self):
        km = _make_key_memo()
        op = Key_transfer_operation({
            "fee": {"amount": 100000, "asset_id": "1.3.0"},
            "from": "1.2.1",
            "to_key_hash": bytes([0x42] * 20).hex(),
            "amount": {"amount": 5000, "asset_id": "1.3.0"},
            "key_memo": km,
            "extensions": [],
        })
        raw = bytes(op)
        self.assertTrue(len(raw) > 0)

    def test_key_transfer_without_key_memo(self):
        op = Key_transfer_operation({
            "fee": {"amount": 100000, "asset_id": "1.3.0"},
            "from": "1.2.1",
            "to_key_hash": bytes([0x42] * 20).hex(),
            "amount": {"amount": 5000, "asset_id": "1.3.0"},
            "extensions": [],
        })
        raw = bytes(op)
        self.assertTrue(len(raw) > 0)

    def test_key_account_create_with_memo(self):
        from bitsharesbase.objects import Memo
        memo = Memo(
            sender_ek=bytes([0x43]) * MLKEM_1024_EK_LEN,
            kem_ct=bytes([0x44]) * MLKEM_1024_CT_LEN,
            nonce=bytes([0x45]) * AES_GCM_NONCE_LEN,
            aead_ct=bytes([0x46, 0x47, 0x48]),
        )
        op = Key_account_create_operation({
            "fee": {"amount": 5000000, "asset_id": "1.3.0"},
            "name": "test-account",
            "key": (0, bytes([0x42]) * 2592),
            "memo": memo,
            "extensions": [],
        })
        raw = bytes(op)
        self.assertTrue(len(raw) > 0)


if __name__ == "__main__":
    unittest.main()
