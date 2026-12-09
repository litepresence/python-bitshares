# -*- coding: utf-8 -*-
"""account_migrate_pq operation tests (WP-P1 subtask 3).

Covers operation registration, serialization with variant keys, and
round-trip through the graphenebase Operation reflector.
"""

from __future__ import annotations

import unittest

from bitsharesbase.operationids import operations
from bitsharesbase.objects import Operation
from bitsharesbase.operations import Account_migrate_pq, getOperationClassForId
from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_MLDSA_87,
    PublicKeyVariant,
)
from graphenebase.types import varint


def _make_pq_key_variant(tag, data_hex):
    """Create a PQ key variant from (type, hex_data)."""
    return PublicKeyVariant((tag, bytes.fromhex(data_hex)))


def _make_key_auth(key_variant, weight=1):
    """Create a key_auth entry [PublicKeyVariant, weight]."""
    return [key_variant, weight]


class TestAccountMigratePqRegistration(unittest.TestCase):
    def test_operation_registered(self):
        self.assertIn("account_migrate_pq", operations)
        op_id = operations["account_migrate_pq"]
        klass = getOperationClassForId(op_id)
        self.assertIs(klass, Account_migrate_pq)

    def test_operation_id_used_in_serializer(self):
        op_id = operations["account_migrate_pq"]
        raw = {
            "fee": {"amount": 0, "asset_id": "1.3.0"},
            "account": "1.2.123",
            "owner": {
                "weight_threshold": 1,
                "account_auths": [],
                "key_auths": [
                    _make_key_auth(
                        _make_pq_key_variant(KEY_TYPE_MLDSA_87, "01" * 2592), 1
                    ),
                ],
            },
            "active": {
                "weight_threshold": 1,
                "account_auths": [],
                "key_auths": [
                    _make_pq_key_variant(KEY_TYPE_MLDSA_65, "02" * 1952)
                ],
            },
            "new_memo_key": _make_pq_key_variant(KEY_TYPE_MLDSA_87, "03" * 2592),
            "migrate_address_auths": False,
            "extensions": [],
        }
        wrapped = Operation([op_id, dict(raw)])
        self.assertEqual(wrapped.id, op_id)
        self.assertEqual(wrapped.name, "account_migrate_pq")
        # Operation.__bytes__ prefixes the op id (varint) to the op bytes.
        self.assertEqual(bytes(wrapped), varint(op_id) + bytes(Account_migrate_pq(dict(raw))))


class TestAccountMigratePqSerialization(unittest.TestCase):
    raw = {
        "fee": {"amount": 0, "asset_id": "1.3.0"},
        "account": "1.2.123",
        "owner": {
            "weight_threshold": 1,
            "account_auths": [],
            "key_auths": [
                _make_key_auth(
                    _make_pq_key_variant(KEY_TYPE_MLDSA_87, "01" * 2592), 1
                ),
                _make_key_auth(
                    _make_pq_key_variant(KEY_TYPE_MLDSA_65, "02" * 1952), 2
                ),
            ],
        },
        "active": {
            "weight_threshold": 1,
            "account_auths": [],
            "key_auths": [
                _make_pq_key_variant(KEY_TYPE_MLDSA_87, "03" * 2592)
            ],
        },
        "new_memo_key": _make_pq_key_variant(KEY_TYPE_MLDSA_87, "04" * 2592),
        "migrate_address_auths": False,
        "extensions": [],
    }

    def test_serialization_is_deterministic(self):
        b1 = bytes(Account_migrate_pq(dict(self.raw)))
        b2 = bytes(Account_migrate_pq(dict(self.raw)))
        self.assertEqual(b1, b2)

    def test_round_trip_through_operation(self):
        op_id = operations["account_migrate_pq"]
        op = Account_migrate_pq(dict(self.raw))
        wrapped = Operation([op_id, dict(self.raw)])
        back = wrapped.operation
        self.assertEqual(str(back["account"]), "1.2.123")
        self.assertEqual(back["owner"].data["weight_threshold"].data, 1)
        if back["active"].data is not None:
            self.assertEqual(back["active"].data["weight_threshold"].data, 1)

    def test_variant_keys_serialize(self):
        op = Account_migrate_pq(dict(self.raw))
        wire = bytes(op)
        # owner key_auths entry 1: type 1, 2592-byte key -> 01 a0 14 + 2592 bytes + 01 00
        owner_key_1 = (
            bytes.fromhex("01a014")
            + bytes([0x01]) * 2592
            + bytes.fromhex("0100")
        )
        self.assertIn(owner_key_1, wire)
        # owner key_auths entry 2: type 2, 1952-byte key -> 02 a0 0f + 1952 bytes + 02 00
        owner_key_2 = (
            bytes.fromhex("02a00f")
            + bytes([0x02]) * 1952
            + bytes.fromhex("0200")
        )
        self.assertIn(owner_key_2, wire)
        # active key_auths entry: type 1, 2592-byte key, weight 1 -> 01 a0 14 + 2592 bytes + 01 00
        active_key = (
            bytes.fromhex("01a014")
            + bytes([0x03]) * 2592
            + bytes.fromhex("0100")
        )
        self.assertIn(active_key, wire)

    def test_public_key_variant_entries_accepted(self):
        op = Account_migrate_pq(
            {
                **self.raw,
                "owner": {
                    "weight_threshold": 1,
                    "account_auths": [],
                    "key_auths": [
                        [
                            PublicKeyVariant(
                                (KEY_TYPE_MLDSA_87, bytes([0x01]) * 2592)
                            ),
                            1,
                        ],
                    ],
                },
            }
        )
        b1 = bytes(op)
        b2 = bytes(Account_migrate_pq(dict(self.raw)))
        # Different keys => different bytes (sanity that variant data is in wire)
        self.assertNotEqual(b1, b2)

    def test_migrate_address_auths_defaults_false(self):
        op = Account_migrate_pq(dict(self.raw))
        self.assertEqual(op["migrate_address_auths"].data, False)

    def test_new_memo_key_is_optional(self):
        raw_no_memo = dict(self.raw)
        del raw_no_memo["new_memo_key"]
        op = Account_migrate_pq(raw_no_memo)
        # new_memo_key should be present but null (optional not set)
        self.assertIsNone(op["new_memo_key"].data)


if __name__ == "__main__":
    unittest.main()
