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
            "new_owner_threshold": 1,
            "new_owner_keys": [[(KEY_TYPE_MLDSA_87, "01" * 2592), 1]],
            "new_active_threshold": 1,
            "new_active_keys": [[(KEY_TYPE_MLDSA_65, "02" * 1952), 1]],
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
        "new_owner_threshold": 1,
        "new_owner_keys": [
            [(KEY_TYPE_MLDSA_87, "01" * 2592), 1],
            [(KEY_TYPE_MLDSA_65, "02" * 1952), 2],
        ],
        "new_active_threshold": 1,
        "new_active_keys": [[(KEY_TYPE_MLDSA_87, "03" * 2592), 3]],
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
        self.assertEqual(back["new_owner_threshold"].data, 1)
        self.assertEqual(back["new_active_threshold"].data, 1)

    def test_variant_keys_serialize_in_map(self):
        op = Account_migrate_pq(dict(self.raw))
        wire = bytes(op)
        # fee: Asset(8 bytes) + account ObjectId instance (1 byte varint)
        # then thresholds and the two key maps. Each map entry:
        # [varint type][varint len][data][uint16 weight].
        # owner entry 1: type 1, 2592-byte key -> 01 a014 + 2592 bytes + 0100
        owner_key_1 = bytes.fromhex("01a014") + bytes([0x01]) * 2592 + bytes.fromhex("0100")
        self.assertIn(owner_key_1, wire)
        # owner entry 2: type 2, 1952-byte key -> 02 a00f + 1952 bytes + 0200
        owner_key_2 = bytes.fromhex("02a00f") + bytes([0x02]) * 1952 + bytes.fromhex("0200")
        self.assertIn(owner_key_2, wire)
        # active entry: type 1, 2592-byte key, weight 3 -> ... + 0300
        active_key = bytes.fromhex("01a014") + bytes([0x03]) * 2592 + bytes.fromhex("0300")
        self.assertIn(active_key, wire)

    def test_public_key_variant_entries_accepted(self):
        from bitsharesbase.pq.variants import PublicKeyVariant

        op = Account_migrate_pq(
            {
                **self.raw,
                "new_owner_keys": [
                    [PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x01]) * 2592)), 1]
                ],
                "new_active_keys": [
                    [PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x02]) * 2592)), 2]
                ],
            }
        )
        b1 = bytes(op)
        b2 = bytes(Account_migrate_pq(dict(self.raw)))
        # Different keys => different bytes (sanity that variant data is in wire)
        self.assertNotEqual(b1, b2)

    def test_default_weight_one(self):
        op = Account_migrate_pq(
            {
                **self.raw,
                "new_owner_keys": [[(KEY_TYPE_MLDSA_87, "01" * 2592)]],
                "new_active_keys": [[(KEY_TYPE_MLDSA_87, "01" * 2592)]],
            }
        )
        wire = bytes(op)
        # Each key entry ends with uint16 weight 1 = 0100 (little-endian)
        self.assertIn(bytes.fromhex("0100"), wire)


if __name__ == "__main__":
    unittest.main()
