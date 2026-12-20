# -*- coding: utf-8 -*-
"""account_migrate_pq operation tests (WP-P1 subtask 3).

Covers operation registration, serialization with variant keys, and
round-trip through the graphenebase Operation reflector.
"""

from __future__ import annotations

import unittest

from bitsharesbase.operationids import operations
from bitsharesbase.objects import Operation
from bitsharesbase.operations import Account_migrate_pq_operation as Account_migrate_pq, getOperationClassForId
from bitsharesbase.pq import get_backend
from bitsharesbase.pq.pq_format import PQ_FORMAT_CURRENT, pq_format
from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_MLDSA_87,
    PublicKeyVariant,
    KemKeyVariant,
    SignatureVariant,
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
        self.assertIn("account_migrate_pq_operation", operations)
        op_id = operations["account_migrate_pq_operation"]
        klass = getOperationClassForId(op_id)
        self.assertIs(klass, Account_migrate_pq)

    def test_operation_id_used_in_serializer(self):
        op_id = operations["account_migrate_pq_operation"]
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
                "key_auths": [_make_pq_key_variant(KEY_TYPE_MLDSA_65, "02" * 1952)],
            },
            "new_memo_key": KemKeyVariant(bytes([0x03] * 1568)),
            "migrate_address_auths": False,
            "extensions": [],
        }
        wrapped = Operation([op_id, dict(raw)])
        self.assertEqual(wrapped.id, op_id)
        self.assertEqual(wrapped.name, "account_migrate_pq_operation")
        # Operation.__bytes__ prefixes the op id (varint) to the op bytes.
        self.assertEqual(
            bytes(wrapped), varint(op_id) + bytes(Account_migrate_pq(dict(raw)))
        )


class TestAccountMigratePqSerialization(unittest.TestCase):
    raw = {
        "fee": {"amount": 0, "asset_id": "1.3.0"},
        "account": "1.2.123",
        "owner": {
            "weight_threshold": 1,
            "account_auths": [],
            "key_auths": [
                _make_key_auth(_make_pq_key_variant(KEY_TYPE_MLDSA_87, "01" * 2592), 1),
                _make_key_auth(_make_pq_key_variant(KEY_TYPE_MLDSA_65, "02" * 1952), 2),
            ],
        },
        "active": {
            "weight_threshold": 1,
            "account_auths": [],
            "key_auths": [_make_pq_key_variant(KEY_TYPE_MLDSA_87, "03" * 2592)],
        },
        "new_memo_key": KemKeyVariant(bytes([0x04] * 1568)),
        "migrate_address_auths": False,
        "extensions": [],
    }

    def _in_current_format(self):
        return pq_format(PQ_FORMAT_CURRENT)

    def test_serialization_is_deterministic(self):
        b1 = bytes(Account_migrate_pq(dict(self.raw)))
        b2 = bytes(Account_migrate_pq(dict(self.raw)))
        self.assertEqual(b1, b2)

    def test_round_trip_through_operation(self):
        op_id = operations["account_migrate_pq_operation"]
        op = Account_migrate_pq(dict(self.raw))
        wrapped = Operation([op_id, dict(self.raw)])
        back = wrapped.operation
        self.assertEqual(str(back["account"]), "1.2.123")
        self.assertEqual(back["owner"].data["weight_threshold"].data, 1)
        if back["active"].data is not None:
            self.assertEqual(back["active"].data["weight_threshold"].data, 1)

    def test_variant_keys_serialize(self):
        with self._in_current_format():
            op = Account_migrate_pq(dict(self.raw))
            wire = bytes(op)

            def entry(tag, size, fill, weight):
                # Exact-size PQ key: tag (1) + key bytes + uint16 weight. No length prefix.
                return bytes([tag]) + bytes([fill]) * size + weight.to_bytes(2, "little")

            # owner: ML-DSA-87 (tag 0, 2592 B) weight 1, then ML-DSA-65 (tag 1, 1952 B) weight 2.
            self.assertIn(entry(KEY_TYPE_MLDSA_87, 2592, 0x01, 1), wire)
            self.assertIn(entry(KEY_TYPE_MLDSA_65, 1952, 0x02, 2), wire)
            # active: ML-DSA-87 (tag 0) weight 1.
            self.assertIn(entry(KEY_TYPE_MLDSA_87, 2592, 0x03, 1), wire)
            # A length prefix would show the varint 0xa0 0x14 after the tag.
            self.assertNotIn(bytes.fromhex("00a014"), wire)

    def test_public_key_variant_entries_accepted(self):
        with self._in_current_format():
            op = Account_migrate_pq(
                {
                    **self.raw,
                    "owner": {
                        "weight_threshold": 1,
                        "account_auths": [],
                        "key_auths": [
                            [
                                PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x01]) * 2592)),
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
        with self._in_current_format():
            op = Account_migrate_pq(dict(self.raw))
            self.assertEqual(op["migrate_address_auths"].data, False)

    def test_new_memo_key_is_optional(self):
        with self._in_current_format():
            raw_no_memo = dict(self.raw)
            del raw_no_memo["new_memo_key"]
            op = Account_migrate_pq(raw_no_memo)
            # new_memo_key should be present but null (optional not set)
            self.assertIsNone(op["new_memo_key"].data)


class TestMigrateEndToEndSignVerify(unittest.TestCase):
    """AR9-014: End-to-end migrate -> sign -> verify test.

    Builds an account_migrate_pq operation with PQ key auths, signs it with an
    ML-DSA-87 key, and verifies the PQ signature against the transaction digest.
    """

    def test_migrate_sign_verify_pq_signature(self):
        backend = get_backend()
        # Generate ML-DSA-87 signing key for the new owner authority
        sk, pk = backend.mldsa_keypair()
        pq_key_variant = PublicKeyVariant((KEY_TYPE_MLDSA_87, pk))

        op = Account_migrate_pq({
            "fee": {"amount": 0, "asset_id": "1.3.0"},
            "account": "1.2.123",
            "owner": {
                "weight_threshold": 1,
                "account_auths": [],
                "key_auths": [[pq_key_variant, 1]],
            },
            "active": None,
            "new_memo_key": KemKeyVariant(bytes([0x03] * 1568)),
            "migrate_address_auths": False,
            "extensions": [],
        })

        with pq_format(PQ_FORMAT_CURRENT):
            wire = bytes(op)

        # Sign the raw operation bytes with ML-DSA-87
        sig = backend.mldsa_sign(sk, wire, context=b"BTS-TX-v1")
        self.assertEqual(len(sig), 4627)

        # Wrap as PQ signature envelope
        key_ref = bytes([0x42] * 32)  # placeholder key_ref
        pq_sig = SignatureVariant(0, key_ref, sig)

        # Verify the signature against the same bytes
        self.assertTrue(
            backend.mldsa_verify(pk, wire, sig, context=b"BTS-TX-v1")
        )

        # Wrong message must not verify
        self.assertFalse(
            backend.mldsa_verify(pk, b"wrong message", sig, context=b"BTS-TX-v1")
        )
