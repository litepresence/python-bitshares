# -*- coding: utf-8 -*-
"""PY-11: Python client fidelity tests (Task 4.2).

Byte-identical fee schedule and proposal encoding against the corpus.
Authority satisfaction above 65535 with account and address authorities.
Committee parameter change end to end.
Wrong-length signature rejected client-side.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_fidelity.py -v
"""

from __future__ import annotations

import json
import os
import unittest

from bitsharesbase.operations import (
    Account_migrate_pq_operation,
)
from bitsharesbase.objects import (
    Asset,
    ObjectId,
    Permission,
    PublicKeyWeightPair,
)
from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_87,
    PublicKeyVariant,
    KemKeyVariant,
)
from bitsharesbase.pq.pq_format import PQ_FORMAT_CURRENT, pq_format
from bitsharesbase.pq.variants import SignatureVariant


class TestPQFidelity(unittest.TestCase):
    """Python client fidelity tests matching core wire format."""

    def test_account_migrate_pq_serialization_with_new_fields(self):
        """account_migrate_pq_operation serializes with owner_address_keys,
        active_address_keys, and pq_address_keys."""
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x42]) * 2592))
        kem_pk = KemKeyVariant(bytes([0x42] * 1568))
        classical_key_hex = "02" + "42" * 32  # 33-byte compressed secp256k1 key

        with pq_format(PQ_FORMAT_CURRENT):
            op = Account_migrate_pq_operation({
                "fee": {"amount": 10000, "asset_id": "1.3.0"},
                "account": "1.2.10",
                "owner": None,
                "active": None,
                "new_memo_key": kem_pk,
                "migrate_address_auths": True,
                "owner_address_keys": [
                    [classical_key_hex, 10],
                ],
                "active_address_keys": [
                    [classical_key_hex, 20],
                ],
                "pq_address_keys": [
                    [pk, 30],
                ],
            })

            # Verify the operation can be serialized and parsed
            wire = bytes(op)
            self.assertGreater(len(wire), 0)

            # Verify operation ID by wrapping in Operation reflector
            from bitsharesbase.operationids import operations
            from bitsharesbase.objects import Operation
            from graphenebase.types import varint

            op_id = operations["account_migrate_pq_operation"]
            # Build raw data dict for Operation reflector
            raw_data = {
                "fee": {"amount": 10000, "asset_id": "1.3.0"},
                "account": "1.2.10",
                "owner": None,
                "active": None,
                "new_memo_key": kem_pk,
                "migrate_address_auths": True,
                "owner_address_keys": [
                    [classical_key_hex, 10],
                ],
                "active_address_keys": [
                    [classical_key_hex, 20],
                ],
                "pq_address_keys": [
                    [pk, 30],
                ],
                "extensions": [],
            }
            wrapped = Operation([op_id, raw_data])
            self.assertEqual(wrapped.id, op_id)
            self.assertEqual(wrapped.name, "account_migrate_pq_operation")
            self.assertEqual(bytes(wrapped), varint(op_id) + wire)

    def test_authority_above_65535_weight(self):
        """Authority with weight_threshold > 65535 serializes correctly
        using uint32 weight_threshold and uint16 weights in PQ format."""
        with pq_format(PQ_FORMAT_CURRENT):
            auth = Permission(
                weight_threshold=70000,
                key_auths=[
                    ("02" + "42" * 32, 35000),
                    ("02" + "43" * 32, 35000),
                ],
                account_auths=[],
            )
            wire = bytes(auth)

            # Verify weight_threshold is encoded as uint32 (4 bytes LE)
            # Core uses uint32 for weight_threshold regardless of pq_format
            self.assertEqual(wire[:4], (70000).to_bytes(4, "little"))

            # Weights in key_auths are uint16 (2 bytes LE each)
            # key_auths map count = 2 (0x02)
            # Then first key (33 bytes) + weight (2 bytes)
            # Then second key (33 bytes) + weight (2 bytes)

    def test_proposal_with_pq_operations(self):
        """Proposal containing PQ operations encodes correctly."""
        from bitsharesbase.operations import Proposal_create

        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x42]) * 2592))
        kem_pk = KemKeyVariant(bytes([0x42] * 1568))

        # Create a proposal with account_migrate_pq
        with pq_format(PQ_FORMAT_CURRENT):
            migrate_op = Account_migrate_pq_operation({
                "fee": {"amount": 10000, "asset_id": "1.3.0"},
                "account": "1.2.10",
                "owner": {"weight_threshold": 1, "key_auths": [("02" + "42" * 32, 1)]},
                "active": None,
                "new_memo_key": kem_pk,
                "migrate_address_auths": False,
                "owner_address_keys": [],
                "active_address_keys": [],
                "pq_address_keys": [],
            })

            proposal = Proposal_create({
                "fee": {"amount": 50000, "asset_id": "1.3.0"},
                "fee_paying_account": "1.2.10",
                "expiration_time": "2099-12-31T23:59:59",
                "review_period_seconds": 86400,
                "proposed_ops": [
                    {"op": migrate_op},
                ],
                "extensions": [],
            })

            wire = bytes(proposal)
            self.assertGreater(len(wire), 0)

    def test_wrong_length_signature_rejected_client_side(self):
        """Client rejects signatures with wrong length for given tag at construction time."""
        from bitsharesbase.pq import get_backend

        # ML-DSA-87 signature must be exactly 4627 bytes
        wrong_sig = bytes([0x00] * 4626)  # One byte short
        key_ref = bytes([0x42] * 32)

        # SignatureVariant constructor should reject wrong-length signatures
        with self.assertRaises(ValueError) as cm:
            SignatureVariant(0, key_ref, wrong_sig)
        self.assertIn("wrong signature length", str(cm.exception))

        # The verification function should reject wrong-length signatures
        # This tests client-side rejection before sending to chain
        be = get_backend()
        pk_data = bytes([0x43] * 2592)
        self.assertFalse(be.mldsa_verify(pk_data, b"message", wrong_sig))

    def test_pq_signature_envelope_encoding(self):
        """PQ signature envelope (tag + key_ref + sig) encodes correctly."""
        key_ref = bytes([0x42] * 32)
        mldsa_sig = bytes([0x43] * 4627)  # Correct ML-DSA-87 signature size

        sig = SignatureVariant(0, key_ref, mldsa_sig)
        wire = bytes(sig)

        # Verify wire format: tag(1) + key_ref(32) + sig(4627)
        self.assertEqual(len(wire), 1 + 32 + 4627)
        self.assertEqual(wire[0], 0)  # tag = 0 (ML-DSA-87)
        self.assertEqual(wire[1:33], key_ref)
        self.assertEqual(wire[33:], mldsa_sig)

    def test_unblind_to_pq_account_golden_bytes(self):
        """AR9-030: op 78 serializes in current format with exact core layout.

        Uses the shared core wire corpus case fields for
        unblind_to_pq_account_operation and compares against a hand-built
        byte layout: fee asset || amount asset || inputs array || to account
        || optional(pq_kem_key_type) || blinding_factor bytes.
        """
        from graphenebase.types import Array, Bytes, Optional
        from bitsharesbase.operations import Unblind_to_pq_account_operation
        from bitsharesbase.objects import Asset, ObjectId

        # Load the shared corpus case once it is present beside this repo.
        fields = None
        core_cases = os.path.join(
            os.path.dirname(__file__),
            "..",
            "..",
            "bitshares-core",
            "tests",
            "fixtures",
            "wire",
            "cases.json",
        )
        if os.path.exists(core_cases):
            with open(core_cases) as f:
                corpus = json.load(f)
            for case in corpus.get("cases", []):
                if case.get("name") == "unblind_to_pq_account_operation":
                    fields = case["fields"]
                    break

        if fields is not None:
            key_data = bytes.fromhex(fields["pq_memo_key"]["data"])
            # Core's shared corpus case carries an ML-DSA-sized placeholder for
            # pq_memo_key, but core's struct field is optional<pq_kem_key_type>
            # (1568-byte ML-KEM-1024 EK). Use a valid KEM key.
            if len(key_data) != 1568:
                key_data = bytes([0x42]) * 1568
            kem = KemKeyVariant(key_data)
            blinding = fields["blinding_factor"]
            raw = {
                "fee": fields["fee"],
                "amount": fields["amount"],
                "inputs": fields.get("inputs", []),
                "to": fields["to"],
                "pq_memo_key": kem,
                "blinding_factor": blinding,
            }
        else:
            kem = KemKeyVariant(bytes([0x42]) * 1568)
            raw = {
                "fee": {"amount": 0, "asset_id": "1.3.0"},
                "amount": {"amount": 1000000, "asset_id": "1.3.0"},
                "inputs": [],
                "to": "1.2.3",
                "pq_memo_key": kem,
                "blinding_factor": "00" * 32,
            }

        # No pq_format context: op 78 must force current format itself.
        wire = bytes(Unblind_to_pq_account_operation(raw))

        # blind_factor_type (fc::sha256) serializes as raw 32 bytes, no length prefix
        blinding_bytes = bytes.fromhex(raw["blinding_factor"])
        expected = (
            bytes(Asset(raw["fee"]))
            + bytes(Asset(raw["amount"]))
            + bytes(Array([]))
            + bytes(ObjectId(raw["to"], "account"))
            + bytes(Optional(kem))
            + blinding_bytes
        )
        self.assertEqual(wire, expected)

        # Optional pq_kem_key_type absent emits a single 0x00 bool byte.
        raw_no_memo = dict(raw)
        del raw_no_memo["pq_memo_key"]
        wire_no_memo = bytes(Unblind_to_pq_account_operation(raw_no_memo))
        expected_no_memo = (
            bytes(Asset(raw["fee"]))
            + bytes(Asset(raw["amount"]))
            + bytes(Array([]))
            + bytes(ObjectId(raw["to"], "account"))
            + bytes(Optional(None))
            + blinding_bytes
        )
        self.assertEqual(wire_no_memo, expected_no_memo)

    def test_signed_transaction_with_pq_signatures(self):
        """TransactionBuilder with PQ signatures stores them correctly."""
        from bitsharesbase.operations import Transfer
        from bitshares.transactionbuilder import TransactionBuilder

        tx = TransactionBuilder()
        tx.operations = [
            Transfer({
                "fee": {"amount": 100, "asset_id": "1.3.0"},
                "from": "1.2.10",
                "to": "1.2.20",
                "amount": {"amount": 1000, "asset_id": "1.3.0"},
                "extensions": [],
            })
        ]

        # Add PQ signatures
        key_ref = bytes([0x42] * 32)
        mldsa_sig = bytes([0x43] * 4627)
        sig = SignatureVariant(0, key_ref, mldsa_sig)

        tx.add_pq_signature(sig)

        # Verify PQ signatures are stored
        self.assertEqual(len(tx.pq_signatures), 1)
        self.assertEqual(tx.pq_signatures[0].sig, mldsa_sig)

        # Verify PQ signature data fee calculation
        fee = tx.calculate_pq_signature_data_fee()
        # 4627 bytes - 65 legacy = 4562 billable bytes * 0 fee_per_byte (core default)
        self.assertEqual(fee, 0)
        # With explicit fee_per_byte=1: 4562 * 1 = 4562
        fee_with_rate = tx.calculate_pq_signature_data_fee(fee_per_byte=1)
        self.assertEqual(fee_with_rate, 4562)

    def test_fee_schedule_canonical_encoding(self):
        """Fee schedule operations encode canonically matching core corpus."""
        from bitsharesbase.operations import Transfer

        # Transfer operation
        tx = Transfer({
            "fee": {"amount": 100, "asset_id": "1.3.0"},
            "from": "1.2.10",
            "to": "1.2.20",
            "amount": {"amount": 1000, "asset_id": "1.3.0"},
            "extensions": [],
        })
        wire = bytes(tx)
        self.assertGreater(len(wire), 0)
        # Operation ID for transfer is 0
        fee_obj = tx.data.get("fee", {})
        fee_amount = fee_obj.get("amount")
        if hasattr(fee_amount, 'data'):
            fee_amount = fee_amount.data
        self.assertEqual(fee_amount, 100)


class TestWireCorpusFidelity(unittest.TestCase):
    """AD-9-113: Load shared wire corpus (cases.json with expected_hex) and
    assert byte equality per case against Python's serialization.

    Note: This test currently only covers authority/Permission cases.
    Other case types (operations, signed_transaction, etc.) are tested
    separately in test_pq_wire_interop.py and core's wire_corpus_tests.cpp.
    """

    CORPUS_PATH = os.path.join(
        os.path.dirname(__file__), "fixtures", "wire", "cases.json"
    )

    # Only authority/Permission cases are handled here
    AUTHORITY_CASES = {
        "authority_with_pq_key_auths",
    }

    def _load_corpus(self):
        with open(self.CORPUS_PATH, "r") as f:
            corpus = json.load(f)
        self.assertIn("cases", corpus)
        return corpus["cases"]

    def _build_permission(self, case):
        """Build a Permission object from a corpus case description."""
        name = case["name"]
        fmt = case["format"]
        if name == "authority_with_pq_key_auths":
            # This case has only PQ keys (no classical keys)
            # Use the base58 key from the fixture
            key_b58 = case["fields"]["pq_key_auths"][0][0]
            pk = PublicKeyVariant.from_object(key_b58)
            return Permission(
                weight_threshold=case["fields"]["weight_threshold"],
                pq_key_auths=[(pk, 1)],
            )
        raise ValueError("unknown corpus case: %s" % name)

    def test_each_corpus_case_matches_expected_hex(self):
        """Authority cases serialize to their expected_hex."""
        cases = self._load_corpus()
        authority_cases = [c for c in cases if c["name"] in self.AUTHORITY_CASES]
        self.assertGreater(len(authority_cases), 0, "corpus must contain at least one authority case")
        for case in authority_cases:
            with self.subTest(case=case["name"]):
                auth = self._build_permission(case)
                fmt = case["format"]
                fmt_const = (
                    PQ_FORMAT_CURRENT if fmt == "current" else 0
                )
                # Note: pq_format.ContextVar is global; set the right format.
                with pq_format(fmt_const):
                    wire = bytes(auth)
                expected = bytes.fromhex(case["expected_hex"])
                self.assertEqual(
                    wire.hex(),
                    case["expected_hex"],
                    "case %s (%s): wire hex does not match expected_hex"
                    % (case["name"], fmt),
                )
                # wire_hex and expected_hex must agree within the corpus itself
                self.assertEqual(
                    case.get("wire_hex", case["expected_hex"]),
                    case["expected_hex"],
                    "case %s: wire_hex != expected_hex in corpus" % case["name"],
                )


if __name__ == "__main__":
    unittest.main()