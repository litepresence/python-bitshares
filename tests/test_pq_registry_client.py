# -*- coding: utf-8 -*-
"""PQ registry client cross-interop tests (WP-P2).

Tests JS<->Python interop for the PQ key registry (BSIP-140). Golden vectors
mirror bitshares-js/test/chain/RegistryClient.js and are shared via WP-X3.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_registry_client.py -v
"""

from __future__ import annotations

import hashlib
import unittest

from graphenebase.types import varint
from bitsharesbase.pq.registry_client import (
    RegistryClient,
    RegistryClientError,
    compute_fingerprint,
    compute_key_id,
    decode_registry_entry,
    encode_registry_custom_op_data,
    encode_registry_entry,
    parse_registry_data,
)
from bitsharesbase.pq.variants import KemKeyVariant, PublicKeyVariant


class TestRegistryClientFingerprint(unittest.TestCase):
    """Fingerprint computation matches JS computeFingerprint."""

    def test_fingerprint_from_base58_string(self):
        # Core stores the full 96-hex SHA-384 fingerprint over the key bytes.
        test_key = bytes([0x42] * 1568)
        pk = PublicKeyVariant.from_kem_public_key(test_key)
        key_str = pk.to_kem_string()
        fp = compute_fingerprint(key_str)
        expected_fp = hashlib.sha384(test_key).hexdigest()
        self.assertEqual(fp, expected_fp)
        self.assertEqual(len(fp), 96)

    def test_fingerprint_from_public_key_variant(self):
        test_key = bytes([0x42] * 1568)
        pk = PublicKeyVariant.from_kem_public_key(test_key)
        key_str = pk.to_kem_string()
        fp1 = compute_fingerprint(key_str)
        fp2 = compute_fingerprint(pk)
        expected_fp = hashlib.sha384(test_key).hexdigest()
        self.assertEqual(fp1, fp2)
        self.assertEqual(fp1, expected_fp)

    def test_key_id_matches_core_kem_key_id(self):
        key_bytes = bytes([0x42] * 1568)
        key_str = KemKeyVariant(key_bytes).to_kem_string()
        expected = hashlib.sha384(b"\x00" + key_bytes).digest()[:32].hex()
        self.assertEqual(compute_key_id(key_str), expected)
        self.assertEqual(len(compute_key_id(key_str)), 64)


class TestPQLegDigest(unittest.TestCase):
    """PQ-leg digest construction matches C++ core (BSIP-147).

    C++ transaction::pq_leg_digest():
      SHA-256(varint(len(domain)) || domain || chain_id(32) || tx_digest(32))
    Per-key digest in check_authority():
      SHA-256(base_digest(32) || key_ref(32))
    """

    def test_base_digest_matches_cpp_construction(self):
        domain = b"BTS-PQ-HYBRID/v1"
        chain_id = bytes([0x01] * 32)
        tx_digest = bytes([0x02] * 32)

        # Manual computation of what C++ fc::raw::pack produces:
        #   pack(string) = varint(len) + raw bytes
        #   pack(sha256) = raw 32 bytes
        expected_packed = varint(len(domain)) + domain + chain_id + tx_digest
        expected_digest = hashlib.sha256(expected_packed).digest()

        from bitshares.transactionbuilder import _pq_leg_digest

        actual = _pq_leg_digest(chain_id, tx_digest)
        self.assertEqual(actual, expected_digest)
        self.assertEqual(len(actual), 32)

    def test_per_key_digest_matches_cpp_construction(self):
        base_digest = bytes([0x03] * 32)
        key_ref = bytes([0x04] * 32)

        expected = hashlib.sha256(base_digest + key_ref).digest()

        from bitshares.transactionbuilder import _pq_per_key_digest

        actual = _pq_per_key_digest(base_digest, key_ref)
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual), 32)


class TestRegistryEntryEncodeDecode(unittest.TestCase):
    """Registry entry JSON encode/decode round-trip matches JS SDK."""

    def test_encode_decode_round_trip(self):
        entry = {
            "account": "1.2.123",
            "pq_memo_key": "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",
            "fingerprint": "abcd1234",
            "witness_quorum": ["1.2.1", "1.2.2"],
        }
        encoded = encode_registry_entry(entry)
        self.assertIsInstance(encoded, bytes)
        decoded = decode_registry_entry(encoded)
        self.assertEqual(decoded["account"], entry["account"])
        self.assertEqual(decoded["pq_memo_key"], entry["pq_memo_key"])
        self.assertEqual(decoded["fingerprint"], entry["fingerprint"])
        self.assertEqual(decoded["witness_quorum"], entry["witness_quorum"])
        self.assertEqual(decoded["key_id"], compute_key_id(entry["pq_memo_key"]))

    def test_encode_missing_account(self):
        with self.assertRaises(RegistryClientError):
            encode_registry_entry({"pq_memo_key": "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"})

    def test_encode_missing_key(self):
        with self.assertRaises(RegistryClientError):
            encode_registry_entry({"account": "1.2.123"})

    def test_encode_wrong_prefix(self):
        with self.assertRaises(RegistryClientError):
            encode_registry_entry({"account": "1.2.123", "pq_memo_key": "BTSMLDabc"})

    def test_decode_invalid_json(self):
        with self.assertRaises(RegistryClientError):
            decode_registry_entry(b"not valid json")

    def test_decode_missing_fields(self):
        with self.assertRaises(RegistryClientError):
            decode_registry_entry(b'{"account": "1.2.123"}')

    def test_decode_string_input(self):
        entry = {"account": "1.2.123", "pq_memo_key": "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"}
        encoded = encode_registry_entry(entry)
        # Also works with string input
        decoded = decode_registry_entry(encoded.decode("utf-8"))
        self.assertEqual(decoded["account"], "1.2.123")


class TestRegistryCustomOpData(unittest.TestCase):
    """Custom operation data encoding matches JS SDK."""

    def test_encode_decode_round_trip(self):
        entry = {
            "account": "1.2.123",
            "pq_memo_key": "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",
            "fingerprint": "abcd1234",
        }
        op_data = encode_registry_custom_op_data("1.2.123", entry, 42)
        self.assertEqual(op_data["id"], 42)
        self.assertEqual(op_data["payer"], "1.2.123")
        self.assertEqual(op_data["required_auths"], ["1.2.123"])
        self.assertEqual(op_data["fee"], {"amount": 0, "asset_id": "1.3.0"})
        self.assertIsInstance(op_data["data"], bytearray)

        parsed = parse_registry_data(op_data["data"])
        self.assertEqual(parsed["account"], "1.2.123")
        self.assertEqual(parsed["pq_memo_key"], entry["pq_memo_key"])
        self.assertEqual(parsed["fingerprint"], "abcd1234")


class TestRegistryClientNoApi(unittest.TestCase):
    """RegistryClient without an API raises appropriately."""

    def test_no_lookup_method(self):
        client = RegistryClient(None)
        self.assertIsNone(client._api)
        self.assertEqual(client._lookup_method, "get_registry_entry")

    def test_no_op_id(self):
        client = RegistryClient(None)
        entry = {
            "account": "1.2.123",
            "pq_memo_key": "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",
        }
        with self.assertRaises(RegistryClientError):
            client.publish_entry("1.2.123", entry)


class TestRegistryCustodyBinding(unittest.TestCase):
    """AR9-017: bind registry entries to account + key_id."""

    def setUp(self):
        self.key_bytes = bytes([0x42] * 1568)
        self.key_str = KemKeyVariant(self.key_bytes).to_kem_string()
        self.entry = {"account": "1.2.123", "pq_memo_key": self.key_str}

    def test_encode_includes_key_id_and_rejects_mismatch(self):
        encoded = encode_registry_entry(self.entry)
        self.assertIn(b'"key_id"', encoded)
        bad = dict(self.entry, key_id="00" * 32)
        with self.assertRaises(RegistryClientError):
            encode_registry_entry(bad)

    def test_decode_rejects_key_id_mismatch(self):
        import json

        payload = json.dumps(
            dict(self.entry, key_id="ff" * 32)
        ).encode("utf-8")
        with self.assertRaises(RegistryClientError):
            decode_registry_entry(payload)

    def test_publish_entry_binds_account_to_payer(self):
        client = RegistryClient(None, {"op_id": 65000})
        with self.assertRaises(RegistryClientError):
            client.publish_entry("1.2.999", self.entry)
        op = client.publish_entry("1.2.123", self.entry)
        self.assertEqual(op["payer"], "1.2.123")
        self.assertEqual(op["required_auths"], ["1.2.123"])

    def test_get_memo_key_awaits_and_returns_key_id(self):
        import asyncio

        key_str = self.key_str
        fingerprint = compute_fingerprint(key_str)

        class Api:
            async def get_registry_entry(self, account):
                return {
                    "account": account,
                    "pq_memo_key": key_str,
                    "fingerprint": fingerprint,
                }

        client = RegistryClient(Api())
        result = asyncio.run(client.get_memo_key("1.2.123"))
        self.assertEqual(result["account"], "1.2.123")
        self.assertEqual(result["pq_memo_key"], self.key_str)
        self.assertEqual(result["key_id"], compute_key_id(self.key_str))

    def test_get_memo_key_rejects_account_mismatch(self):
        import asyncio

        key_str = self.key_str

        class Api:
            async def get_registry_entry(self, account):
                return {
                    "account": "1.2.999",
                    "pq_memo_key": key_str,
                }

        client = RegistryClient(Api())
        with self.assertRaises(RegistryClientError):
            asyncio.run(client.get_memo_key("1.2.123"))


if __name__ == "__main__":
    unittest.main()
