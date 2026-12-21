# -*- coding: utf-8 -*-
"""AR9-017: registry custody binding and fail-closed exchange parsing."""

from __future__ import annotations

import asyncio
import unittest

from bitsharesbase.pq.exchange_conformance import ExchangeConformanceRunner
from bitsharesbase.pq.exchange_parsers import DepositParser, WithdrawalBuilder
from bitsharesbase.pq.registry_client import (
    RegistryClientError,
    compute_fingerprint,
    compute_key_id,
)
from bitsharesbase.pq.variants import KemKeyVariant


def _kem_key_string():
    # Use a syntactically valid ML-KEM-1024 encapsulation key (no keygen cost).
    return KemKeyVariant(bytes([0x42] * 1568)).to_kem_string()


class _StubRegistryClient:
    def __init__(self, entry=None):
        self.entry = entry
        self.calls = []

    async def get_memo_key(self, account):
        self.calls.append(account)
        return self.entry


class TestWithdrawalFailClosed(unittest.TestCase):
    def test_refuses_plaintext_when_no_key(self):
        builder = WithdrawalBuilder()
        with self.assertRaises(RegistryClientError):
            asyncio.run(
                builder.build_withdrawal(
                    from_account="ex",
                    to_account="user",
                    amount=1,
                    asset="1.3.0",
                    memo="secret",
                )
            )

    def test_refuses_invalid_key_and_never_falls_back(self):
        builder = WithdrawalBuilder()
        with self.assertRaises(RegistryClientError):
            asyncio.run(
                builder.build_withdrawal(
                    from_account="ex",
                    to_account="user",
                    amount=1,
                    asset="1.3.0",
                    memo="secret",
                    memo_key="BTSKEMnot-a-real-key",
                )
            )

    def test_awaits_registry_and_encrypts(self):
        key_str = _kem_key_string()
        entry = {
            "account": "user",
            "pq_memo_key": key_str,
            "fingerprint": compute_fingerprint(key_str),
            "key_id": compute_key_id(key_str),
        }
        registry = _StubRegistryClient(entry)
        builder = WithdrawalBuilder(registry)
        w = asyncio.run(
            builder.build_withdrawal(
                from_account="ex",
                to_account="user",
                amount=1,
                asset="1.3.0",
                memo="secret",
            )
        )
        self.assertEqual(registry.calls, ["user"])
        self.assertIsNotNone(w.encrypted_memo)
        tx = builder.to_transaction_dict(w, "wif")
        memo = tx["operations"][0][1]["memo"]
        self.assertIn("pq_ciphertext", memo)
        self.assertNotIn("secret", str(tx))

    def test_deposit_parser_awaits_registry_lookup(self):
        import hashlib

        key_bytes = bytes([0x42] * 1568)
        key_str = KemKeyVariant(key_bytes).to_kem_string()
        entry = {
            "account": "pq-user",
            "pq_memo_key": key_str,
            "fingerprint": hashlib.sha384(key_bytes).hexdigest(),
        }
        registry = _StubRegistryClient(entry)
        parser = DepositParser(registry)
        deposit = asyncio.run(
            parser.parse_deposit(
                {
                    "to": "ex",
                    "amount": 5,
                    "asset": "1.3.0",
                    "memo": {
                        "from": key_str,
                        "from_account": "pq-user",
                        "message": "hi",
                    },
                },
                1,
                "trx",
            )
        )
        self.assertEqual(registry.calls, ["pq-user"])
        self.assertEqual(deposit.memo_key, key_str)


class TestConformanceNoPlaintextPath(unittest.TestCase):
    def test_pq_memo_conformance_never_emits_plaintext(self):
        key_str = _kem_key_string()
        entry = {
            "account": "pq-user",
            "pq_memo_key": key_str,
            "fingerprint": compute_fingerprint(key_str),
            "key_id": compute_key_id(key_str),
        }
        runner = ExchangeConformanceRunner(
            "http://localhost", "key", registry_client=_StubRegistryClient(entry)
        )
        suite = runner.run_all()
        by_name = {r.test_name: r for r in suite.results}
        self.assertTrue(by_name["withdrawal_building_pq_memo"].passed)


class TestNodeRpcNoInventedNames(unittest.TestCase):
    def test_status_methods_do_not_call_invented_rpcs(self):
        from bitsharesapi.bitsharesnoderpc import BitSharesNodeRPC

        class FakeNode:
            def __init__(self):
                self.called = []

            def get_global_properties(self, **kwargs):
                self.called.append("get_global_properties")
                return {"parameters": {"extensions": {"value": {}}}}

            def get_block_header(self, **kwargs):
                self.called.append("get_block_header")
                return {"state_anchor": "aa" * 32, "block_num": 7}

            def __getattr__(self, name):
                raise AssertionError("unexpected RPC %s" % name)

        node = BitSharesNodeRPC.__new__(BitSharesNodeRPC)
        fake = FakeNode()
        node.get_global_properties = fake.get_global_properties
        node.get_block_header = fake.get_block_header
        status = node.get_protection_status()
        self.assertIn("active", status)
        scheme = node.get_scheme_status()
        self.assertIn("mldsa87", scheme)
        anchor = node.get_anchor_status()
        self.assertTrue(anchor["active"])
        self.assertEqual(
            fake.called, ["get_global_properties", "get_global_properties", "get_block_header"]
        )


if __name__ == "__main__":
    unittest.main()
