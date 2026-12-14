# -*- coding: utf-8 -*-
"""PQ-aware API surface tests (Spec v2.0 Sections 4.14 and 13.1).

Self-contained: no live node required. Covers the local authority helpers on
``TransactionBuilder``:

* ``get_potential_signatures_pq``
* ``get_required_signatures_pq``
* ``verify_account_authority`` (PQ-aware)

These delegate to ``bitsharesbase.pq.authority`` and are pure computation over
the account authority JSON, so they run offline.
"""

from __future__ import annotations

import unittest

from bitshares.transactionbuilder import TransactionBuilder
from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_MLDSA_87,
    PublicKeyVariant,
)


class FakeBlockchain:
    """Minimal in-memory blockchain instance for offline builder tests."""

    prefix = "BTS"
    expiration = 30


def _mldsa87(key_byte=0x01):
    return PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([key_byte]) * 2592))


def _mldsa65(key_byte=0x02):
    return PublicKeyVariant((KEY_TYPE_MLDSA_65, bytes([key_byte]) * 1952))


class PQAuthority(dict):
    """Convenience builder for an authority dict with PQ key auths."""

    def __init__(
        self,
        weight_threshold=1,
        key_auths=None,
        pq_key_auths=None,
        account_auths=None,
        pq_hybrid=False,
    ):
        super().__init__(
            {
                "weight_threshold": weight_threshold,
                "key_auths": key_auths or [],
                "pq_key_auths": pq_key_auths or [],
                "account_auths": account_auths or [],
            }
        )
        if pq_hybrid:
            self["pq_hybrid"] = True


class TestPQApiSurface(unittest.TestCase):
    def _builder(self):
        return TransactionBuilder(blockchain_instance=FakeBlockchain())

    def test_get_potential_signatures_pq_returns_classical_and_pq(self):
        tb = self._builder()
        auth = PQAuthority(
            weight_threshold=1,
            key_auths=[["BTS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5Fe8bT25", 1]],
            pq_key_auths=[[_mldsa87(), 1]],
        )
        result = tb.get_potential_signatures_pq(auth)
        self.assertIsInstance(result, dict)
        self.assertIn("classical", result)
        self.assertIn("pq", result)
        self.assertEqual(len(result["pq"]), 1)
        self.assertTrue(result["pq"][0].startswith("BTSMLD"))

    def test_get_potential_signatures_pq_classical_only(self):
        tb = self._builder()
        auth = PQAuthority(
            weight_threshold=1,
            key_auths=[["BTS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5Fe8bT25", 1]],
        )
        result = tb.get_potential_signatures_pq(auth)
        self.assertEqual(result["pq"], [])
        self.assertEqual(len(result["classical"]), 1)

    def test_get_required_signatures_pq_all_keys_without_available(self):
        tb = self._builder()
        k1 = _mldsa87()
        k2 = _mldsa65()
        auth = PQAuthority(
            weight_threshold=2,
            pq_key_auths=[[k1, 1], [k2, 1]],
        )
        result = tb.get_required_signatures_pq(auth)
        self.assertEqual(
            sorted(result["pq"]),
            sorted([k1.to_public_key_string(), k2.to_public_key_string()]),
        )

    def test_get_required_signatures_pq_with_available_keys(self):
        tb = self._builder()
        k1 = _mldsa87()
        k2 = _mldsa65()
        auth = PQAuthority(
            weight_threshold=1,
            pq_key_auths=[[k1, 1], [k2, 1]],
        )
        # Holding only k1 should return only k1 (threshold met).
        result = tb.get_required_signatures_pq(auth, available_keys=[k1])
        self.assertEqual(result["pq"], [k1.to_public_key_string()])

    def test_get_required_signatures_pq_mixed_available(self):
        tb = self._builder()
        k1 = _mldsa87()
        k2 = _mldsa65()
        auth = PQAuthority(
            weight_threshold=2,
            key_auths=[["BTS6MRyAjQq8ud7hVNYcfnVPJqcVpscN5Fe8bT25", 1]],
            pq_key_auths=[[k1, 1], [k2, 1]],
        )
        result = tb.get_required_signatures_pq(auth, available_keys=[k1, k2])
        self.assertIn(k1.to_public_key_string(), result["pq"])
        self.assertIn(k2.to_public_key_string(), result["pq"])

    def test_verify_account_authority_pq_keys(self):
        tb = self._builder()
        k1 = _mldsa87()
        k2 = _mldsa87(key_byte=0x09)
        account = {
            "active": PQAuthority(
                weight_threshold=1,
                pq_key_auths=[[k1, 1], [k2, 1]],
            )
        }
        # Either PQ key satisfies the threshold-1 authority.
        self.assertTrue(tb.verify_account_authority(account, [k1], permission="active"))
        self.assertTrue(tb.verify_account_authority(account, [k2], permission="active"))

    def test_verify_account_authority_threshold_not_met(self):
        tb = self._builder()
        k1 = _mldsa87()
        k2 = _mldsa87(key_byte=0x09)
        account = {
            "active": PQAuthority(
                weight_threshold=2,
                pq_key_auths=[[k1, 1], [k2, 1]],
            )
        }
        # A single key is not enough for threshold 2.
        self.assertFalse(
            tb.verify_account_authority(account, [k1], permission="active")
        )
        self.assertTrue(
            tb.verify_account_authority(account, [k1, k2], permission="active")
        )

    def test_verify_account_authority_missing_permission_raises(self):
        tb = self._builder()
        account = {"active": PQAuthority(weight_threshold=1)}
        with self.assertRaises(ValueError):
            tb.verify_account_authority(account, [], permission="owner")

    def test_verify_account_authority_accepts_base58_strings(self):
        tb = self._builder()
        k1 = _mldsa87()
        k1_str = k1.to_public_key_string()
        account = {"active": PQAuthority(weight_threshold=1, pq_key_auths=[[k1, 1]])}
        self.assertTrue(
            tb.verify_account_authority(account, [k1_str], permission="active")
        )


if __name__ == "__main__":
    unittest.main()
