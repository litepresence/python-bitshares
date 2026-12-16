# -*- coding: utf-8 -*-
"""R8-AD-38: Python PQ authority discovery API local computation.

Tests that bitsharesbase.pq.authority functions correctly compute PQ authority
satisfaction, required signatures, and potential signatures from account
authority objects — without requiring node RPC calls.

Spec v2.0 Sections 4.14 and 13.1 require these methods with local computation
so client libraries can discover PQ authority status without depending on core
RPC exposure.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_authority_discovery.py -v
"""

from __future__ import annotations

import unittest

from bitsharesbase.pq.authority import (
    AUTHORITY_MIXED,
    AUTHORITY_PQ_ONLY,
    authority_class,
    potential_signatures_pq,
    required_signatures_pq,
    verify_account_authority,
)
from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_87,
    KEY_TYPE_SLH_DSA,
    PublicKeyVariant,
)


def mldsa_key(data_byte: int = 0x01) -> PublicKeyVariant:
    """Create an ML-DSA-87 PublicKeyVariant with the given byte fill."""
    return PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([data_byte] * 2592)))


def slhdsa_key(data_byte: int = 0x02) -> PublicKeyVariant:
    """Create an SLH-DSA PublicKeyVariant with the given byte fill."""
    return PublicKeyVariant((KEY_TYPE_SLH_DSA, bytes([data_byte] * 32)))


def make_authority(
    weight_threshold: int = 1,
    key_auths: list | None = None,
    pq_key_auths: list | None = None,
) -> dict:
    """Build an authority dict mimicking the chain account authority format."""
    return {
        "weight_threshold": weight_threshold,
        "account_auths": [],
        "key_auths": key_auths or [],
        "pq_key_auths": pq_key_auths or [],
        "extensions": [],
    }


class TestVerifyAccountAuthority(unittest.TestCase):
    """verify_account_authority returns True when signers satisfy threshold."""

    def _auth_account(
        self,
        weight_threshold: int = 1,
        key_auths: list | None = None,
        pq_key_auths: list | None = None,
    ) -> dict:
        """Build an account dict with an active authority containing PQ keys."""
        return {
            "id": "1.2.1",
            "name": "test",
            "active": make_authority(
                weight_threshold=weight_threshold,
                key_auths=key_auths,
                pq_key_auths=pq_key_auths,
            ),
        }

    def test_single_pq_key_satisfies_threshold_one(self):
        """One PQ key with weight 1 satisfies threshold 1."""
        account = self._auth_account(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(), 1]],
        )
        self.assertTrue(verify_account_authority(account, [mldsa_key()]))

    def test_single_pq_key_insufficient_for_threshold_two(self):
        """One PQ key with weight 1 does NOT satisfy threshold 2."""
        account = self._auth_account(
            weight_threshold=2,
            pq_key_auths=[[mldsa_key(), 1]],
        )
        self.assertFalse(verify_account_authority(account, [mldsa_key()]))

    def test_two_pq_keys_satisfy_threshold_two(self):
        """Two PQ keys each weight 1 satisfy threshold 2."""
        account = self._auth_account(
            weight_threshold=2,
            pq_key_auths=[[mldsa_key(0x01), 1], [mldsa_key(0x02), 1]],
        )
        self.assertTrue(
            verify_account_authority(account, [mldsa_key(0x01), mldsa_key(0x02)])
        )

    def test_missing_signer_fails(self):
        """A signer not in the authority fails verification."""
        account = self._auth_account(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(0x01), 1]],
        )
        self.assertFalse(verify_account_authority(account, [mldsa_key(0x02)]))

    def test_empty_signers_fails(self):
        """No signers cannot satisfy any threshold > 0."""
        account = self._auth_account(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(), 1]],
        )
        self.assertFalse(verify_account_authority(account, []))

    def test_empty_authority_passes_zero_threshold(self):
        """Empty authority with zero threshold passes with no signers."""
        account = self._auth_account(weight_threshold=0)
        self.assertTrue(verify_account_authority(account, []))


class TestRequiredSignaturesPQ(unittest.TestCase):
    """required_signatures_pq returns the minimal set of PQ keys needed."""

    def test_single_key_required(self):
        """One PQ key with weight 1 is required for threshold 1."""
        auth = make_authority(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(0x01), 1]],
        )
        result = required_signatures_pq(auth, [mldsa_key(0x01)])
        self.assertEqual(result["pq"], [mldsa_key(0x01).to_public_key_string()])

    def test_two_keys_one_sufficient(self):
        """With weight_threshold=1, any one of two keys suffices."""
        auth = make_authority(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(0x01), 1], [mldsa_key(0x02), 1]],
        )
        result = required_signatures_pq(auth, [mldsa_key(0x01), mldsa_key(0x02)])
        self.assertEqual(len(result["pq"]), 1)

    def test_both_keys_required_for_threshold_two(self):
        """Both keys required when weight_threshold=2 and each has weight 1."""
        auth = make_authority(
            weight_threshold=2,
            pq_key_auths=[[mldsa_key(0x01), 1], [mldsa_key(0x02), 1]],
        )
        result = required_signatures_pq(auth, [mldsa_key(0x01), mldsa_key(0x02)])
        self.assertEqual(len(result["pq"]), 2)

    def test_unavailable_key_not_returned(self):
        """A key not in available_keys is not returned."""
        auth = make_authority(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(0x01), 1], [mldsa_key(0x02), 1]],
        )
        result = required_signatures_pq(auth, [mldsa_key(0x01)])
        self.assertEqual(result["pq"], [mldsa_key(0x01).to_public_key_string()])

    def test_empty_result_for_no_available_keys(self):
        """No available keys means empty result."""
        auth = make_authority(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(), 1]],
        )
        result = required_signatures_pq(auth, [])
        self.assertEqual(result["pq"], [])


class TestPotentialSignaturesPQ(unittest.TestCase):
    """potential_signatures_pq returns all PQ keys that could sign."""

    def test_all_authority_keys_returned(self):
        """All PQ keys in the authority are returned as potential signers."""
        auth = make_authority(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(0x01), 1], [mldsa_key(0x02), 1]],
        )
        result = potential_signatures_pq(auth)
        self.assertEqual(len(result["pq"]), 2)

    def test_empty_authority_returns_empty(self):
        """No PQ keys means empty result."""
        auth = make_authority(weight_threshold=1)
        result = potential_signatures_pq(auth)
        self.assertEqual(result["pq"], [])


class TestAuthorityClass(unittest.TestCase):
    """authority_class returns the correct four-class label per A3 §4.12."""

    def test_classical_only(self):
        """Only classical keys, classical reaches threshold → classical-only."""
        auth = make_authority(
            weight_threshold=1,
            key_auths=[["BTS" + "1" * 32, 1]],
        )
        self.assertEqual(authority_class(auth), "classical-only")

    def test_pq_only(self):
        """Only PQ keys, PQ reaches threshold → pq-only."""
        auth = make_authority(
            weight_threshold=1,
            pq_key_auths=[[mldsa_key(), 1]],
        )
        self.assertEqual(authority_class(auth), "pq-only")

    def test_pq_only_with_classical_present(self):
        """PQ reaches threshold with classical keys also present → pq-only."""
        auth = make_authority(
            weight_threshold=1,
            key_auths=[["BTS" + "1" * 32, 1]],
            pq_key_auths=[[mldsa_key(), 1]],
        )
        self.assertEqual(authority_class(auth), "pq-only")

    def test_classical_suffices_pq_present(self):
        """Classical reaches threshold, PQ present but insufficient → mixed."""
        auth = make_authority(
            weight_threshold=5,
            key_auths=[["BTS" + "1" * 32, 5]],
            pq_key_auths=[[mldsa_key(), 1]],
        )
        self.assertEqual(authority_class(auth), "mixed")

    def test_and_hybrid(self):
        """Neither alone suffices, both together do → and-hybrid."""
        auth = make_authority(
            weight_threshold=2,
            key_auths=[["BTS" + "1" * 32, 1]],
            pq_key_auths=[[mldsa_key(), 1]],
        )
        self.assertEqual(authority_class(auth), "and-hybrid")

    def test_both_reach_threshold(self):
        """Both classical and PQ reach threshold → pq-only (PQ suffices)."""
        auth = make_authority(
            weight_threshold=1,
            key_auths=[["BTS" + "1" * 32, 1]],
            pq_key_auths=[[mldsa_key(), 1]],
        )
        self.assertEqual(authority_class(auth), "pq-only")


if __name__ == "__main__":
    unittest.main()
