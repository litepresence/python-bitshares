# -*- coding: utf-8 -*-
"""ECDSA canary tests for python-bitshares SDK (BSIP-149, Arena R4-CP-03).

Reproduces the published canary vector (64-byte r||s comparison like JS)
to verify secp256k1 still holds.
"""

import unittest

from bitsharesbase.pq.canary import (
    CANARY_MESSAGE,
    CANARY_PUBLIC_KEY_B58,
    CANARY_SEED,
    CANARY_SIGNATURE_HEX,
    verify_canary,
    is_secp256k1_compromised,
)


class TestEcdsaCanary(unittest.TestCase):
    """Canary values must match BSIP-149 published vector."""

    def test_canary_seed_value(self):
        self.assertEqual(
            CANARY_SEED,
            "BTS-PQ-1 Canary Seed: 2026-12-08",
        )

    def test_canary_message_value(self):
        self.assertEqual(
            CANARY_MESSAGE,
            "BTS-PQ-1 ECDSA Canary: The classical curve is broken",
        )

    def test_canary_public_key_prefix(self):
        self.assertTrue(CANARY_PUBLIC_KEY_B58.startswith("BTS"))

    def test_canary_signature_is_64_bytes_hex(self):
        self.assertEqual(len(CANARY_SIGNATURE_HEX), 128)
        # All hex chars
        int(CANARY_SIGNATURE_HEX, 16)

    def test_verify_canary_returns_true(self):
        """Canary must verify — secp256k1 still holds."""
        self.assertTrue(verify_canary())

    def test_is_secp256k1_compromised_returns_false(self):
        """Not compromised while canary verifies."""
        self.assertFalse(is_secp256k1_compromised())


if __name__ == "__main__":
    unittest.main()
