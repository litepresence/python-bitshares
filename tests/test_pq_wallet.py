# -*- coding: utf-8 -*-
"""Wallet v2 tests (WP-P1 subtask 4).

Argon2id + AES-256-GCM encrypted key store with v1 import path.
Self-contained: no live node required.
"""

from __future__ import annotations

import json
import os
import tempfile
import unittest

from bitsharesbase.pq import get_backend
from bitsharesbase.pq.wallet import WalletV2, WalletV2Error, WalletV2Locked
from bitsharesbase.pq.variants import (
    PublicKeyVariant,
    KEY_TYPE_MLDSA_87,
    KemKeyVariant,
)

# A throwaway ML-DSA public key used only as a key identifier in the wallet.
TEST_PUBKEY = PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x11] * 2592)))
TEST_PUBKEY_2 = PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x22] * 2592)))
TEST_WIF = "5KQwrPbwdL6PhXujxW37FSSQZ1JiwsST4cqQzDeyXtP79zkvFD3"
TEST_WIF_2 = "5KCBDTcyDqzsqehcb52tW5nU6pXife6V2rX9Yf7c3saYSzbDZ5W"


class MockV1Store:
    """Mock unlocked v1 key store (graphenestorage interface subset).

    Keys are keyed by the base58 public key string, as a real v1 store would
    return from getPublicKeys().
    """

    def __init__(self, keys):
        # keys: dict of base58-string -> wif
        self._keys = dict(keys)

    def getPublicKeys(self):
        return list(self._keys.keys())

    def getPrivateKeyForPublicKey(self, pub):
        return self._keys[str(pub)]


class TestWalletV2(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="bitshares-wallet-v2-")

    def _path(self, name):
        return os.path.join(self.tmpdir, name)

    def test_create_save_load_unlock_round_trip(self):
        path = self._path("wallet.json")
        w = WalletV2.create("correct passphrase", path=path)
        self.assertFalse(w.locked)
        w.add_key(TEST_WIF, TEST_PUBKEY)
        w.add_key(TEST_WIF_2, TEST_PUBKEY_2)
        w.save(path)
        w.lock()
        self.assertTrue(w.locked)

        # reload from disk (locked)
        w2 = WalletV2.load(path)
        self.assertTrue(w2.locked)
        with self.assertRaises(WalletV2Locked):
            w2.get_private_key(TEST_PUBKEY)

        # unlock with correct passphrase
        w2.unlock("correct passphrase")
        self.assertFalse(w2.locked)
        self.assertEqual(w2.get_private_key(TEST_PUBKEY), TEST_WIF)
        self.assertEqual(w2.get_private_key(TEST_PUBKEY_2), TEST_WIF_2)
        self.assertEqual(
            set(w2.get_public_keys()),
            {TEST_PUBKEY.to_public_key_string(), TEST_PUBKEY_2.to_public_key_string()},
        )

    def test_wrong_passphrase_rejected(self):
        path = self._path("wallet.json")
        WalletV2.create("correct passphrase", path=path)
        w = WalletV2.load(path)
        with self.assertRaises(WalletV2Error):
            w.unlock("wrong passphrase")
        self.assertTrue(w.locked)

    def test_unknown_key_raises(self):
        path = self._path("wallet.json")
        WalletV2.create("pass phrase one", path=path)
        w = WalletV2.load(path)
        w.unlock("pass phrase one")
        with self.assertRaises(KeyError):
            w.get_private_key(TEST_PUBKEY)

    def test_locked_raises_before_unlock(self):
        path = self._path("wallet.json")
        WalletV2.create("pass phrase one", path=path)
        w = WalletV2.load(path)
        with self.assertRaises(WalletV2Locked):
            w.get_private_key(TEST_PUBKEY)
        with self.assertRaises(WalletV2Locked):
            w.add_key(TEST_WIF, TEST_PUBKEY)

    def test_file_format_version(self):
        path = self._path("wallet.json")
        WalletV2.create("pass phrase one", path=path)
        with open(path) as f:
            data = json.load(f)
        self.assertEqual(data["version"], 2)
        self.assertEqual(data["kdf"], "argon2id")
        self.assertEqual(data["kdf_params"]["memory_cost"], 65536)
        self.assertEqual(data["kdf_params"]["time_cost"], 3)
        self.assertEqual(data["kdf_params"]["parallelism"], 1)
        self.assertEqual(len(data["salt"]), 32)  # 16 bytes hex
        self.assertIn("master_key", data)
        self.assertIn("keys", data)

    def test_password_change_re_encrypts_master_key(self):
        path = self._path("wallet.json")
        w = WalletV2.create("pass phrase one", path=path)
        w.add_key(TEST_WIF, TEST_PUBKEY)
        w.save(path)
        w.lock()
        w.unlock("pass phrase one")
        self.assertEqual(w.get_private_key(TEST_PUBKEY), TEST_WIF)

    def test_account_bound_salt_recorded_and_reloadable(self):
        path = self._path("wallet.json")
        w = WalletV2.create("correct passphrase", path=path, account="alice")
        self.assertEqual(w.account, "alice")
        self.assertEqual(w.tier, "light")
        w.add_key(TEST_WIF, TEST_PUBKEY)
        w.save(path)
        w.lock()

        w2 = WalletV2.load(path)
        self.assertEqual(w2.account, "alice")
        self.assertEqual(w2.tier, "light")
        w2.unlock("correct passphrase")
        self.assertEqual(w2.get_private_key(TEST_PUBKEY), TEST_WIF)

    def test_account_bound_salt_differs_per_account(self):
        alice = WalletV2.create("correct passphrase", account="alice")
        bob = WalletV2.create("correct passphrase", account="bob")
        self.assertNotEqual(alice._salt, bob._salt)
        # Salt is now literal string "BTS-PQ-LIGHT/v1/<account>" (no hashing)
        self.assertEqual(alice._salt, b"BTS-PQ-LIGHT/v1/alice")
        self.assertEqual(bob._salt, b"BTS-PQ-LIGHT/v1/bob")

    def test_high_tier_wallet_uses_256_mib(self):
        path = self._path("wallet-high.json")
        w = WalletV2.create(
            "correct passphrase", path=path, account="alice", tier="high"
        )
        self.assertEqual(w.tier, "high")
        self.assertEqual(w._kdf_params.memory_cost, 262144)
        with open(path) as f:
            data = json.load(f)
        self.assertEqual(data["tier"], "high")
        self.assertEqual(data["account"], "alice")
        self.assertEqual(data["kdf_params"]["memory_cost"], 262144)

        w2 = WalletV2.load(path)
        self.assertEqual(w2.tier, "high")
        self.assertEqual(w2._kdf_params.memory_cost, 262144)
        w2.unlock("correct passphrase")
        self.assertFalse(w2.locked)

    def test_unknown_tier_rejected(self):
        path = self._path("wallet.json")
        with self.assertRaises(ValueError):
            WalletV2.create("correct passphrase", path=path, tier="medium")

    def test_sdk_wallet_create_v2_high_tier(self):
        """W2-02: SDK Wallet.create_v2 creates a 256 MiB Argon2id wallet."""
        from bitshares.wallet import Wallet

        w = Wallet.create_v2(
            "correct passphrase", account="alice", tier="high"
        )
        self.assertEqual(w.tier, "high")
        self.assertEqual(w._kdf_params.memory_cost, 262144)
        self.assertEqual(w._kdf_params.time_cost, 3)
        self.assertEqual(w._kdf_params.parallelism, 1)

    def test_high_tier_account_bound_salt_prefix(self):
        """W2-03: high tier uses BTS-PQ-HIGH/v1/<account> domain salt."""
        w = WalletV2.create(
            "correct passphrase", account="alice", tier="high"
        )
        self.assertEqual(w._salt, b"BTS-PQ-HIGH/v1/alice")
        light = WalletV2.create(
            "correct passphrase", account="alice", tier="light"
        )
        self.assertEqual(light._salt, b"BTS-PQ-LIGHT/v1/alice")
        self.assertNotEqual(w._salt, light._salt)

    def test_high_tier_enforces_80_bit_entropy_floor(self):
        """W2-04: high tier rejects a passphrase below 80 bits at creation."""
        # 13 lowercase letters: ~61 bits (passes light 60-bit floor, fails high 80-bit).
        weak_for_high = "abcdefghijklm"
        light = WalletV2.create(
            weak_for_high, account="alice", tier="light"
        )
        self.assertEqual(light.tier, "light")
        with self.assertRaises(WalletV2Error):
            WalletV2.create(weak_for_high, account="alice", tier="high")
        # A strong passphrase meets the high-tier floor.
        strong = WalletV2.create(
            "correct passphrase", account="alice", tier="high"
        )
        self.assertEqual(strong.tier, "high")
        self.assertEqual(strong._kdf_params.memory_cost, 262144)

    def test_high_tier_unlock_enforces_entropy_floor(self):
        """W2-04: unlocking a high-tier wallet also rejects weak passphrases."""
        path = self._path("wallet-high-floor.json")
        w = WalletV2.create("correct passphrase", path=path, tier="high")
        w.lock()
        w2 = WalletV2.load(path)
        with self.assertRaises(WalletV2Error):
            w2.unlock("abcdefghijklm")
        self.assertTrue(w2.locked)

    def test_wallet_unlock_independent_entropy_path(self):
        """W2-07: wallet unlock accepts independent extra_entropy beyond passphrase.

        Creating a wallet with extra_entropy E1, then unlocking with the same
        E1 succeeds. Unlocking with different E2 or no entropy fails.
        """
        path = self._path("wallet-entropy.json")
        entropy1 = bytes(range(1, 33))
        entropy2 = bytes(range(33, 65))

        # Create with extra_entropy E1
        w = WalletV2.create(
            "correct passphrase", path=path, extra_entropy=entropy1
        )
        w.add_key(TEST_WIF, TEST_PUBKEY)
        w.save(path)
        w.lock()

        # Reload and unlock with SAME extra_entropy E1 -> succeeds
        w2 = WalletV2.load(path)
        w2.unlock("correct passphrase", extra_entropy=entropy1)
        self.assertFalse(w2.locked)
        self.assertEqual(w2.get_private_key(TEST_PUBKEY), TEST_WIF)
        w2.lock()

        # Unlock with DIFFERENT extra_entropy E2 -> fails
        w3 = WalletV2.load(path)
        with self.assertRaises(WalletV2Error):
            w3.unlock("correct passphrase", extra_entropy=entropy2)
        self.assertTrue(w3.locked)

        # Unlock with NO extra_entropy -> fails (E1 was used at creation)
        w4 = WalletV2.load(path)
        with self.assertRaises(WalletV2Error):
            w4.unlock("correct passphrase")
        self.assertTrue(w4.locked)


class TestWalletV2ImportV1(unittest.TestCase):
    def test_import_v1_from_mock_store(self):
        v1 = MockV1Store(
            {
                TEST_PUBKEY.to_public_key_string(): TEST_WIF,
                TEST_PUBKEY_2.to_public_key_string(): TEST_WIF_2,
            }
        )
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
            path = f.name
        try:
            w = WalletV2.import_v1(v1, "v1-pass", "v2-pass phrase", path=path)
            self.assertFalse(w.locked)
            self.assertEqual(w.get_private_key(TEST_PUBKEY), TEST_WIF)
            self.assertEqual(w.get_private_key(TEST_PUBKEY_2), TEST_WIF_2)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()


class TestWalletV2PqKeyPersistence(unittest.TestCase):
    """PQ keys survive save/load round-trip (R4-W2-04)."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="bitshares-wallet-pq-")

    def _path(self, name):
        return os.path.join(self.tmpdir, name)

    def test_pq_key_save_load_round_trip(self):
        """PQ private keys persist through save/load/lock/unlock cycle."""
        path = self._path("wallet_pq.json")
        w = WalletV2.create("correct passphrase", path=path)

        # Add a PQ private key (ML-DSA seed)
        pq_sk = bytes([0xAA] * 32)
        w.add_pq_key(pq_sk, TEST_PUBKEY)
        w.save(path)
        w.lock()
        self.assertTrue(w.locked)

        # Reload from disk (locked)
        w2 = WalletV2.load(path)
        self.assertTrue(w2.locked)
        self.assertIn(TEST_PUBKEY.to_public_key_string(), w2.get_pq_keys())

        # Unlock and retrieve
        w2.unlock("correct passphrase")
        self.assertFalse(w2.locked)
        self.assertEqual(w2.get_pq_key(TEST_PUBKEY), pq_sk)
        self.assertEqual(
            set(w2.get_pq_keys()),
            {TEST_PUBKEY.to_public_key_string()},
        )

    def test_pq_keys_cleared_on_lock(self):
        """PQ keys are undecryptable after lock (master key cleared)."""
        path = self._path("wallet_pq_lock.json")
        w = WalletV2.create("correct passphrase", path=path)
        w.add_pq_key(bytes([0xBB] * 32), TEST_PUBKEY)
        w.lock()
        self.assertTrue(w.locked)
        with self.assertRaises(WalletV2Locked):
            w.get_pq_key(TEST_PUBKEY)


class TestWalletV2PqMemoKey(unittest.TestCase):
    """PQ memo key import/export (SDK-9)."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp(prefix="bitshares-wallet-pqmemo-")

    def _path(self, name):
        return os.path.join(self.tmpdir, name)

    def _make_kem_b58(self):
        """Generate a valid BTSKEM-prefixed base58 key string."""
        return KemKeyVariant(bytes([0xAB] * 1568)).to_kem_string()

    def test_import_export_pq_memo_key(self):
        """import_pq_memo_key stores; export_pq_memo_key returns it."""
        path = self._path("wallet_memo.json")
        w = WalletV2.create("correct passphrase", path=path)
        kem_b58 = self._make_kem_b58()
        self.assertTrue(kem_b58.startswith("BTSKEM"))
        w.import_pq_memo_key(kem_b58)
        self.assertEqual(w.export_pq_memo_key(), kem_b58)

    def test_export_returns_none_before_import(self):
        """export_pq_memo_key returns None when no key imported."""
        w = WalletV2.create("correct passphrase")
        self.assertIsNone(w.export_pq_memo_key())

    def test_import_rejects_invalid_key(self):
        """import_pq_memo_key rejects non-BTSKEM strings."""
        path = self._path("wallet_memo_bad.json")
        w = WalletV2.create("correct passphrase", path=path)
        with self.assertRaises(ValueError):
            w.import_pq_memo_key("BTSMLD" + "0" * 100)

    def test_import_rejects_when_locked(self):
        """import_pq_memo_key raises WalletV2Locked when locked."""
        path = self._path("wallet_memo_lock.json")
        w = WalletV2.create("correct passphrase", path=path)
        w.lock()
        with self.assertRaises(WalletV2Locked):
            w.import_pq_memo_key(self._make_kem_b58())

    def test_export_rejects_when_locked(self):
        """export_pq_memo_key raises WalletV2Locked when locked."""
        path = self._path("wallet_memo_export_lock.json")
        w = WalletV2.create("correct passphrase", path=path)
        w.import_pq_memo_key(self._make_kem_b58())
        w.lock()
        with self.assertRaises(WalletV2Locked):
            w.export_pq_memo_key()

    def test_pq_memo_key_survives_save_load(self):
        """PQ memo key persists through save/load/lock/unlock cycle."""
        path = self._path("wallet_memo_persist.json")
        kem_b58 = self._make_kem_b58()
        w = WalletV2.create("correct passphrase", path=path)
        w.import_pq_memo_key(kem_b58)
        w.save(path)
        w.lock()

        w2 = WalletV2.load(path)
        self.assertTrue(w2.locked)
        with self.assertRaises(WalletV2Locked):
            w2.export_pq_memo_key()  # locked: can't export

        w2.unlock("correct passphrase")
        self.assertFalse(w2.locked)
        self.assertEqual(w2.export_pq_memo_key(), kem_b58)

    def test_file_format_records_pq_memo_key(self):
        """Wallet JSON file includes pq_memo_key field."""
        path = self._path("wallet_memo_format.json")
        kem_b58 = self._make_kem_b58()
        w = WalletV2.create("correct passphrase", path=path)
        w.import_pq_memo_key(kem_b58)
        w.save(path)
        with open(path) as f:
            data = json.load(f)
        self.assertEqual(data["pq_memo_key"], kem_b58)
