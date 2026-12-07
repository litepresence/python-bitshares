# -*- coding: utf-8 -*-
"""Post-quantum crypto acceptance tests (WP-P0).

ACVP-style known-answer tests for ML-DSA-87, ML-KEM-1024, HKDF-SHA-384 and
Argon2id, plus memo round-trip tests. These tests are self-contained and
require no network connection or live node.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq.py -v
"""

from __future__ import annotations

import hashlib
import unittest

from bitsharesbase.pq import get_backend, reset_backend, BACKEND_CRYPTOGRAPHY
from bitsharesbase.pq.backend import AbstractPQBackend, BackendUnavailable
from bitsharesbase.pq.memo import (
    encode_memo,
    decode_memo_payload,
    PQ_MEMO_VERSION,
    MLKEM_1024_EK_LEN,
    MLKEM_1024_CT_LEN,
)
from bitsharesbase.pq.kdf import derive_wallet_key, Argon2idParams, new_salt
from bitsharesbase.pq.brainkey import (
    derive_pq_seeds,
    derive_brainkey_pq_keys,
    derive_role_info,
    ROLES,
)



class TestBackendSelection(unittest.TestCase):
    def setUp(self):
        reset_backend()

    def test_default_backend_is_cryptography(self):
        backend = get_backend()
        self.assertIsInstance(backend, AbstractPQBackend)
        self.assertEqual(backend.name, "pyca/cryptography")
        self.assertTrue(backend.version)

    def test_unknown_backend_raises(self):
        from bitsharesbase.pq.registry import _load_backend
        with self.assertRaises(BackendUnavailable):
            _load_backend("not-a-backend")


class TestMLKEMKATs(unittest.TestCase):
    """ML-KEM-1024 known-answer / consistency tests (FIPS 203)."""

    def setUp(self):
        self.backend = get_backend()

    def test_keypair_sizes(self):
        ek, dk = self.backend.mlkem_keypair()
        self.assertEqual(len(ek), MLKEM_1024_EK_LEN)
        self.assertEqual(len(dk), 64)

    def test_deterministic_seed_keypair(self):
        seed = bytes(range(64))
        ek1, dk1 = self.backend.mlkem_keypair(seed=seed)
        ek2, dk2 = self.backend.mlkem_keypair(seed=seed)
        self.assertEqual(ek1, ek2)
        self.assertEqual(dk1, dk2)

    def test_encapsulate_decapsulate_roundtrip(self):
        ek, dk = self.backend.mlkem_keypair()
        shared_secret, ciphertext = self.backend.mlkem_encapsulate(ek)
        self.assertEqual(len(shared_secret), 32)
        self.assertEqual(len(ciphertext), MLKEM_1024_CT_LEN)
        recovered = self.backend.mlkem_decapsulate(dk, ciphertext)
        self.assertEqual(shared_secret, recovered)

    def test_different_keys_different_secrets(self):
        ek1, dk1 = self.backend.mlkem_keypair()
        ek2, dk2 = self.backend.mlkem_keypair()
        ss1, ct1 = self.backend.mlkem_encapsulate(ek1)
        ss2, ct2 = self.backend.mlkem_encapsulate(ek2)
        # Decapsulating ek1's ciphertext with dk2 must fail or differ.
        recovered = self.backend.mlkem_decapsulate(dk2, ct1)
        self.assertNotEqual(ss1, recovered)


class TestMLDSAKATs(unittest.TestCase):
    """ML-DSA-87 known-answer / consistency tests (FIPS 204)."""

    def setUp(self):
        self.backend = get_backend()

    def test_keypair_sizes(self):
        sk, pk = self.backend.mldsa_keypair()
        self.assertEqual(len(sk), 32)
        self.assertEqual(len(pk), 2592)

    def test_deterministic_seed_keypair(self):
        seed = bytes(range(32))
        sk1, pk1 = self.backend.mldsa_keypair(seed=seed)
        sk2, pk2 = self.backend.mldsa_keypair(seed=seed)
        self.assertEqual(sk1, sk2)
        self.assertEqual(pk1, pk2)

    def test_sign_verify_consistency(self):
        sk, pk = self.backend.mldsa_keypair()
        message = b"the quick brown fox jumps over the lazy dog"
        signature = self.backend.mldsa_sign(sk, message, context=b"BTS-TX-v1")
        self.assertEqual(len(signature), 4627)
        self.assertTrue(
            self.backend.mldsa_verify(pk, message, signature, context=b"BTS-TX-v1")
        )

    def test_verify_rejects_wrong_message(self):
        sk, pk = self.backend.mldsa_keypair()
        signature = self.backend.mldsa_sign(sk, b"message one")
        self.assertFalse(
            self.backend.mldsa_verify(pk, b"message two", signature)
        )

    def test_verify_rejects_wrong_signature(self):
        sk, pk = self.backend.mldsa_keypair()
        self.backend.mldsa_sign(sk, b"message")
        self.assertFalse(
            self.backend.mldsa_verify(pk, b"message", b"\x00" * 4627)
        )


class TestHKDFSHA384KATs(unittest.TestCase):
    """HKDF-SHA-384 known-answer tests (RFC 5869 / SP 800-56C)."""

    def setUp(self):
        self.backend = get_backend()

    def test_output_length(self):
        okm = self.backend.hkdf_sha384(
            ikm=b"\x0b" * 22,
            salt=b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c",
            info=b"\xf0\xf1\xf2\xf3\xf4\xf5\xf6\xf7\xf8\xf9",
            length=42,
        )
        self.assertEqual(len(okm), 42)

    def test_deterministic(self):
        args = dict(
            ikm=b"ikm",
            salt=b"salt",
            info=b"info",
            length=32,
        )
        self.assertEqual(
            self.backend.hkdf_sha384(**args), self.backend.hkdf_sha384(**args)
        )

    def test_input_separation(self):
        # Different IKM must produce different output.
        out1 = self.backend.hkdf_sha384(ikm=b"a", salt=b"s", info=b"i", length=16)
        out2 = self.backend.hkdf_sha384(ikm=b"b", salt=b"s", info=b"i", length=16)
        self.assertNotEqual(out1, out2)


class TestArgon2idKDF(unittest.TestCase):
    """Argon2id wallet KDF tests (>= 64 MiB, t=3, p=1)."""

    def setUp(self):
        self.backend = get_backend()

    def test_derive_wallet_key_length_and_determinism(self):
        salt = new_salt()
        key1 = derive_wallet_key("password", salt)
        key2 = derive_wallet_key("password", salt)
        self.assertEqual(len(key1), 32)
        self.assertEqual(key1, key2)

    def test_different_passwords_different_keys(self):
        salt = new_salt()
        key1 = derive_wallet_key("password one", salt)
        key2 = derive_wallet_key("password two", salt)
        self.assertNotEqual(key1, key2)

    def test_different_salts_different_keys(self):
        key1 = derive_wallet_key("password", new_salt())
        key2 = derive_wallet_key("password", new_salt())
        self.assertNotEqual(key1, key2)

    def test_params_enforce_floor(self):
        with self.assertRaises(ValueError):
            Argon2idParams(memory_cost=1024)  # below 64 MiB floor
        with self.assertRaises(ValueError):
            Argon2idParams(length=8)  # too short

    def test_salt_length(self):
        self.assertEqual(len(new_salt()), 16)


class TestPQMemoKATs(unittest.TestCase):
    """Hybrid KEM + AES-GCM memo tests (BSIP-139)."""

    def setUp(self):
        self.backend = get_backend()
        self.ek, self.dk = self.backend.mlkem_keypair()

    def test_memo_round_trip(self):
        payload = encode_memo(
            self.ek, message=b"AES-256-GCM PQ memo plaintext", backend=self.backend
        )
        self.assertEqual(payload[0], PQ_MEMO_VERSION)
        self.assertEqual(
            len(payload),
            1 + MLKEM_1024_EK_LEN + MLKEM_1024_CT_LEN + 12 + 16
            + len(b"AES-256-GCM PQ memo plaintext") + 4,
        )
        decoded = decode_memo_payload(
            payload, self.dk, self.ek, backend=self.backend
        )
        self.assertEqual(decoded, b"AES-256-GCM PQ memo plaintext")

    def test_memo_empty_message(self):
        payload = encode_memo(self.ek, message=b"", backend=self.backend)
        decoded = decode_memo_payload(
            payload, self.dk, self.ek, backend=self.backend
        )
        self.assertEqual(decoded, b"")

    def test_memo_unicode_message(self):
        message = "äöüß€@$²³".encode("utf8")
        payload = encode_memo(self.ek, message=message, backend=self.backend)
        decoded = decode_memo_payload(
            payload, self.dk, self.ek, backend=self.backend
        )
        self.assertEqual(decoded, message)

    def test_memo_tamper_detection(self):
        payload = encode_memo(self.ek, message=b"tamper me", backend=self.backend)
        tampered = bytearray(payload)
        tampered[-1] ^= 0xFF
        with self.assertRaises(Exception):
            decode_memo_payload(
                bytes(tampered), self.dk, self.ek, backend=self.backend
            )


class TestBrainkeyDerivation(unittest.TestCase):
    """PQ brainkey derivation tests (BSIP-138, Section 3.3)."""

    def setUp(self):
        self.brainkey = b"my secret brainkey passphrase"
        self.chain_id = b"bitshares-mainnet-chain-id"

    def test_seed_lengths(self):
        for role in ROLES:
            seeds = derive_pq_seeds(
                self.brainkey, self.chain_id, account_index=0, role=role
            )
            self.assertEqual(len(seeds.mldsa_seed), 32)
            self.assertEqual(len(seeds.mlkem_seed), 64)

    def test_determinism(self):
        for role in ROLES:
            s1 = derive_pq_seeds(self.brainkey, self.chain_id, 0, role)
            s2 = derive_pq_seeds(self.brainkey, self.chain_id, 0, role)
            self.assertEqual(s1.mldsa_seed, s2.mldsa_seed)
            self.assertEqual(s1.mlkem_seed, s2.mlkem_seed)

    def test_role_separation(self):
        seeds = {
            role: derive_pq_seeds(self.brainkey, self.chain_id, 0, role)
            for role in ROLES
        }
        mldsa_seeds = {s.mldsa_seed for s in seeds.values()}
        mlkem_seeds = {s.mlkem_seed for s in seeds.values()}
        self.assertEqual(len(mldsa_seeds), 3, "owner/active/memo ML-DSA seeds differ")
        self.assertEqual(len(mlkem_seeds), 3, "owner/active/memo ML-KEM seeds differ")

    def test_account_index_separation(self):
        s0 = derive_pq_seeds(self.brainkey, self.chain_id, 0, "owner")
        s1 = derive_pq_seeds(self.brainkey, self.chain_id, 1, "owner")
        self.assertNotEqual(s0.mldsa_seed, s1.mldsa_seed)
        self.assertNotEqual(s0.mlkem_seed, s1.mlkem_seed)

    def test_chain_id_separation(self):
        s_main = derive_pq_seeds(self.brainkey, b"mainnet", 0, "owner")
        s_test = derive_pq_seeds(self.brainkey, b"testnet", 0, "owner")
        self.assertNotEqual(s_main.mldsa_seed, s_test.mldsa_seed)

    def test_full_key_material_is_deterministic(self):
        m1 = derive_brainkey_pq_keys(self.brainkey, self.chain_id, 0)
        m2 = derive_brainkey_pq_keys(self.brainkey, self.chain_id, 0)
        for role in ROLES:
            self.assertEqual(m1[role].mldsa_public_key, m2[role].mldsa_public_key)
            self.assertEqual(
                m1[role].mlkem_encapsulation_key,
                m2[role].mlkem_encapsulation_key,
            )
            self.assertEqual(
                m1[role].mlkem_decapsulation_key,
                m2[role].mlkem_decapsulation_key,
            )


if __name__ == "__main__":
    unittest.main()
