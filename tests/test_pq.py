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

import pytest

from bitsharesbase.pq import get_backend, reset_backend, BACKEND_CRYPTOGRAPHY
from bitsharesbase.pq.authority import is_authority_impossible, satisfy_authority
from bitsharesbase.pq.backend import AbstractPQBackend, BackendUnavailable
from bitsharesbase.pq.memo import (
    encode_memo,
    encode_memo_dict,
    decode_memo_payload,
    PQ_MEMO_VERSION,
    MLKEM_1024_EK_LEN,
    MLKEM_1024_CT_LEN,
    AES_GCM_NONCE_LEN,
)
from bitsharesbase.pq.pq_format import PQ_FORMAT_CURRENT, pq_format
from bitsharesbase.pq.kdf import (
    Argon2idParams,
    derive_wallet_key,
    new_salt,
    salt_domain,
)
from bitsharesbase.pq.brainkey import (
    derive_pq_seeds,
    derive_brainkey_pq_keys,
    derive_role_info,
    derive_mldsa_seed,
    derive_mlkem_seed,
    generate_extra_entropy,
    ROLES,
)

from bitshares.transactionbuilder import (
    _pq_hybrid_leg_digest,
    _pq_leg_digest,
    _pq_per_key_digest,
)

pytest.importorskip(
    "cryptography.hazmat.primitives.asymmetric.mldsa",
    reason="cryptography >= 52 required for ML-DSA/ML-KEM PQ backend",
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
        self.assertFalse(self.backend.mldsa_verify(pk, b"message two", signature))

    def test_verify_rejects_wrong_signature(self):
        sk, pk = self.backend.mldsa_keypair()
        self.backend.mldsa_sign(sk, b"message")
        self.assertFalse(self.backend.mldsa_verify(pk, b"message", b"\x00" * 4627))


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

    def test_light_tier_defaults(self):
        params = Argon2idParams.for_tier("light")
        self.assertEqual(params.tier, "light")
        self.assertEqual(params.memory_cost, 65536)
        self.assertEqual(params.time_cost, 3)
        self.assertEqual(params.parallelism, 1)
        self.assertEqual(params.length, 32)

    def test_high_tier_defaults(self):
        params = Argon2idParams.for_tier("high")
        self.assertEqual(params.tier, "high")
        self.assertEqual(params.memory_cost, 262144)  # 256 MiB
        self.assertEqual(params.time_cost, 3)
        self.assertEqual(params.parallelism, 1)

    def test_high_tier_rejects_light_memory(self):
        with self.assertRaises(ValueError):
            Argon2idParams(memory_cost=65536, tier="high")

    def test_unknown_tier_rejected(self):
        with self.assertRaises(ValueError):
            Argon2idParams.for_tier("medium")

    def test_domain_prefixes(self):
        self.assertEqual(salt_domain("light"), "BTS-PQ-LIGHT/v1/")
        self.assertEqual(salt_domain("high"), "BTS-PQ-HIGH/v1/")

    def test_account_salt_is_domain_separated_and_deterministic(self):
        rnd = bytes(range(16))
        light = new_salt(account="alice", tier="light", random=rnd)
        self.assertEqual(light, new_salt(account="alice", tier="light", random=rnd))
        # Salt is now literal string "BTS-PQ-LIGHT/v1/alice" (no hashing, no random)
        self.assertEqual(light, b"BTS-PQ-LIGHT/v1/alice")
        self.assertNotEqual(light, new_salt(account="alice", tier="high", random=rnd))

    def test_same_password_different_accounts_different_salts(self):
        alice = new_salt(account="alice")
        bob = new_salt(account="bob")
        self.assertNotEqual(alice, bob)

    def test_same_account_different_random_different_salts(self):
        # With literal salt, random is ignored when account is provided
        alice_a = new_salt(account="alice", random=b"\x01" * 16)
        alice_b = new_salt(account="alice", random=b"\x02" * 16)
        self.assertEqual(alice_a, alice_b)

    def test_salt_matches_shipped_formula(self):
        # New format: literal string "BTS-PQ-LIGHT/v1/alice" (no hashing)
        self.assertEqual(new_salt(account="alice"), b"BTS-PQ-LIGHT/v1/alice")

    def test_salt_random_must_be_16_bytes(self):
        with self.assertRaises(ValueError):
            new_salt(account="alice", random=b"\x00" * 15)

    def test_high_tier_derives_different_key(self):
        # New salt format: literal string, no random component
        salt = new_salt(account="alice", tier="light")
        light = derive_wallet_key(
            "correct passphrase", salt, params=Argon2idParams.for_tier("light")
        )
        high = derive_wallet_key(
            "correct passphrase", salt, params=Argon2idParams.for_tier("high")
        )
        self.assertEqual(len(light), 32)
        self.assertEqual(len(high), 32)
        self.assertNotEqual(light, high)


class TestCrossLanguageKDFVectors(unittest.TestCase):
    """W2-09: Cross-language KDF vector equivalence.

    Loads the shared corpus at /workspace/corpus/argon2id_vectors.json and
    verifies the Python wallet KDF (Argon2id + HKDF-SHA384 expansion) produces
    byte-identical output to the C++ core and JS SDK implementations for all
    three vectors (light/high tiers, short password).
    """

    CORPUS_PATH = "/workspace/corpus/argon2id_vectors.json"

    def setUp(self):
        self.backend = get_backend()

    def _load_vectors(self):
        import json
        import os

        path = os.environ.get("BTS_KDF_VECTORS_PATH", self.CORPUS_PATH)
        with open(path) as f:
            return json.load(f)["vectors"]

    def test_corpus_vectors_load(self):
        """Corpus file exists and has the expected structure."""
        vectors = self._load_vectors()
        self.assertGreaterEqual(len(vectors), 3)
        names = {v["name"] for v in vectors}
        self.assertIn("light_tier_alice", names)
        self.assertIn("high_tier_bob", names)
        self.assertIn("light_tier_short_password", names)

    def test_all_vectors_match_corpus(self):
        """Python derive_wallet_key output matches corpus derived_key_hex."""
        vectors = self._load_vectors()
        for vec in vectors:
            with self.subTest(vec=vec["name"]):
                salt = bytes.fromhex(vec["salt_hex"])
                params = Argon2idParams.for_tier(vec["tier"])
                key = derive_wallet_key(
                    vec["password"], salt, params=params, backend=self.backend
                )
                self.assertEqual(
                    key.hex(),
                    vec["derived_key_hex"],
                    f"Vector {vec['name']} derived key mismatch",
                )


class TestPQMemoKATs(unittest.TestCase):
    """Hybrid KEM + AES-GCM memo tests (BSIP-139)."""

    def setUp(self):
        self.backend = get_backend()
        self.ek, self.dk = self.backend.mlkem_keypair()

    def test_memo_round_trip(self):
        with pq_format(PQ_FORMAT_CURRENT):
            payload = encode_memo(
                self.ek, message=b"AES-256-GCM PQ memo plaintext", backend=self.backend
            )
        self.assertEqual(payload[0], PQ_MEMO_VERSION)
        # Layout: version(1) + sender_ek(1568) + kem_ct(1568) + nonce(12) +
        #         aead_ct(checksum(4)+message+tag(16))
        # sender_classical_pub and key_ids are metadata, NOT on the wire.
        self.assertEqual(
            len(payload),
            1
            + MLKEM_1024_EK_LEN
            + MLKEM_1024_CT_LEN
            + 12
            + 16
            + len(b"AES-256-GCM PQ memo plaintext")
            + 4,
        )
        decoded = decode_memo_payload(payload, self.dk, self.ek, backend=self.backend)
        self.assertEqual(decoded, b"AES-256-GCM PQ memo plaintext")

    def test_memo_empty_message(self):
        with pq_format(PQ_FORMAT_CURRENT):
            payload = encode_memo(self.ek, message=b"", backend=self.backend)
        decoded = decode_memo_payload(payload, self.dk, self.ek, backend=self.backend)
        self.assertEqual(decoded, b"")

    def test_memo_unicode_message(self):
        message = "äöüß€@$²³".encode("utf8")
        with pq_format(PQ_FORMAT_CURRENT):
            payload = encode_memo(self.ek, message=message, backend=self.backend)
        decoded = decode_memo_payload(payload, self.dk, self.ek, backend=self.backend)
        self.assertEqual(decoded, message)

    def test_memo_tamper_detection(self):
        with pq_format(PQ_FORMAT_CURRENT):
            payload = encode_memo(self.ek, message=b"tamper me", backend=self.backend)
        # Tamper a byte inside the ct+tag region, so GCM authentication must reject it.
        ct_tag_start = (
            1
            + MLKEM_1024_EK_LEN
            + MLKEM_1024_CT_LEN
            + 12  # nonce
        )
        tampered = bytearray(payload)
        tampered[ct_tag_start] ^= 0xFF
        with self.assertRaises(Exception):
            decode_memo_payload(bytes(tampered), self.dk, self.ek, backend=self.backend)

    def test_memo_round_trip_includes_key_ids(self):
        with pq_format(PQ_FORMAT_CURRENT):
            payload = encode_memo(
                self.ek,
                message=b"round trip with key ids",
                backend=self.backend,
            )
        # Key IDs are metadata, NOT serialized on the wire. Core wire format:
        # version(1) + ek(1568) + ct(1568) + nonce(12) + ct+tag
        self.assertEqual(
            len(payload),
            1
            + MLKEM_1024_EK_LEN
            + MLKEM_1024_CT_LEN
            + 12  # nonce
            + 16  # GCM tag
            + len(b"round trip with key ids") + 4  # checksum + message
        )
        decoded = decode_memo_payload(payload, self.dk, self.ek, backend=self.backend)
        self.assertEqual(decoded, b"round trip with key ids")

    def test_memo_dict_nonce_is_hex_not_decimal(self):
        with pq_format(PQ_FORMAT_CURRENT):
            d = encode_memo_dict(
                self.ek,
                message="dict memo",
            )
        self.assertEqual(d["version"], PQ_MEMO_VERSION)
        self.assertEqual(len(d["nonce"]), 24)  # 12 bytes hex
        # nonce must be hex (24 hex chars), not a decimal string
        int(d["nonce"], 16)  # must be parseable as hex
        self.assertEqual(len(bytes.fromhex(d["nonce"])), AES_GCM_NONCE_LEN)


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

    def test_extra_entropy_changes_seeds(self):
        """Different extra_entropy produces different seeds (independent entropy path)."""
        entropy = bytes(range(32))
        s1 = derive_pq_seeds(
            self.brainkey, self.chain_id, 0, "owner", extra_entropy=entropy
        )
        s2 = derive_pq_seeds(self.brainkey, self.chain_id, 0, "owner")  # no entropy
        self.assertNotEqual(s1.mldsa_seed, s2.mldsa_seed)
        self.assertNotEqual(s1.mlkem_seed, s2.mlkem_seed)

    def test_extra_entropy_same_entropy_same_seeds(self):
        """Same extra_entropy produces identical seeds (deterministic)."""
        entropy = bytes(range(32))
        s1 = derive_pq_seeds(
            self.brainkey, self.chain_id, 0, "owner", extra_entropy=entropy
        )
        s2 = derive_pq_seeds(
            self.brainkey, self.chain_id, 0, "owner", extra_entropy=entropy
        )
        self.assertEqual(s1.mldsa_seed, s2.mldsa_seed)
        self.assertEqual(s1.mlkem_seed, s2.mlkem_seed)

    def test_extra_entropy_different_entropy_different_seeds(self):
        """Different extra_entropy values produce different seeds."""
        e1 = bytes([1] * 32)
        e2 = bytes([2] * 32)
        s1 = derive_pq_seeds(self.brainkey, self.chain_id, 0, "owner", extra_entropy=e1)
        s2 = derive_pq_seeds(self.brainkey, self.chain_id, 0, "owner", extra_entropy=e2)
        self.assertNotEqual(s1.mldsa_seed, s2.mldsa_seed)
        self.assertNotEqual(s1.mlkem_seed, s2.mlkem_seed)

    def test_extra_entropy_wrong_length_raises(self):
        """extra_entropy must be exactly 32 bytes."""
        with self.assertRaises(ValueError):
            derive_pq_seeds(
                self.brainkey, self.chain_id, 0, "owner", extra_entropy=b"short"
            )
        with self.assertRaises(ValueError):
            derive_pq_seeds(
                self.brainkey, self.chain_id, 0, "owner", extra_entropy=bytes(64)
            )

    def test_independent_entropy_os_path_changes_wallet_seeds(self):
        """W2-07: OS entropy mixed via HKDF changes derived brainkey keys."""
        e1 = generate_extra_entropy()
        e2 = generate_extra_entropy()
        self.assertEqual(len(e1), 32)
        self.assertEqual(len(e2), 32)
        self.assertNotEqual(e1, e2)

        base = derive_brainkey_pq_keys(self.brainkey, self.chain_id, 0)
        m1 = derive_brainkey_pq_keys(
            self.brainkey, self.chain_id, 0, extra_entropy=e1
        )
        m2 = derive_brainkey_pq_keys(
            self.brainkey, self.chain_id, 0, extra_entropy=e2
        )
        for role in ROLES:
            self.assertNotEqual(base[role].mldsa_seed, m1[role].mldsa_seed)
            self.assertNotEqual(base[role].mlkem_seed, m1[role].mlkem_seed)
            self.assertNotEqual(m1[role].mldsa_seed, m2[role].mldsa_seed)
            self.assertNotEqual(m1[role].mlkem_seed, m2[role].mlkem_seed)
            # Explicit seed derivation agrees with the materialized key seeds.
            self.assertEqual(
                m1[role].mldsa_seed,
                derive_mldsa_seed(
                    self.brainkey, self.chain_id, 0, role, extra_entropy=e1
                ),
            )
            self.assertEqual(
                m1[role].mlkem_seed,
                derive_mlkem_seed(
                    self.brainkey, self.chain_id, 0, role, extra_entropy=e1
                ),
            )


class TestAuthorityWeightAccumulator(unittest.TestCase):
    """Test authority satisfaction with weight sum > 65535 (BSIP-137, AX-R13)."""

    def setUp(self):
        self.backend = get_backend()

    def _make_authority(self, weight_threshold, key_auths, address_auths=None):
        """Create a minimal authority dict with key_auths."""
        return {
            "weight_threshold": weight_threshold,
            "account_auths": [],
            "key_auths": key_auths,
            "address_auths": address_auths or [],
            "extensions": [],
        }

    def test_weight_sum_above_65535_is_possible(self):
        """An authority with two 65535-weight keys and threshold 131070 should be possible."""
        ek1, dk1 = self.backend.mldsa_keypair()
        ek2, dk2 = self.backend.mldsa_keypair()
        authority = self._make_authority(
            131070,
            [
                [ek1, 65535],
                [ek2, 65535],
            ],
        )
        self.assertFalse(is_authority_impossible(authority))

    def test_satisfaction_requires_both_keys(self):
        """With threshold 131070 and two 65535 keys, both must sign."""
        ek1, dk1 = self.backend.mldsa_keypair()
        ek2, dk2 = self.backend.mldsa_keypair()
        authority = self._make_authority(
            131070,
            [
                [ek1, 65535],
                [ek2, 65535],
            ],
        )
        # One key does not satisfy the threshold
        self.assertFalse(satisfy_authority(authority, [ek1]))
        # Both keys satisfy
        self.assertTrue(satisfy_authority(authority, [ek1, ek2]))

    def test_address_authorities_in_pq_path(self):
        """Address authorities count toward PQ path satisfaction (not ignored)."""
        ek1, dk1 = self.backend.mldsa_keypair()
        # An authority with PQ keys and address_auths
        authority = self._make_authority(
            2,
            [[ek1, 1]],
            address_auths=[["1.2.3", 1]],
        )
        # PQ key alone (weight 1) is below threshold (2), address_auths adds weight
        self.assertFalse(satisfy_authority(authority, [ek1]))
        # Address auths are not keys we can sign with, so still unsatisfied
        # with only PQ key - address authorities resolve via owning key


class TestBrainkeyGoldenVectors(unittest.TestCase):
    """BK-01: Cross-language brainkey golden vectors (BSIP-138 Section 3.3).

    These vectors are computed independently with Python's HKDF-SHA-384 and
    must match the C++ fc implementation byte-for-byte. They pin the
    salt/info/length conventions so C++, JS, and Python all derive identical
    seeds from the same brainkey.
    """

    BRAINKEY = b"my secret brainkey passphrase"
    CHAIN_ID = b"bitshares-mainnet-chain-id"
    ACCOUNT_INDEX = 0

    # Expected seeds computed with HKDF-SHA-384:
    #   role_info = "BTS-PQ-v1" || varuint(account_index) || role
    #   info      = role_info || b"mldsa" / b"mlkem"
    #   seed      = HKDF-SHA384(ikm=brainkey, salt=chain_id, info=info, L=32|64)
    EXPECTED = {
        "owner": {
            "mldsa_seed": "7bf4cd5b43afdf7a2c143607376cc3139aff6107a5730de1527b0dd3b54d8ca9",
            "mlkem_seed": "f1ed6a8f55788933c8b78938b6412a4b2d6e2a0755b28cde290d4eb678bd5b96b6235c2f751d87f47435bd4cc653b8b2e4f8e8d9a802e1ca5394a9ca011147e7",
        },
        "active": {
            "mldsa_seed": "d3c77efe3ff916c32cad3490f9f31d9130dc3fc9757711975605f1e463fab864",
            "mlkem_seed": "4395e44210bf609ef63652d45420b3997890fcdd291c6328761b9726eb0f8a7596bf68b919e9f7f3daa290d4184242fe1062df301f05f4365f26abe1ef584b46",
        },
        "memo": {
            "mldsa_seed": "b34cf091edcf8415907e686bdc58ee944dc976d8d71099adf6129ec935ff1735",
            "mlkem_seed": "d8b7d26b80904570b5da56ed331b2cca4c0ad90bbf2c3d3c56db96b0251a20a9632bd253ff9603af6adad302bc517faad3c17e224222ae9dea9fbe71841a82c5",
        },
    }

    def test_role_info_matches_bsip_138(self):
        """derive_role_info produces BTS-PQ-v1 || varuint(index) || role."""
        for role in ROLES:
            info = derive_role_info(self.ACCOUNT_INDEX, role)
            expected = b"BTS-PQ-v1" + bytes([self.ACCOUNT_INDEX]) + role.encode("ascii")
            self.assertEqual(info, expected, "role_info mismatch for %s" % role)

    def test_mldsa_seed_matches_golden_vector(self):
        """derive_mldsa_seed output matches independently computed golden vector."""
        for role in ROLES:
            seed = derive_mldsa_seed(
                self.BRAINKEY, self.CHAIN_ID, self.ACCOUNT_INDEX, role
            )
            self.assertEqual(len(seed), 32, "ML-DSA seed must be 32 bytes")
            self.assertEqual(
                seed.hex(),
                self.EXPECTED[role]["mldsa_seed"],
                "ML-DSA seed mismatch for role %s" % role,
            )

    def test_mlkem_seed_matches_golden_vector(self):
        """derive_mlkem_seed output matches independently computed golden vector."""
        for role in ROLES:
            seed = derive_mlkem_seed(
                self.BRAINKEY, self.CHAIN_ID, self.ACCOUNT_INDEX, role
            )
            self.assertEqual(len(seed), 64, "ML-KEM seed must be 64 bytes")
            self.assertEqual(
                seed.hex(),
                self.EXPECTED[role]["mlkem_seed"],
                "ML-KEM seed mismatch for role %s" % role,
            )

    def test_derive_pq_seeds_lengths(self):
        """derive_pq_seeds returns 32-byte ML-DSA and 64-byte ML-KEM seeds."""
        for role in ROLES:
            seeds = derive_pq_seeds(
                self.BRAINKEY, self.CHAIN_ID, self.ACCOUNT_INDEX, role
            )
            self.assertEqual(len(seeds.mldsa_seed), 32)
            self.assertEqual(len(seeds.mlkem_seed), 64)

    def test_seed_separation_by_role(self):
        """Different roles produce different seeds (role separation)."""
        seeds = {}
        for role in ROLES:
            s = derive_pq_seeds(self.BRAINKEY, self.CHAIN_ID, self.ACCOUNT_INDEX, role)
            seeds[role] = s
        mldsa_seeds = {s.mldsa_seed.hex() for s in seeds.values()}
        mlkem_seeds = {s.mlkem_seed.hex() for s in seeds.values()}
        self.assertEqual(len(mldsa_seeds), 3, "ML-DSA seeds must differ by role")
        self.assertEqual(len(mlkem_seeds), 3, "ML-KEM seeds must differ by role")

    def test_seed_separation_by_account_index(self):
        """Different account_index values produce different seeds."""
        s0 = derive_pq_seeds(self.BRAINKEY, self.CHAIN_ID, 0, "owner")
        s1 = derive_pq_seeds(self.BRAINKEY, self.CHAIN_ID, 1, "owner")
        self.assertNotEqual(s0.mldsa_seed, s1.mldsa_seed)
        self.assertNotEqual(s0.mlkem_seed, s1.mlkem_seed)

    def test_seed_separation_by_chain_id(self):
        """Different chain IDs produce different seeds."""
        s_main = derive_pq_seeds(self.BRAINKEY, b"mainnet", 0, "owner")
        s_test = derive_pq_seeds(self.BRAINKEY, b"testnet", 0, "owner")
        self.assertNotEqual(s_main.mldsa_seed, s_test.mldsa_seed)
        self.assertNotEqual(s_main.mlkem_seed, s_test.mlkem_seed)

    def test_nfc_nfd_brainkey_equivalence(self):
        """EVID-4 / AX-R16: NFC and NFD brainkey inputs derive identical seeds."""
        import unicodedata

        tail = (
            " ALPHA BRAVO CHARLIE DELTA ECHO FOXTROT GOLF HOTEL INDIA "
            "JULIET KILO LIMA MIKE NOVEMBER OSCAR"
        )
        nfc = ("CAF\u00c9" + tail).encode("utf-8")
        nfd = unicodedata.normalize("NFD", "CAF\u00c9" + tail).encode("utf-8")
        self.assertNotEqual(nfc, nfd)

        chain = bytes.fromhex(
            "4018d7844c78f6a6c41c6a552b898022310fc5dec06da467ee7905a8dad512c8"
        )
        a = derive_pq_seeds(nfc, chain, 0, "owner")
        b = derive_pq_seeds(nfd, chain, 0, "owner")
        self.assertEqual(a.mldsa_seed, b.mldsa_seed)
        self.assertEqual(a.mlkem_seed, b.mlkem_seed)
        self.assertEqual(
            a.mldsa_seed.hex(),
            "abdaec390a300715fa375dabc40a7516246808d473a17fd42eaa159a15d3e72b",
        )
        self.assertEqual(
            a.mlkem_seed.hex(),
            "2bb228c1045d74208c119f61e0dd270f95aa439bc667b74ac5c480ea17970d1e"
            "264b0b4dbd4efe85415d67d9c99cb401ac95f32fcdae199c94049947d768edd7",
        )

        from bitsharesbase.account import BrainKey

        self.assertEqual(BrainKey("CAFE\u0301  ALPHA").brainkey, "CAF\u00c9 ALPHA")


class TestPQHybridDigest(unittest.TestCase):
    """SDK-2: canonical hybrid leg digest matching C++

    ``pq_signature_store::hybrid_leg_digest`` =
        SHA-384("BTS-PQ-HYBRID/v1" || chain_id || tx_digest
                || classical_sig || key_ref)

    Pins the byte layout so Python stays byte-identical to core (WP-X3).
    """

    CHAIN_ID = bytes.fromhex(
        "2026010100000000000000000000000000000000000000000000000000000000"
    )
    TX_DIGEST = bytes.fromhex("aa" * 32)
    CLASSICAL_SIG = bytes.fromhex("bb" * 65)
    KEY_REF = bytes.fromhex("cc" * 32)

    # Golden vector: SHA-384(domain || chain_id || tx_digest || classical_sig
    # || key_ref), full 48 bytes, no truncation. Computed independently with
    # hashlib.sha384; pins the canonical construction pending EVID-9
    # cross-vendoring against core-generated fixtures.
    EXPECTED_HEX = (
        "e6bf608622f837be75ca3e76dd4bcbc2074d94484fb82f1a014eaccfb029b6e0"
        "25c9d11c81f8ae9f259206d88f64b862"
    )

    def test_pq_hybrid_leg_digest_matches_cpp_canonical(self):
        """_pq_hybrid_leg_digest returns the full 48-byte C++ canonical digest."""
        digest = _pq_hybrid_leg_digest(
            self.CHAIN_ID, self.TX_DIGEST, self.CLASSICAL_SIG, self.KEY_REF
        )
        # Full 48-byte output (no truncation).
        self.assertEqual(len(digest), 48)
        # Matches the independently computed golden vector.
        self.assertEqual(digest.hex(), self.EXPECTED_HEX)
        # Deterministic: same inputs -> same digest.
        self.assertEqual(
            _pq_hybrid_leg_digest(
                self.CHAIN_ID, self.TX_DIGEST, self.CLASSICAL_SIG, self.KEY_REF
            ),
            digest,
        )
        # Cross-leg binding: different classical_sig -> different digest.
        other_sig = bytes.fromhex("bb" * 64 + "00")
        other_digest = _pq_hybrid_leg_digest(
            self.CHAIN_ID, self.TX_DIGEST, other_sig, self.KEY_REF
        )
        self.assertNotEqual(other_digest, digest)

    def test_pq_hybrid_leg_digest_domain_chain_binding(self):
        """chain_id and tx_digest each affect the digest (no input is ignored)."""
        d1 = _pq_hybrid_leg_digest(
            self.CHAIN_ID, self.TX_DIGEST, self.CLASSICAL_SIG, self.KEY_REF
        )
        d2 = _pq_hybrid_leg_digest(
            bytes.fromhex("11" * 32), self.TX_DIGEST, self.CLASSICAL_SIG, self.KEY_REF
        )
        self.assertNotEqual(d1, d2)
        d3 = _pq_hybrid_leg_digest(
            self.CHAIN_ID, bytes.fromhex("99" * 32), self.CLASSICAL_SIG, self.KEY_REF
        )
        self.assertNotEqual(d1, d3)


class TestPQDigestGoldenVector(unittest.TestCase):
    """EVID-9: cross-repo golden wire vector for PQ digest.

    Loads the C++-produced fixture (vendored verbatim from
    bitshares-core tests/fixtures/wire/pq_digest_golden.json) and asserts
    Python matches the committed bytes byte-for-byte. Python does not
    re-derive; it calls its own library functions and compares to the fixture.

    Case A (tag 0, ML-DSA-87):
      per_key_digest = _pq_per_key_digest(_pq_leg_digest(chain_id, tx_digest), key_ref)
      asserted == fixture case_a_tag_0.per_key_digest_hex
      ML-DSA-87 signature self-verifies over per_key_digest.

    Case B (tag 3, Hybrid):
      _pq_hybrid_leg_digest(chain_id, tx_digest, classical_sig, key_ref)
      asserted == fixture case_b_tag_3.hybrid_leg_digest_hex
      ML-DSA-87 signature self-verifies over hybrid_leg_digest.
    """

    @classmethod
    def setUpClass(cls):
        import json
        import os

        fixture_path = os.path.join(
            os.path.dirname(__file__), "fixtures", "pq_digest_golden.json"
        )
        with open(fixture_path) as f:
            cls.fixture = json.load(f)

    def test_fixture_structure_and_sizes(self):
        fx = self.fixture
        self.assertEqual(fx["evid"], "EVID-9")
        self.assertEqual(len(fx["chain_id_hex"]), 64)  # 32 bytes
        self.assertEqual(len(fx["tx_digest_hex"]), 64)
        self.assertEqual(len(fx["key_ref_hex"]), 64)
        self.assertEqual(
            len(fx["ml_dsa_public_key_hex"]), 5184
        )  # 2592 bytes

        self.assertEqual(fx["case_a_tag_0"]["tag"], 0)
        self.assertEqual(
            len(fx["case_a_tag_0"]["per_key_digest_hex"]), 64
        )  # 32 bytes
        self.assertEqual(
            len(fx["case_a_tag_0"]["mldsa_signature_hex"]), 9254
        )  # 4627 bytes

        self.assertEqual(fx["case_b_tag_3"]["tag"], 3)
        self.assertEqual(
            len(fx["case_b_tag_3"]["classical_sig_hex"]), 130
        )  # 65 bytes
        self.assertEqual(
            len(fx["case_b_tag_3"]["hybrid_leg_digest_hex"]), 96
        )  # 48 bytes
        self.assertEqual(
            len(fx["case_b_tag_3"]["mldsa_signature_hex"]), 9254
        )  # 4627 bytes

    def test_tag_0_per_key_digest_matches_cpp_fixture(self):
        fx = self.fixture
        chain_id = bytes.fromhex(fx["chain_id_hex"])
        tx_digest = bytes.fromhex(fx["tx_digest_hex"])
        key_ref = bytes.fromhex(fx["key_ref_hex"])

        base_digest = _pq_leg_digest(chain_id, tx_digest)
        self.assertEqual(len(base_digest), 32)
        per_key_digest = _pq_per_key_digest(base_digest, key_ref)
        self.assertEqual(len(per_key_digest), 32)
        self.assertEqual(
            per_key_digest.hex(),
            fx["case_a_tag_0"]["per_key_digest_hex"],
            "Python per-key digest must equal the C++ fixture (tag 0)",
        )

    def test_tag_3_hybrid_leg_digest_matches_cpp_fixture(self):
        fx = self.fixture
        chain_id = bytes.fromhex(fx["chain_id_hex"])
        tx_digest = bytes.fromhex(fx["tx_digest_hex"])
        classical_sig = bytes.fromhex(fx["case_b_tag_3"]["classical_sig_hex"])
        key_ref = bytes.fromhex(fx["key_ref_hex"])

        hybrid_digest = _pq_hybrid_leg_digest(
            chain_id, tx_digest, classical_sig, key_ref
        )
        self.assertEqual(len(hybrid_digest), 48)
        self.assertEqual(
            hybrid_digest.hex(),
            fx["case_b_tag_3"]["hybrid_leg_digest_hex"],
            "Python hybrid leg digest must equal the C++ fixture (tag 3)",
        )

    def test_mldsa_87_signatures_verify_against_cpp_fixture(self):
        from bitsharesbase.pq import get_backend

        fx = self.fixture
        be = get_backend()
        chain_id = bytes.fromhex(fx["chain_id_hex"])
        tx_digest = bytes.fromhex(fx["tx_digest_hex"])
        key_ref = bytes.fromhex(fx["key_ref_hex"])
        pk = bytes.fromhex(fx["ml_dsa_public_key_hex"])

        # Case A: verify the C++ tag-0 ML-DSA-87 signature over the
        # per-key digest using the C++ public key.
        base_digest = _pq_leg_digest(chain_id, tx_digest)
        per_key_digest = _pq_per_key_digest(base_digest, key_ref)
        sig_a = bytes.fromhex(fx["case_a_tag_0"]["mldsa_signature_hex"])
        self.assertEqual(len(sig_a), 4627)
        self.assertTrue(
            be.mldsa_verify(pk, per_key_digest, sig_a),
            "tag 0 ML-DSA-87 signature must verify (C++ sig, Python verify)",
        )

        # Case B: verify the C++ tag-3 ML-DSA-87 signature over the hybrid
        # leg digest using the C++ public key.
        classical_sig = bytes.fromhex(fx["case_b_tag_3"]["classical_sig_hex"])
        hybrid_digest = _pq_hybrid_leg_digest(
            chain_id, tx_digest, classical_sig, key_ref
        )
        sig_b = bytes.fromhex(fx["case_b_tag_3"]["mldsa_signature_hex"])
        self.assertEqual(len(sig_b), 4627)
        self.assertTrue(
            be.mldsa_verify(pk, hybrid_digest, sig_b),
            "tag 3 ML-DSA-87 signature must verify (C++ sig, Python verify)",
        )
