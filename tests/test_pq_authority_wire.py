# -*- coding: utf-8 -*-
"""PY-10: Authority wire bytes golden fixture tests.

Compare ``Permission`` output against core ``serialization_tests`` hex for the
same authority in both classical-only and PQ-gated formats.

Core's ``serialization_tests.cpp`` produces these authorities (see
``authority_variant_serialization_test``):
  - Classical-only: weight_threshold=1, one key (0x42*33 bytes, weight=1)
  - PQ-gated: weight_threshold=1, one ML-DSA-87 key (0x43*2592 bytes, weight=1)

Wire format (core's FC_REFLECT order):
  weight_threshold(uint32) || account_auths(map) || key_auths(map) ||
  address_auths(map) || [pq_key_auths(map) in current format only]

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_authority_wire.py -v
"""

from __future__ import annotations

import json
import os
import unittest

from bitsharesbase.objects import Permission
from bitsharesbase.pq.pq_format import PQ_FORMAT_CURRENT, pq_format
from bitsharesbase.pq.variants import KEY_TYPE_MLDSA_87, PublicKeyVariant

# Vendored wire corpus, identical to bitshares-js/test/fixtures/wire/cases.json.
FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "fixtures", "wire", "cases.json"
)


def load_case(case_id: int) -> dict:
    """Return the case dict with the given ``id`` from the wire corpus."""
    with open(FIXTURE_PATH) as f:
        cases = json.load(f)["cases"]
    for case in cases:
        if case["id"] == case_id:
            return case
    raise AssertionError("case id %d not found in %s" % (case_id, FIXTURE_PATH))

# ---------------------------------------------------------------------------
# Expected wire hex from core serialization_tests.cpp
# ---------------------------------------------------------------------------

# Classical-only authority: weight_threshold=1, key_auths={0x42*33: 1}
#   weight_threshold: 01 00 00 00 (uint32)
#   account_auths:    00 (empty map)
#   key_auths:        01 [42*33] 01 00  (1 entry, key 33 bytes, weight uint16=1)
#   address_auths:    00 (empty map)
#   pq_key_auths:     00 (empty map in legacy format - fc::pq_gated emits zero bytes)
CLASSICAL_ONLY_HEX = (
    "01000000"  # weight_threshold = 1 (uint32 LE)
    + "00"  # account_auths: empty map
    + "01"  # key_auths: 1 entry
    + "42" * 33  # key: 33 bytes of 0x42
    + "0100"  # weight = 1 (uint16 LE)
    + "00"  # address_auths: empty map
    # pq_key_auths is pq_gated and emits zero bytes in legacy format
)

# PQ-gated authority (current format): weight_threshold=1,
# pq_key_auths={ML-DSA-87(0x43*2592): 1}
#   weight_threshold: 01 00 00 00 (uint32 LE) - single format uses uint32
#   account_auths:    00 (empty map)
#   key_auths:        00 (empty map - PQ keys go in pq_key_auths)
#   address_auths:    00 (empty map)
#   pq_key_auths:     01 [00][43*2592] 01 00
PQ_GATED_HEX = (
    "01000000"  # weight_threshold = 1 (uint32 LE)
    + "00"  # account_auths: empty map
    + "00"  # key_auths: empty map
    + "00"  # address_auths: empty map
    + "01"  # pq_key_auths: 1 entry
    + "00"  # PQ key tag = 0 (ML-DSA-87)
    + "43" * 2592  # PQ key data: 2592 bytes of 0x43
    + "0100"  # weight = 1 (uint16 LE)
)


class TestAuthorityWireBytes(unittest.TestCase):
    """Golden wire bytes for Permission serialization."""

    def test_classical_only_authority_wire_bytes(self):
        """Classical-only authority serializes to expected hex."""
        auth = Permission(
            weight_threshold=1,
            key_auths=[("42" * 33, 1)],  # hex-encoded 33-byte key
        )
        wire = bytes(auth)
        self.assertEqual(wire.hex(), CLASSICAL_ONLY_HEX)

    def test_pq_gated_authority_wire_bytes(self):
        """PQ-gated authority serializes to expected hex in current format."""
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x43]) * 2592))
        with pq_format(PQ_FORMAT_CURRENT):
            auth = Permission(
                weight_threshold=1,
                key_auths=[(pk, 1)],
            )
            wire = bytes(auth)
        self.assertEqual(wire.hex(), PQ_GATED_HEX)

    def test_classical_only_round_trip(self):
        """Classical-only authority produces stable hex."""
        auth = Permission(
            weight_threshold=1,
            key_auths=[("42" * 33, 1)],
        )
        wire = bytes(auth)
        auth2 = Permission(
            weight_threshold=1,
            key_auths=[("42" * 33, 1)],
        )
        self.assertEqual(bytes(auth2).hex(), wire.hex())

    def test_pq_keys_emit_zero_bytes_in_legacy_format(self):
        """PQ keys in legacy format emit zero bytes for the gated field."""
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x43]) * 2592))
        auth = Permission(
            weight_threshold=1,
            key_auths=[(pk, 1)],
        )
        wire = bytes(auth)
        # Legacy: weight(4) + account_auths(1) + key_auths(1) +
        # address_auths(1) = 7 bytes; pq_key_auths emits no bytes.
        self.assertEqual(len(wire), 7)
        self.assertEqual(wire.hex(), "01000000000000")

    def test_multi_key_authority_sorted_by_address_hash(self):
        """Multi-key classical authority sorts key_auths by address hash
        (ripemd160(sha512(key))), matching core's public_key_type::operator<.

        C++ (types.cpp:78-81, address.cpp:80-83) orders keys by address hash,
        NOT raw 33-byte public_key_data bytes. KEY_A and KEY_B are chosen so
        raw-byte order DIVERGES from address-hash order:

          - raw bytes:   KEY_B < KEY_A  (0x1c < 0x2c at byte 1)
          - address hash: KEY_A < KEY_B

        Python must therefore emit [KEY_A, KEY_B] (address-hash order), which
        is what C++ serializes on the wire.
        """
        # KEY_A: raw=022cbd...   (raw > KEY_B, but addr_hash(KEY_A) < addr_hash(KEY_B))
        # KEY_B: raw=021c82...   (raw < KEY_A, but addr_hash(KEY_B) > addr_hash(KEY_A))
        KEY_A = "022cbd97189a6f211e981fd0788e9c9a2a0b94f6eb2ec0a28258149afc019236d6"
        KEY_B = "021c820447d8d6a4c03da2925c9353c2afb14aa1ce2da9ecfd9800354bfbe3c3d6"

        # Input in address order (KEY_A, KEY_B); output must be address-hash
        # order (KEY_A first), NOT raw-byte order (KEY_B first).
        auth = Permission(
            weight_threshold=1,
            key_auths=[(KEY_A, 1), (KEY_B, 1)],
        )
        wire = bytes(auth)

        # Expected: weight_threshold=1 || account_auths=0 || key_auths=2 entries
        #   [KEY_A(33B) weight=1] [KEY_B(33B) weight=1] || address_auths=0 || pq_key_auths=0
        EXPECTED_HEX = (
            "01000000"  # weight_threshold = 1 (uint32 LE)
            + "00"  # account_auths: empty map
            + "02"  # key_auths: 2 entries
            + KEY_A  # entry 1 key: 33 bytes (address-hash order: KEY_A first)
            + "0100"  # entry 1 weight = 1 (uint16 LE)
            + KEY_B  # entry 2 key: 33 bytes
            + "0100"  # entry 2 weight = 1 (uint16 LE)
            + "00"  # address_auths: empty map
            # pq_key_auths is pq_gated and emits zero bytes in legacy format
        )
        self.assertEqual(wire.hex(), EXPECTED_HEX)

    def test_case11_base58_pq_key_round_trip(self):
        """G1-ACC-3a case 11: base58 PQ key decodes to JS/core-identical wire.

        Reads case 11 (authority_with_pq_key_auths) from the vendored
        cases.json, decodes its base58 PQ key via PublicKeyVariant.from_object,
        builds a Permission in PQ_FORMAT_CURRENT, and asserts the wire hex
        equals the case's expected_hex (5206 chars, byte-identical to core/JS).
        """
        case = load_case(11)
        key_b58 = case["fields"]["pq_key_auths"][0][0]
        expected = case["expected_hex"]
        self.assertEqual(len(expected), 5206, "expected_hex must be 5206 chars")

        pk = PublicKeyVariant.from_object(key_b58)
        self.assertEqual(pk.type, KEY_TYPE_MLDSA_87)
        self.assertEqual(len(pk.data), 2592)
        # base58 -> variant -> base58 round-trips to the original string
        self.assertEqual(pk.to_public_key_string(), key_b58)

        with pq_format(PQ_FORMAT_CURRENT):
            auth = Permission(
                weight_threshold=case["fields"]["weight_threshold"],
                pq_key_auths=[(pk, 1)],
            )
            wire = bytes(auth)
        self.assertEqual(wire.hex(), expected)

    def test_case11_invalid_base58_key_rejected(self):
        """The pre-fix invalid case 11 key fails base58 decode.

        The old vendor key ``BTSMLD1234567890123456789012345678901234567890``
        contains base58-excluded ``0`` chars and is too short, so from_object
        must reject it (checksum / size), never silently emit wrong wire bytes.
        """
        bad_key = "BTSMLD1234567890123456789012345678901234567890"
        with self.assertRaises(ValueError):
            PublicKeyVariant.from_object(bad_key)


if __name__ == "__main__":
    unittest.main()
