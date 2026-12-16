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

import unittest

from bitsharesbase.objects import Permission
from bitsharesbase.pq.pq_format import PQ_FORMAT_CURRENT, pq_format
from bitsharesbase.pq.variants import KEY_TYPE_MLDSA_87, PublicKeyVariant

# ---------------------------------------------------------------------------
# Expected wire hex from core serialization_tests.cpp
# ---------------------------------------------------------------------------

# Classical-only authority: weight_threshold=1, key_auths={0x42*33: 1}
#   weight_threshold: 01 00 00 00
#   account_auths:    00 (empty map)
#   key_auths:        01 [42*33] 01 00  (1 entry, key 33 bytes, weight uint16=1)
#   address_auths:    00 (empty map)
CLASSICAL_ONLY_HEX = (
    "01000000"  # weight_threshold = 1
    + "00"  # account_auths: empty map
    + "01"  # key_auths: 1 entry
    + "42" * 33  # key: 33 bytes of 0x42
    + "0100"  # weight = 1 (uint16 LE)
    + "00"  # address_auths: empty map
)

# PQ-gated authority (current format): weight_threshold=1,
# pq_key_auths={ML-DSA-87(0x43*2592): 1}
#   weight_threshold: 01 00 00 00 00 00 00 00 (uint64 LE)
#   account_auths:    00 (empty map)
#   key_auths:        00 (empty map - PQ keys go in pq_key_auths)
#   address_auths:    00 (empty map)
#   pq_key_auths:     01 [00][43*2592] 01 00
PQ_GATED_HEX = (
    "0100000000000000"  # weight_threshold = 1 (uint64 LE)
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

    def test_pq_keys_refused_in_legacy_format(self):
        """PQ keys must not be silently dropped in legacy format."""
        pk = PublicKeyVariant((KEY_TYPE_MLDSA_87, bytes([0x43]) * 2592))
        with self.assertRaises(ValueError):
            Permission(
                weight_threshold=1,
                key_auths=[(pk, 1)],
            )

    def test_multi_key_authority_sorted_by_address(self):
        """Multi-key classical authority sorts key_auths by address (RIPEMD160(SHA512(key))),
        not by raw key bytes, matching core's flat_map ordering after R2-LC-02.

        KEY_A has higher raw bytes than KEY_B but a lower address, so raw-byte
        sort emits [KEY_B, KEY_A] while address sort emits [KEY_A, KEY_B].
        """
        # KEY_A: raw=022cbd... addr=3cd7ef...  (raw > KEY_B, addr < KEY_B)
        # KEY_B: raw=021c82... addr=9213ae...  (raw < KEY_A, addr > KEY_A)
        KEY_A = "022cbd97189a6f211e981fd0788e9c9a2a0b94f6eb2ec0a28258149afc019236d6"
        KEY_B = "021c820447d8d6a4c03da2925c9353c2afb14aa1ce2da9ecfd9800354bfbe3c3d6"

        # Input in raw-byte order (KEY_B, KEY_A); output must be address order (KEY_A, KEY_B).
        auth = Permission(
            weight_threshold=1,
            key_auths=[(KEY_B, 1), (KEY_A, 1)],
        )
        wire = bytes(auth)

        # Expected: weight_threshold=1 || account_auths=0 || key_auths=2 entries
        #   [KEY_A(33B) weight=1] [KEY_B(33B) weight=1] || address_auths=0
        EXPECTED_HEX = (
            "01000000"  # weight_threshold = 1 (uint32 LE)
            + "00"  # account_auths: empty map
            + "02"  # key_auths: 2 entries
            + KEY_A  # entry 1 key: 33 bytes (address order: KEY_A first)
            + "0100"  # entry 1 weight = 1 (uint16 LE)
            + KEY_B  # entry 2 key: 33 bytes
            + "0100"  # entry 2 weight = 1 (uint16 LE)
            + "00"  # address_auths: empty map
        )
        self.assertEqual(wire.hex(), EXPECTED_HEX)


if __name__ == "__main__":
    unittest.main()
