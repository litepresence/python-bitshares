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
    + "00"       # account_auths: empty map
    + "01"       # key_auths: 1 entry
    + "42" * 33  # key: 33 bytes of 0x42
    + "0100"     # weight = 1 (uint16 LE)
    + "00"       # address_auths: empty map
)

# PQ-gated authority (current format): weight_threshold=1,
# pq_key_auths={ML-DSA-87(0x43*2592): 1}
#   weight_threshold: 01 00 00 00
#   account_auths:    00 (empty map)
#   key_auths:        00 (empty map - PQ keys go in pq_key_auths)
#   address_auths:    00 (empty map)
#   pq_key_auths:     01 [00][43*2592] 01 00
PQ_GATED_HEX = (
    "01000000"  # weight_threshold = 1
    + "00"        # account_auths: empty map
    + "00"        # key_auths: empty map
    + "00"        # address_auths: empty map
    + "01"        # pq_key_auths: 1 entry
    + "00"        # PQ key tag = 0 (ML-DSA-87)
    + "43" * 2592  # PQ key data: 2592 bytes of 0x43
    + "0100"      # weight = 1 (uint16 LE)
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
        pk = PublicKeyVariant(
            (KEY_TYPE_MLDSA_87, bytes([0x43]) * 2592)
        )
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
        pk = PublicKeyVariant(
            (KEY_TYPE_MLDSA_87, bytes([0x43]) * 2592)
        )
        with self.assertRaises(ValueError):
            Permission(
                weight_threshold=1,
                key_auths=[(pk, 1)],
            )


if __name__ == "__main__":
    unittest.main()
