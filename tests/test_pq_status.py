# -*- coding: utf-8 -*-
"""Unit tests for bitsharesbase.pq.status (Spec v2.0 Sections 4.14 and 13.1).

Pure parsing functions — no node connection required. Mirrors JS pq-status.js.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_status.py -v
"""

from __future__ import annotations

import unittest

from bitsharesbase.pq.status import (
    HARDFORK_BTS_PQ_1_TIME,
    PQ_SCHEMES,
    compute_protection_status,
    compute_scheme_status,
    migration_class,
    parse_anchor_status,
    read_pq_parameters,
)


class TestReadPqParameters(unittest.TestCase):
    """read_pq_parameters extracts PQ fields from chain_parameters extensions."""

    def test_extensions_as_value_wrapper(self):
        """pq_gated wrapper: extensions.value contains the PQ fields."""
        params = {
            "extensions": {
                "value": {
                    "pq_serialization_active": True,
                    "pq_emergency_sunset": False,
                    "disabled_pq_schemes": 0,
                    "pq_authority_deadline": 0,
                    "pq_protected_profile_active": False,
                }
            }
        }
        result = read_pq_parameters(params)
        self.assertEqual(result["serialization_active"], True)
        self.assertEqual(result["emergency_sunset"], False)
        self.assertEqual(result["disabled_schemes"], 0)
        self.assertEqual(result["authority_deadline"], 0)
        self.assertEqual(result["protected_profile_active"], False)

    def test_extensions_bare_object(self):
        """Bare object: extensions contains the PQ fields directly."""
        params = {
            "extensions": {
                "pq_serialization_active": False,
                "pq_emergency_sunset": True,
                "disabled_pq_schemes": 0b111,
                "pq_authority_deadline": 1893456000,
                "pq_protected_profile_active": True,
            }
        }
        result = read_pq_parameters(params)
        self.assertEqual(result["serialization_active"], False)
        self.assertEqual(result["emergency_sunset"], True)
        self.assertEqual(result["disabled_schemes"], 0b111)
        self.assertEqual(result["authority_deadline"], 1893456000)
        self.assertEqual(result["protected_profile_active"], True)

    def test_missing_extensions(self):
        """No extensions field returns all defaults (False/0)."""
        params = {"other_field": 123}
        result = read_pq_parameters(params)
        self.assertEqual(result["serialization_active"], False)
        self.assertEqual(result["emergency_sunset"], False)
        self.assertEqual(result["disabled_schemes"], 0)
        self.assertEqual(result["authority_deadline"], 0)
        self.assertEqual(result["protected_profile_active"], False)

    def test_empty_dict(self):
        result = read_pq_parameters({})
        self.assertEqual(result["serialization_active"], False)
        self.assertEqual(result["disabled_schemes"], 0)

    def test_none_input(self):
        result = read_pq_parameters(None)
        self.assertEqual(result["serialization_active"], False)
        self.assertEqual(result["disabled_schemes"], 0)


class TestMigrationClass(unittest.TestCase):
    """migration_class returns classical-only before activation, and-hybrid after."""

    def test_before_activation(self):
        params = {"extensions": {"value": {"pq_serialization_active": False}}}
        self.assertEqual(migration_class(params), "classical-only")

    def test_after_activation(self):
        params = {"extensions": {"value": {"pq_serialization_active": True}}}
        self.assertEqual(migration_class(params), "and-hybrid")

    def test_no_extensions(self):
        self.assertEqual(migration_class({}), "classical-only")


class TestComputeSchemeStatus(unittest.TestCase):
    """compute_scheme_status returns per-scheme enablement from disabled bit mask."""

    def test_no_schemes_disabled(self):
        params = {"extensions": {"value": {"disabled_pq_schemes": 0}}}
        status = compute_scheme_status(params)
        self.assertEqual(status["disabled_bitmask"], 0)
        self.assertEqual(status["emergency_sunset"], False)
        self.assertEqual(status["serialization_active"], False)
        self.assertTrue(status["mldsa87"])
        # mldsa65 has implemented=False but is NOT disabled when bitmask is 0
        self.assertTrue(status["mldsa65"])
        self.assertTrue(status["slhdsa"])
        self.assertTrue(status["sha256_commitment"])

    def test_all_schemes_disabled(self):
        params = {"extensions": {"value": {"disabled_pq_schemes": 0xF}}}
        status = compute_scheme_status(params)
        self.assertEqual(status["disabled_bitmask"], 0xF)
        self.assertFalse(status["mldsa87"])
        self.assertFalse(status["slhdsa"])
        self.assertFalse(status["sha256_commitment"])

    def test_single_scheme_disabled(self):
        params = {"extensions": {"value": {"disabled_pq_schemes": 0b0001}}}
        status = compute_scheme_status(params)
        self.assertFalse(status["mldsa87"])
        self.assertTrue(status["slhdsa"])
        self.assertTrue(status["sha256_commitment"])

    def test_with_emergency_sunset(self):
        params = {
            "extensions": {
                "value": {
                    "disabled_pq_schemes": 0,
                    "pq_emergency_sunset": True,
                    "pq_serialization_active": True,
                }
            }
        }
        status = compute_scheme_status(params)
        self.assertTrue(status["emergency_sunset"])
        self.assertTrue(status["serialization_active"])


class TestComputeProtectionStatus(unittest.TestCase):
    """compute_protection_status returns per-account protected status."""

    def test_no_account_before_activation(self):
        params = {"extensions": {"value": {"pq_serialization_active": False}}}
        status = compute_protection_status(params, None)
        self.assertFalse(status["active"])
        self.assertFalse(status["protected"])
        self.assertEqual(status["class"], "classical-only")
        self.assertEqual(status["deadline"], 0)
        self.assertEqual(status["fork_time"], HARDFORK_BTS_PQ_1_TIME)
        self.assertIsNone(status["profile"])

    def test_after_activation(self):
        params = {"extensions": {"value": {"pq_serialization_active": True}}}
        status = compute_protection_status(params, None)
        self.assertEqual(status["class"], "and-hybrid")

    def test_with_protected_profile(self):
        params = {"extensions": {"value": {"pq_protected_profile_active": True}}}
        account = {
            "id": "1.2.123",
            "name": "alice",
            "protected_profile": {
                "owner_change_delay_sec": 86400,
                "recovery_contest_period_sec": 172800,
                "guardians": ["1.2.1", "1.2.2"],
                "vault_mode": True,
                "light_profile": False,
            },
        }
        status = compute_protection_status(params, account)
        self.assertEqual(status["account"], "1.2.123")
        self.assertTrue(status["protected"])
        self.assertIsNotNone(status["profile"])
        self.assertEqual(status["profile"]["owner_change_delay_sec"], 86400)
        self.assertEqual(status["profile"]["vault_mode"], True)


class TestParseAnchorStatus(unittest.TestCase):
    """parse_anchor_status handles bare hex, {value: ...}, Uint8Array, absent anchor."""

    def test_bare_hex_anchor(self):
        header = {
            "state_anchor": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2"
        }
        result = parse_anchor_status(header, 12345)
        self.assertTrue(result["active"])
        self.assertEqual(
            result["latest_anchor"],
            "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4e5f6a1b2",
        )
        self.assertEqual(result["anchor_block"], 12345)
        self.assertEqual(result["source"], "block_header")

    def test_value_wrapper_anchor(self):
        header = {"state_anchor": {"value": "deadbeef" * 8}}
        result = parse_anchor_status(header, 999)
        self.assertTrue(result["active"])
        self.assertEqual(result["latest_anchor"], "deadbeef" * 8)
        self.assertEqual(result["anchor_block"], 999)

    def test_bytes_anchor(self):
        header = {"state_anchor": bytes.fromhex("cafebeef" * 8)}
        result = parse_anchor_status(header, 555)
        self.assertTrue(result["active"])
        self.assertEqual(result["latest_anchor"], "cafebeef" * 8)

    def test_no_anchor(self):
        header = {}
        result = parse_anchor_status(header, 100)
        self.assertFalse(result["active"])
        self.assertIsNone(result["latest_anchor"])
        self.assertIsNone(result["anchor_block"])
        self.assertEqual(result["source"], "block_header")

    def test_none_header(self):
        result = parse_anchor_status(None, 100)
        self.assertFalse(result["active"])
        self.assertIsNone(result["latest_anchor"])


if __name__ == "__main__":
    unittest.main()
