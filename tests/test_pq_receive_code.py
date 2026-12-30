# -*- coding: utf-8 -*-
"""RK-3: receive-code codec tests (Python).

Exercises ``bitsharesbase.pq.receive_code`` against the shared golden vector
corpus produced by ``tooling/gen_receive_code_vectors.py``. The negative
vector ``kind`` drives the expected failure stage, so the JS suite can assert
the same matrix (Task 8 interop discipline).

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_receive_code.py -v
"""

from __future__ import annotations

import json
import os
import unittest

from bitsharesbase.pq import get_backend
from bitsharesbase.pq.address import derive_pq_address
from bitsharesbase.pq.receive_code import (
    RECEIVE_CODE_SIZE,
    export_receive_code,
    export_receive_code_text,
    import_receive_code_text,
    parse_receive_code,
    verify_receive_code,
)

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "build", "fixtures", "ka_receive_code_vectors.json"
)

# Expected failure stage per negative-vector kind. Structural problems fail at
# "parse"; a tampered identity key or mismatched target fails at "address";
# tampered memo key or signature fails at "signature".
EXPECTED_STAGE = {
    "tampered_pk": "address",
    "tampered_ek": "signature",
    "tampered_sig": "signature",
    "truncated": "parse",
    "wrong_tag": "parse",
    "wrong_version": "parse",
    "nonzero_flags": "parse",
    "address_mismatch": "address",
}


def load_vectors() -> dict:
    with open(FIXTURE_PATH) as f:
        return json.load(f)


class ReceiveCodeTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = load_vectors()

    # ---- parse ----------------------------------------------------------

    def test_parse_receive_code_valid(self):
        entry = self.vectors["valid"][0]
        code = bytes.fromhex(entry["full_binary"])
        parsed = parse_receive_code(code)
        self.assertEqual(parsed["version"], 1)
        self.assertEqual(parsed["flags"], 0)
        self.assertEqual(parsed["identity_pk"].hex(), entry["identity_pk"])
        self.assertEqual(parsed["memo_ek"].hex(), entry["memo_ek"])
        self.assertEqual(parsed["binding_sig"].hex(), entry["binding_sig"])
        self.assertEqual(parsed["address"], entry["address"])

    def test_parse_receive_code_wrong_size(self):
        code = bytes.fromhex(self.vectors["valid"][0]["full_binary"])
        self.assertEqual(len(code), RECEIVE_CODE_SIZE)
        with self.assertRaises(ValueError):
            parse_receive_code(code[:-1])
        with self.assertRaises(ValueError):
            parse_receive_code(code + b"\x00")

    def test_parse_receive_code_wrong_version(self):
        bad = next(n for n in self.vectors["negative"] if n["kind"] == "wrong_version")
        with self.assertRaises(ValueError):
            parse_receive_code(bytes.fromhex(bad["full_binary"]))

    def test_parse_receive_code_nonzero_flags(self):
        bad = next(n for n in self.vectors["negative"] if n["kind"] == "nonzero_flags")
        with self.assertRaises(ValueError):
            parse_receive_code(bytes.fromhex(bad["full_binary"]))

    def test_parse_receive_code_wrong_tag(self):
        bad = next(n for n in self.vectors["negative"] if n["kind"] == "wrong_tag")
        with self.assertRaises(ValueError):
            parse_receive_code(bytes.fromhex(bad["full_binary"]))

    # ---- verify: positive -------------------------------------------------

    def test_verify_receive_code_positive(self):
        for entry in self.vectors["valid"]:
            with self.subTest(case_id=entry["case_id"]):
                code = bytes.fromhex(entry["full_binary"])
                result = verify_receive_code(code, entry["address"])
                self.assertTrue(
                    result["ok"], "expected ok, got: %s" % result.get("reason")
                )
                self.assertEqual(result["memo_ek"].hex(), entry["memo_ek"])

    # ---- verify: negative (fail closed) ------------------------------------

    def test_verify_receive_code_negative(self):
        base_pk = bytes.fromhex(self.vectors["valid"][0]["identity_pk"])
        base_address = derive_pq_address(base_pk)
        for entry in self.vectors["negative"]:
            with self.subTest(case_id=entry["case_id"]):
                code = bytes.fromhex(entry["full_binary"])
                if entry["kind"] == "address_mismatch":
                    target = entry["address"]
                else:
                    target = base_address
                result = verify_receive_code(code, target)
                self.assertFalse(result["ok"], "expected rejection")
                self.assertIn("reason", result)
                self.assertTrue(result["reason"])
                self.assertEqual(
                    result["stage"],
                    EXPECTED_STAGE[entry["kind"]],
                    "failure stage must match the shared interop matrix",
                )

    def test_verify_receive_code_wrong_address(self):
        code = bytes.fromhex(self.vectors["valid"][0]["full_binary"])
        other_pk = bytes.fromhex(self.vectors["valid"][1]["identity_pk"])
        other_address = derive_pq_address(other_pk)
        result = verify_receive_code(code, other_address)
        self.assertFalse(result["ok"])
        self.assertEqual(result["stage"], "address")

    def test_verify_receive_code_never_raises_on_garbage(self):
        for garbage in (b"", b"\x00" * 100, None, "not bytes", 12345):
            with self.subTest(garbage=type(garbage).__name__):
                result = verify_receive_code(garbage, "bts1invalid")
                self.assertFalse(result["ok"])
                self.assertIn("stage", result)

    def test_verify_accepts_parsed_dict(self):
        entry = self.vectors["valid"][0]
        parsed = parse_receive_code(bytes.fromhex(entry["full_binary"]))
        result = verify_receive_code(parsed, entry["address"])
        self.assertTrue(result["ok"])

    # ---- export -----------------------------------------------------------

    def test_export_receive_code_round_trip(self):
        backend = get_backend()
        sk_seed, pk = backend.mldsa_keypair(seed=bytes([0x11] * 32))
        ek, _dk = backend.mlkem_keypair()
        # The codec must derive the same public key from the seed.
        self.assertEqual(backend.mldsa_get_public_key(sk_seed), pk)

        code = export_receive_code(sk_seed, ek)
        self.assertEqual(len(code), RECEIVE_CODE_SIZE)

        address = derive_pq_address(pk)
        result = verify_receive_code(code, address)
        self.assertTrue(result["ok"], "expected ok, got: %s" % result.get("reason"))
        self.assertEqual(result["memo_ek"], ek)

    def test_export_receive_code_text_round_trip(self):
        backend = get_backend()
        sk_seed, _pk = backend.mldsa_keypair(seed=bytes([0x22] * 32))
        ek, _dk = backend.mlkem_keypair()
        code = export_receive_code(sk_seed, ek)
        text = export_receive_code_text(code)
        self.assertNotIn("=", text)
        self.assertNotIn("+", text)
        self.assertNotIn("/", text)
        self.assertEqual(import_receive_code_text(text), code)

    def test_import_receive_code_text_rejects_standard_b64(self):
        with self.assertRaises(ValueError):
            import_receive_code_text("abc+def/ghijk=")
        with self.assertRaises(ValueError):
            import_receive_code_text(12345)

    def test_export_rejects_bad_ek_length(self):
        backend = get_backend()
        sk_seed, _pk = backend.mldsa_keypair(seed=bytes([0x33] * 32))
        with self.assertRaises(ValueError):
            export_receive_code(sk_seed, b"\x00" * 1567)


if __name__ == "__main__":
    unittest.main()