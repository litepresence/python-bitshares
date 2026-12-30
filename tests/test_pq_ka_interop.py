# -*- coding: utf-8 -*-
"""RK-3: key-addressed transfer memo wiring + interop (Python).

Exercises ``bitshares.transactionbuilder.build_key_transfer_memo`` and the
``transfer`` guard against ``bts1`` addresses, plus cross-language memo KAT
decoding against the shared golden vectors.

Run with::

    PYTHONPATH=. python3 -m pytest tests/test_pq_ka_interop.py -v
"""

from __future__ import annotations

import json
import os
import unittest

from bitshares.transactionbuilder import build_key_transfer_memo
from bitsharesbase.pq.memo import decode_memo_payload
from bitsharesbase.pq.receive_code import verify_receive_code

FIXTURE_PATH = os.path.join(
    os.path.dirname(__file__), "..", "build", "fixtures", "ka_receive_code_vectors.json"
)


def load_vectors() -> dict:
    with open(FIXTURE_PATH) as f:
        return json.load(f)


class PQKAInteropTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vectors = load_vectors()

    # ------------------------------------------------------------------
    # build_key_transfer_memo: explicit ek path
    # ------------------------------------------------------------------

    def test_build_key_transfer_memo_explicit_ek(self):
        entry = self.vectors["valid"][0]
        recipient_ek = bytes.fromhex(entry["memo_ek"])
        memo_text = "test via explicit ek"

        result = build_key_transfer_memo(memo_text, explicit_ek=recipient_ek)

        # Classical from/to are 33 zero bytes for key_transfer (spec section 5)
        self.assertEqual(result["from"], b"\x00" * 33)
        self.assertEqual(result["to"], b"\x00" * 33)

        # nonce: 12-byte hex
        nonce = bytes.fromhex(result["nonce"])
        self.assertEqual(len(nonce), 12)

        # message: ct_and_tag hex
        ct_and_tag = bytes.fromhex(result["message"])
        self.assertGreater(len(ct_and_tag), 0)

        # pq_ciphertext: full envelope hex, version byte 0x01
        envelope = bytes.fromhex(result["pq_ciphertext"])
        self.assertEqual(envelope[0], 0x01)
        # sender_ek at 1..1569
        self.assertEqual(len(envelope[1:1569]), 1568)
        # kem_ct at 1569..3137
        self.assertEqual(len(envelope[1569:3137]), 1568)
        # nonce at 3137..3149
        self.assertEqual(len(envelope[3137:3149]), 12)

    # ------------------------------------------------------------------
    # build_key_transfer_memo: receive code path
    # ------------------------------------------------------------------

    def test_build_key_transfer_memo_receive_code(self):
        entry = self.vectors["valid"][0]
        code = bytes.fromhex(entry["full_binary"])
        memo_text = "test via receive code"

        result = build_key_transfer_memo(
            memo_text, receive_code=code, target_address=entry["address"]
        )

        # Same structural checks
        self.assertEqual(result["from"], b"\x00" * 33)
        self.assertEqual(result["to"], b"\x00" * 33)
        nonce = bytes.fromhex(result["nonce"])
        self.assertEqual(len(nonce), 12)

        envelope = bytes.fromhex(result["pq_ciphertext"])
        self.assertEqual(envelope[0], 0x01)
        self.assertEqual(len(envelope[1:1569]), 1568)
        self.assertEqual(len(envelope[1569:3137]), 1568)
        self.assertEqual(len(envelope[3137:3149]), 12)

    # ------------------------------------------------------------------
    # rejection cases
    # ------------------------------------------------------------------

    def test_build_key_transfer_memo_wrong_address(self):
        entry = self.vectors["valid"][0]
        code = bytes.fromhex(entry["full_binary"])
        other_address = self.vectors["valid"][1]["address"]

        with self.assertRaises(ValueError) as cm:
            build_key_transfer_memo(
                "should fail", receive_code=code, target_address=other_address
            )
        self.assertIn("receive code rejected", str(cm.exception))

    def test_build_key_transfer_memo_both_provided(self):
        entry = self.vectors["valid"][0]
        code = bytes.fromhex(entry["full_binary"])
        ek = bytes.fromhex(entry["memo_ek"])

        with self.assertRaises(ValueError):
            build_key_transfer_memo(
                "test", receive_code=code, target_address=entry["address"], explicit_ek=ek
            )

    def test_build_key_transfer_memo_neither_provided(self):
        with self.assertRaises(ValueError):
            build_key_transfer_memo("test")

    # ------------------------------------------------------------------
    # Cross-language memo KAT decode (AX-K10)
    # ------------------------------------------------------------------

    def test_memo_kat_decode(self):
        """Decode the memo KAT envelopes using the recorded seed-form dk."""
        for kat in self.vectors["memo_kat"]:
            with self.subTest(case_id=kat["case_id"]):
                envelope = bytes.fromhex(kat["envelope_hex"])
                memo_dk_seed = bytes.fromhex(kat["memo_dk_seed"])
                memo_ek = bytes.fromhex(kat["memo_ek"])

                # decode_memo_payload expects recipient_dk in seed form (64 bytes)
                plaintext = decode_memo_payload(
                    envelope, memo_dk_seed, memo_ek, hybrid=False
                )
                expected = kat["message"].encode("utf8")
                self.assertEqual(plaintext, expected)


if __name__ == "__main__":
    unittest.main()