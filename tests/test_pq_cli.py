# -*- coding: utf-8 -*-
"""CLI tests for migrate / pq-memo / registry commands (WP-P1 subtask 5).

Self-contained: no live node required. Invokes the command functions directly
with argparse namespaces.
"""

from __future__ import annotations

import argparse
import json
import os
import tempfile
import unittest

from bitsharesbase.pq import get_backend
from bitsharesbase.pq.memo import (
    MLKEM_1024_CT_LEN,
    MLKEM_1024_EK_LEN,
    AES_GCM_NONCE_LEN,
    AES_GCM_TAG_LEN,
    PQ_MEMO_VERSION,
)
from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_65,
    KEY_TYPE_MLDSA_87,
    PublicKeyVariant,
)
from bitshares.cli import (
    cmd_migrate,
    cmd_pq_memo_decode,
    cmd_pq_memo_encode,
    cmd_registry_format,
)

backend = get_backend()


def _mld_key():
    _, pk = backend.mldsa_keypair()
    return PublicKeyVariant((KEY_TYPE_MLDSA_87, pk)).to_public_key_string()


def _kem_keypair():
    ek, dk = backend.mlkem_keypair()
    return (
        PublicKeyVariant.from_kem_public_key(ek).to_kem_string(),
        ek,
        dk,
    )


def _full_payload(recipient_ek, message=b"hello PQ memo", hybrid=False):
    """Build a full canonical PQ memo payload (version || sender ek || ct ||
    sender_classical_pk || nonce || ct||tag) using an ephemeral sender key.
    If hybrid=True, include a valid classical secp256k1 ephemeral key.
    """
    sender_ek, sender_dk = backend.mlkem_keypair()
    sender_classical_pk = b"\x00" * 33
    if hybrid:
        sender_classical_sk = os.urandom(32)
        from ecdsa import SigningKey
        sender_classical_sk_obj = SigningKey.from_string(sender_classical_sk, curve=ecdsa.SECP256k1)
        sender_classical_pk = sender_classical_sk_obj.get_verifying_key().to_string("compressed")
    shared_secret, ciphertext = backend.mlkem_encapsulate(recipient_ek)
    import hashlib

    if hybrid:
        context = hashlib.sha384(
            b"BTS-PQ-memo-v1-hybrid" + sender_ek + recipient_ek + ciphertext
        ).digest()
        combined = b"\x00" * 32 + b"\x00" * 32  # placeholder for ss_classical + ss_pq
        key = backend.hkdf_sha384(ikm=combined, salt=b"", info=context, length=32)
    else:
        context = hashlib.sha384(
            b"BTS-PQ-memo-v1-pq" + sender_ek + recipient_ek + ciphertext
        ).digest()
        key = backend.hkdf_sha384(ikm=shared_secret, salt=b"", info=context, length=32)
    nonce = os.urandom(AES_GCM_NONCE_LEN)
    plaintext = hashlib.sha256(message).digest()[:4] + message
    ct_and_tag = backend.aes_gcm_encrypt(key, nonce, plaintext)
    return (
        bytes([PQ_MEMO_VERSION])
        + sender_ek
        + ciphertext
        + sender_classical_pk
        + nonce
        + ct_and_tag[0]
        + ct_and_tag[1]
    )


class TestCLIMigrate(unittest.TestCase):
    def test_migrate_outputs_operation(self):
        owner = _mld_key()
        active = _mld_key()
        ns = argparse.Namespace(
            account="1.2.123",
            owner_key=[owner],
            active_key=[active],
            owner_threshold=1,
            active_threshold=1,
            fee_amount=0,
            fee_asset="1.3.0",
        )
        from io import StringIO
        import contextlib

        buf = StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_migrate(ns)
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["operation"], "account_migrate_pq_operation")
        self.assertEqual(out["account"], "1.2.123")
        self.assertEqual(out["op"][0], 79)  # account_migrate_pq_operation id (core tag 79)
        self.assertIn("wire_hex", out)
        # wire starts with varint(79) = 0x4f
        self.assertTrue(out["wire_hex"].startswith("4f"))


class TestCLIPQMemo(unittest.TestCase):
    def test_encode_decode_round_trip(self):
        to_ek, ek, dk = _kem_keypair()
        ns = argparse.Namespace(to=to_ek, message="hello PQ memo")
        from io import StringIO
        import contextlib

        buf = StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_pq_memo_encode(ns)
        self.assertEqual(rc, 0)
        memo = json.loads(buf.getvalue())
        self.assertEqual(memo["version"], 1)
        self.assertEqual(memo["to_ek"], ek.hex())

        # build full payload and decode
        payload = _full_payload(ek)
        ns2 = argparse.Namespace(payload=payload.hex(), to_dk=dk.hex(), to_ek=ek.hex())
        buf2 = StringIO()
        # Mock stdin for the decapsulation key
        import sys
        from io import StringIO
        stdin_backup = sys.stdin
        sys.stdin = StringIO(dk.hex())
        try:
            with contextlib.redirect_stdout(buf2):
                rc2 = cmd_pq_memo_decode(ns2)
        finally:
            sys.stdin = stdin_backup
        self.assertEqual(rc2, 0)
        self.assertEqual(buf2.getvalue().strip(), "hello PQ memo")


class TestCLIRegistry(unittest.TestCase):
    def test_registry_format(self):
        to_ek, ek, dk = _kem_keypair()
        ns = argparse.Namespace(account="1.2.123", pq_key=to_ek, fingerprint="abc123", countersignature=None)
        from io import StringIO
        import contextlib

        buf = StringIO()
        with contextlib.redirect_stdout(buf):
            rc = cmd_registry_format(ns)
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertEqual(out["operation"], "custom")
        self.assertEqual(out["registry_entry"]["account"], "1.2.123")
        self.assertEqual(out["registry_entry"]["fingerprint"], "abc123")
        self.assertTrue(out["registry_entry"]["pq_memo_key"].startswith("BTSKEM"))


if __name__ == "__main__":
    unittest.main()
