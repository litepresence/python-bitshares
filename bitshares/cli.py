# -*- coding: utf-8 -*-
"""Command-line interface for post-quantum operations (WP-P1 subtask 5).

Provides the ``migrate``, ``pq-memo`` and ``registry`` commands that the
uptick CLI exposes on top of python-bitshares. The commands work offline
where possible (constructing operations, encoding memos, formatting registry
entries); registry read/write against a live node is delegated to the
bitshares RPC connection when one is configured.

Usage::

    bitshares-cli migrate <account> --owner-key <BTSMLD...> --active-key <BTSMLD...> [--new-memo-key <BTSKEM...>]
    bitshares-cli pq-memo encode <BTSKEM...> "plaintext memo"
    bitshares-cli registry format <account> <BTSKEM...> <fingerprint>
"""

from __future__ import annotations

import argparse
import json
import sys

from bitsharesbase.operationids import operations
from bitsharesbase.operations import Account_migrate_pq
from bitsharesbase.objects import Operation
from bitsharesbase.pq.memo import encode_memo_dict, decode_memo_payload
from graphenebase.types import varint
from bitsharesbase.pq.variants import (
    KEY_TYPE_MLDSA_87,
    KemKeyVariant,
    PublicKeyVariant,
)


def _parse_key(value: str) -> PublicKeyVariant:
    """Parse a base58 PQ key (BTSMLD/BTSKEM/legacy) into a PublicKeyVariant."""
    if value.startswith("BTSKEM"):
        return PublicKeyVariant.from_kem_string(value)
    return PublicKeyVariant.from_public_key_string(value)


def cmd_migrate(args: argparse.Namespace) -> int:
    """Build an account_migrate_pq operation and print it as JSON."""
    owner_keys = [_parse_key(k) for k in args.owner_key]
    active_keys = [_parse_key(k) for k in args.active_key]

    new_memo_key = None
    if args.new_memo_key:
        new_memo_key = KemKeyVariant.from_kem_string(args.new_memo_key)

    def _permission(keys, threshold):
        """Build a Permission object with PQ key_auths."""
        return {
            "weight_threshold": threshold,
            "account_auths": [],
            "key_auths": [],
            "pq_key_auths": [[key, 1] for key in keys],
        }

    fee = {"amount": args.fee_amount, "asset_id": args.fee_asset}
    op_kwargs = {
        "fee": fee,
        "account": args.account,
        "owner": _permission(owner_keys, args.owner_threshold),
        "active": _permission(active_keys, args.active_threshold),
        "extensions": [],
    }
    if new_memo_key is not None:
        op_kwargs["new_memo_key"] = new_memo_key
    op = Account_migrate_pq(op_kwargs)
    op_id = operations["account_migrate_pq_operation"]
    out = {
        "op": [op_id, op.json()],
        "operation": "account_migrate_pq_operation",
        "account": args.account,
        "wire_hex": (varint(op_id) + bytes(op)).hex(),
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_pq_memo_encode(args: argparse.Namespace) -> int:
    """Encrypt a memo for a recipient BTSKEM key and print the memo dict."""
    recipient = _parse_key(args.to)
    memo = encode_memo_dict(recipient.data, message=args.message)
    print(json.dumps(memo, indent=2))
    return 0


def cmd_pq_memo_decode(args: argparse.Namespace) -> int:
    """Decrypt a memo using the recipient's decapsulation key.

    ``--payload`` is the full memo payload hex (version || sender ek || ct ||
    nonce || ct||tag). The decapsulation key is read from stdin (not argv) to
    avoid leaking the private key via shell history/process listing.
    """
    payload = bytes.fromhex(args.payload)
    import sys
    dk_hex = sys.stdin.read().strip()
    recipient_dk = bytes.fromhex(dk_hex)
    recipient_ek = bytes.fromhex(args.to_ek)
    plaintext = decode_memo_payload(payload, recipient_dk, recipient_ek)
    print(plaintext.decode("utf8"))
    return 0


def cmd_pq_memo(args: argparse.Namespace) -> int:
    if args.sub == "encode":
        return cmd_pq_memo_encode(args)
    if args.sub == "decode":
        return cmd_pq_memo_decode(args)
    return 1


def cmd_registry_format(args: argparse.Namespace) -> int:
    """Format a PQ key registry entry as a custom_operation and print JSON."""
    pq_key = _parse_key(args.pq_key)
    entry = {
        "account": args.account,
        "pq_memo_key": pq_key.to_kem_string(),
        "fingerprint": args.fingerprint,
        "version": 1,
    }
    if args.countersignature:
        entry["witness_quorum"] = args.countersignature
    custom_id = operations["custom_operation"]
    op = {
        "fee": {"amount": 0, "asset_id": "1.3.0"},
        "payer": args.account,
        "required_auths": [args.account],
        # BSIP-140 reserves custom_operation id 65000 for the PQ key registry.
        "id": 65000,
        "data": json.dumps(entry),
    }
    # Plain dict values: Operation([id, dict]) works (raw values, no re-wrap).
    wrapped = Operation([custom_id, op])
    out = {
        "op": [wrapped.id, wrapped.operation.json()],
        "operation": "custom",
        "registry_entry": entry,
    }
    print(json.dumps(out, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bitshares-cli", description="BitShares PQ CLI"
    )
    sub = parser.add_subparsers(dest="command")

    # migrate
    p_migrate = sub.add_parser("migrate", help="build account_migrate_pq operation")
    p_migrate.add_argument("account")
    p_migrate.add_argument(
        "--owner-key", action="append", required=True, dest="owner_key"
    )
    p_migrate.add_argument(
        "--active-key", action="append", required=True, dest="active_key"
    )
    p_migrate.add_argument("--owner-threshold", type=int, default=1)
    p_migrate.add_argument("--active-threshold", type=int, default=1)
    p_migrate.add_argument("--fee-amount", type=int, default=0)
    p_migrate.add_argument("--fee-asset", default="1.3.0")
    p_migrate.add_argument(
        "--new-memo-key",
        help="BTSKEM-prefixed PQ memo key for account migration",
    )
    p_migrate.set_defaults(func=cmd_migrate)

    # pq-memo
    p_memo = sub.add_parser("pq-memo", help="PQ memo encode/decode (BSIP-139)")
    memo_sub = p_memo.add_subparsers(dest="sub")
    p_encode = memo_sub.add_parser("encode", help="encrypt a memo for a recipient")
    p_encode.add_argument("to", help="recipient BTSKEM key")
    p_encode.add_argument("message", help="plaintext memo")
    p_encode.set_defaults(func=cmd_pq_memo_encode)
    p_decode = memo_sub.add_parser("decode", help="decrypt a memo (use --payload)")
    p_decode.add_argument("--payload", required=True, help="full memo payload hex")
    p_decode.add_argument(
        "--to-ek", required=True, help="recipient encapsulation key hex"
    )
    p_decode.set_defaults(func=cmd_pq_memo_decode)
    p_memo.set_defaults(func=cmd_pq_memo)

    # registry
    p_reg = sub.add_parser("registry", help="PQ key registry (BSIP-140)")
    reg_sub = p_reg.add_subparsers(dest="sub")
    p_fmt = reg_sub.add_parser(
        "format", help="format a registry entry as custom_operation"
    )
    p_fmt.add_argument("account")
    p_fmt.add_argument("pq_key", help="recipient BTSKEM key")
    p_fmt.add_argument("fingerprint")
    p_fmt.add_argument(
        "--countersignature",
        action="append",
        default=[],
        help="optional witness countersignature (may be repeated)",
    )
    p_fmt.set_defaults(func=cmd_registry_format)
    p_reg.set_defaults(func=lambda a: (print("registry subcommand required"), 1)[1])

    return parser


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "func", None):
        parser.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
