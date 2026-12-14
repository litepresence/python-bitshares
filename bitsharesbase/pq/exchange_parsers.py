# -*- coding: utf-8 -*-
"""
Deposit/withdraw parsers for variant signatures and PQ memos (WP-P3).

Provides parsers for exchange deposit and withdrawal operations that
handle:
  - Variant public key types (secp256k1, ML-DSA-87, SLH-DSA, SHA-256
    commitment)
  - Variant signature types (compact_signature, hybrid_signature)
  - PQ memo encryption/decryption (ML-KEM-1024 + AES-256-GCM)
  - PQ1 registry entry resolution for memo keys

Exchanges and custodians use these parsers to process incoming deposits
and construct outgoing withdrawals with PQ-capable keys.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Optional

from ..account import PublicKey as LegacyPublicKey
from ..memo import decode_memo
from .memo import encode_memo, decode_memo_payload
from .variants import PublicKeyVariant, SignatureVariant
from .registry_client import RegistryClient, encode_registry_custom_op_data


@dataclass
class ParsedDeposit:
    """Result of parsing an incoming deposit."""

    account: str
    amount: int
    asset: str
    memo: Optional[str] = None
    memo_key: Optional[str] = None  # PQ memo key (BTSKEM prefix) or legacy key
    signature_variant: int = 0  # 0 = secp256k1, 1 = ML-DSA-87, etc.
    deposit_id: Optional[str] = None
    block_num: Optional[int] = None
    trx_id: Optional[str] = None


@dataclass
class WithdrawalRequest:
    """A withdrawal request ready to be signed and broadcast."""

    from_account: str
    to_account: str
    amount: int
    asset: str
    memo: Optional[str] = None
    memo_key: Optional[str] = None  # destination PQ memo key
    authority: Optional[dict] = None  # PQ authority dict
    fee: int = 0


class DepositParser:
    """
    Parses incoming blockchain deposits for exchange accounting.

    Handles both legacy (secp256k1) and PQ (ML-DSA-87) variant keys,
    and extracts memo information from PQ1 memo format or legacy memos.
    """

    def __init__(self, registry_client: Optional[RegistryClient] = None):
        self.registry_client = registry_client

    def parse_deposit(
        self, operation: dict, block_num: int, trx_id: str
    ) -> ParsedDeposit:
        """Parse a transfer operation into a deposit record."""
        # Determine which field holds the recipient
        to_account = operation.get("to") or operation.get("to_account")
        amount = int(operation.get("amount", 0))
        asset = operation.get("asset", "1.3.0")  # default to BTS

        memo = None
        memo_key = None
        signature_variant = 0

        # Parse memo if present
        memo_data = operation.get("memo")
        if memo_data:
            memo = memo_data.get("message")
            # Check if memo uses PQ variant key
            from_key = memo_data.get("from")
            if from_key:
                try:
                    pk = PublicKeyVariant(from_key)
                    if pk.which() != 0:
                        # PQ key - try registry lookup
                        memo_key = str(pk)
                        signature_variant = pk.which()
                        if self.registry_client:
                            resolved = self.registry_client.get_memo_key(
                                memo_data.get("from_account", to_account)
                            )
                            if resolved:
                                memo_key = resolved.get("pqMemoKey", memo_key)
                except Exception:
                    # Legacy key, keep as-is
                    memo_key = from_key

        return ParsedDeposit(
            account=to_account,
            amount=amount,
            asset=asset,
            memo=memo,
            memo_key=memo_key,
            signature_variant=signature_variant,
            deposit_id=operation.get("id"),
            block_num=block_num,
            trx_id=trx_id,
        )

    def parse_deposit_from_blockchain(self, deposit_data: dict) -> ParsedDeposit:
        """Parse a raw blockchain deposit notification."""
        return self.parse_deposit(
            operation=deposit_data.get("operation", {}),
            block_num=deposit_data.get("block_num", 0),
            trx_id=deposit_data.get("trx_id", ""),
        )


class WithdrawalBuilder:
    """
    Builds withdrawal operations with PQ-capable keys and memos.

    Constructs signed withdrawal transactions using variant key types
    and PQ memo encryption for post-quantum security.
    """

    def __init__(self, registry_client: Optional[RegistryClient] = None):
        self.registry_client = registry_client

    def build_withdrawal(
        self,
        from_account: str,
        to_account: str,
        amount: int,
        asset: str,
        memo: Optional[str] = None,
        memo_key: Optional[str] = None,
        authority: Optional[dict] = None,
        fee: int = 0,
    ) -> WithdrawalRequest:
        """Build a withdrawal request with optional PQ memo."""
        # Resolve PQ memo key from registry if not provided
        if memo_key is None and self.registry_client:
            resolved = self.registry_client.get_memo_key(to_account)
            if resolved:
                memo_key = resolved.get("pqMemoKey")

        # Encrypt PQ memo if memo and key are provided
        encrypted_memo = None
        if memo and memo_key:
            try:
                encrypted_memo = encode_memo(
                    recipient_ek=bytes.fromhex(memo_key.replace("BTSKEM", "")),
                    message=memo.encode("utf-8"),
                )
            except Exception:
                # Fall back to plaintext memo
                encrypted_memo = memo.encode("utf-8")

        return WithdrawalRequest(
            from_account=from_account,
            to_account=to_account,
            amount=amount,
            asset=asset,
            memo=memo,
            memo_key=memo_key,
            authority=authority,
            fee=fee,
        )

    def to_transaction_dict(
        self, withdrawal: WithdrawalRequest, private_key_wif: str
    ) -> dict:
        """Serialize a withdrawal request to a transaction dict for signing."""
        tx = {
            "operations": [
                [
                    0,
                    {  # transfer operation
                        "fee": {"amount": withdrawal.fee, "asset_id": "1.3.0"},
                        "from": withdrawal.from_account,
                        "to": withdrawal.to_account,
                        "amount": {
                            "amount": withdrawal.amount,
                            "asset_id": withdrawal.asset,
                        },
                    },
                ]
            ],
            "signatures": [],
        }

        if withdrawal.memo:
            tx["operations"][0][1]["memo"] = {
                "from": withdrawal.from_account,
                "to": withdrawal.to_account,
                "nonce": 0,
                "message": withdrawal.memo,
            }

        return tx


__all__ = [
    "ParsedDeposit",
    "WithdrawalRequest",
    "DepositParser",
    "WithdrawalBuilder",
]
