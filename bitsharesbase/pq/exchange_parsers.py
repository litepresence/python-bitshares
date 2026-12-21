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
from .variants import PublicKeyVariant, KemKeyVariant, SignatureVariant
from .registry_client import (
    RegistryClient,
    RegistryClientError,
    encode_registry_custom_op_data,
)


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
    encrypted_memo: Optional[bytes] = None  # canonical PQ memo payload


class DepositParser:
    """
    Parses incoming blockchain deposits for exchange accounting.

    Handles both legacy (secp256k1) and PQ (ML-DSA-87) variant keys,
    and extracts memo information from PQ1 memo format or legacy memos.
    """

    def __init__(self, registry_client: Optional[RegistryClient] = None):
        self.registry_client = registry_client

    async def parse_deposit(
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
                    if isinstance(from_key, str) and from_key.startswith("BTSKEM"):
                        pk = KemKeyVariant.from_kem_string(from_key)
                        signature_variant = 0xFF
                    elif isinstance(from_key, str):
                        pk = PublicKeyVariant.from_public_key_string(from_key)
                        signature_variant = pk.which()
                    else:
                        pk = PublicKeyVariant(from_key)
                        signature_variant = pk.which()
                    if signature_variant != 0:
                        memo_key = from_key
                        if self.registry_client:
                            resolved = await self.registry_client.get_memo_key(
                                memo_data.get("from_account", to_account)
                            )
                            if resolved:
                                memo_key = resolved.get("pq_memo_key", memo_key)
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

    async def parse_deposit_from_blockchain(self, deposit_data: dict) -> ParsedDeposit:
        """Parse a raw blockchain deposit notification."""
        return await self.parse_deposit(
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

    async def build_withdrawal(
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
        """Build a withdrawal request with optional PQ memo.

        Fail-closed: when ``memo`` is requested, a PQ memo key is required
        (either supplied or resolved from the registry) and encryption errors
        raise ``RegistryClientError``. The builder never downgrades to a
        plaintext memo.
        """
        # Resolve PQ memo key from registry if not provided (await the async lookup).
        if memo_key is None and self.registry_client:
            resolved = await self.registry_client.get_memo_key(to_account)
            if resolved:
                memo_key = resolved.get("pq_memo_key")

        encrypted_memo = None
        if memo:
            if not memo_key:
                raise RegistryClientError(
                    "no PQ memo key for recipient %s; refusing plaintext memo fallback"
                    % (to_account,)
                )
            try:
                if memo_key.startswith("BTSKEM"):
                    recipient_ek = KemKeyVariant.from_kem_string(memo_key).data
                else:
                    raise RegistryClientError(
                        "PQ memo key must use the BTSKEM prefix"
                    )
                from .pq_format import PQ_FORMAT_CURRENT, pq_format

                with pq_format(PQ_FORMAT_CURRENT):
                    encrypted_memo = encode_memo(
                        recipient_ek=recipient_ek,
                        message=memo.encode("utf-8"),
                    )
            except RegistryClientError:
                raise
            except Exception as exc:
                raise RegistryClientError(
                    "PQ memo encryption failed; refusing plaintext memo fallback: %s"
                    % (exc,)
                ) from exc

        return WithdrawalRequest(
            from_account=from_account,
            to_account=to_account,
            amount=amount,
            asset=asset,
            memo=memo,
            memo_key=memo_key,
            authority=authority,
            fee=fee,
            encrypted_memo=encrypted_memo,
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
            if not withdrawal.encrypted_memo:
                raise RegistryClientError(
                    "refusing to place plaintext memo in transaction; "
                    "PQ encrypted payload is required"
                )
            tx["operations"][0][1]["memo"] = {
                "from": withdrawal.from_account,
                "to": withdrawal.to_account,
                "nonce": 0,
                "message": "",
                "pq_ciphertext": withdrawal.encrypted_memo.hex(),
            }

        return tx


__all__ = [
    "ParsedDeposit",
    "WithdrawalRequest",
    "DepositParser",
    "WithdrawalBuilder",
]
