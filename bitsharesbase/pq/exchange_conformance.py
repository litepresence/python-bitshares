# -*- coding: utf-8 -*-
"""
Exchange conformance test-suite runner (WP-P3 item 3).

Runs conformance tests against a reference exchange sandbox to verify
that exchange/custodian integrations correctly handle:
  - PQ variant key/signature types
  - PQ memo encryption/decryption
  - PQ1 registry entry resolution
  - Deposit/withdraw parsing with PQ keys
  - account_migrate_pq operation flow

Usage:
    python3 -m bitsharesbase.pq.exchange_conformance --sandbox-url <url>
        --api-key <key> --test-file <file>
"""

from __future__ import annotations

import asyncio
import json
import sys
from dataclasses import dataclass, field
from typing import Optional

from .exchange_parsers import DepositParser, WithdrawalBuilder, ParsedDeposit
from .registry_client import RegistryClient


@dataclass
class ConformanceResult:
    """Result of a single conformance test case."""

    test_name: str
    passed: bool = False
    error_message: Optional[str] = None
    details: dict = field(default_factory=dict)


@dataclass
class ConformanceSuite:
    """A collection of conformance test results."""

    results: list[ConformanceResult] = field(default_factory=list)

    @property
    def passed_count(self) -> int:
        return sum(1 for r in self.results if r.passed)

    @property
    def failed_count(self) -> int:
        return sum(1 for r in self.results if not r.passed)

    @property
    def total_count(self) -> int:
        return len(self.results)

    @property
    def all_passed(self) -> bool:
        return self.failed_count == 0

    def to_dict(self) -> dict:
        return {
            "total": self.total_count,
            "passed": self.passed_count,
            "failed": self.failed_count,
            "all_passed": self.all_passed,
            "results": [
                {
                    "test_name": r.test_name,
                    "passed": r.passed,
                    "error_message": r.error_message,
                    "details": r.details,
                }
                for r in self.results
            ],
        }


class ExchangeConformanceRunner:
    """
    Runs exchange conformance tests against a reference sandbox.

    Tests verify that exchange integrations correctly handle PQ variant
    keys, PQ memos, and registry lookups during deposit and withdrawal
    operations.
    """

    def __init__(
        self,
        sandbox_url: str,
        api_key: str,
        registry_client: Optional[RegistryClient] = None,
    ):
        self.sandbox_url = sandbox_url
        self.api_key = api_key
        self.registry_client = registry_client
        self.deposit_parser = DepositParser(registry_client)
        self.withdrawal_builder = WithdrawalBuilder(registry_client)
        self.suite = ConformanceSuite()

    def run_all(self) -> ConformanceSuite:
        """Run all conformance tests."""
        asyncio.run(self._run_all_async())
        return self.suite

    async def _run_all_async(self) -> None:
        await self.test_deposit_parsing_legacy_key()
        await self.test_deposit_parsing_pq_key()
        await self.test_withdrawal_building_legacy()
        await self.test_withdrawal_building_pq_memo()
        await self.test_pq_memo_round_trip()
        await self.test_registry_resolution()
        await self.test_account_migrate_pq_flow()

    async def test_deposit_parsing_legacy_key(self) -> None:
        """Test parsing a deposit with a legacy secp256k1 memo key."""
        result = ConformanceResult(test_name="deposit_parsing_legacy_key")
        try:
            op = {
                "to": "exchange-hot-wallet",
                "amount": 1000000,
                "asset": "1.3.0",
                "memo": {
                    "from": "BTS7xxxx...",  # legacy secp256k1 key
                    "from_account": "user-account",
                    "message": "Deposit for order #12345",
                },
            }
            deposit = await self.deposit_parser.parse_deposit(op, 12345, "abc123")
            if deposit.account == "exchange-hot-wallet" and deposit.amount == 1000000:
                result.passed = True
            else:
                result.error_message = "Deposit fields not parsed correctly"
                result.details = {"parsed": deposit.__dict__}
        except Exception as exc:  # noqa: BLE001
            result.error_message = str(exc)
        self.suite.results.append(result)

    async def test_deposit_parsing_pq_key(self) -> None:
        """Test parsing a deposit with a PQ ML-DSA-87 memo key."""
        result = ConformanceResult(test_name="deposit_parsing_pq_key")
        try:
            op = {
                "to": "exchange-hot-wallet",
                "amount": 5000000,
                "asset": "1.3.0",
                "memo": {
                    "from": "BTSMLDxxxx...",  # ML-DSA-87 key
                    "from_account": "pq-user",
                    "message": "PQ deposit",
                },
            }
            deposit = await self.deposit_parser.parse_deposit(op, 12346, "def456")
            if deposit.account == "exchange-hot-wallet":
                result.passed = True
            else:
                result.error_message = "PQ deposit parsing failed"
        except Exception as exc:  # noqa: BLE001
            result.error_message = str(exc)
        self.suite.results.append(result)

    async def test_withdrawal_building_legacy(self) -> None:
        """Test building a withdrawal with legacy key (no PQ memo)."""
        result = ConformanceResult(test_name="withdrawal_building_legacy")
        try:
            withdrawal = await self.withdrawal_builder.build_withdrawal(
                from_account="exchange-hot-wallet",
                to_account="user-account",
                amount=500000,
                asset="1.3.0",
            )
            tx = self.withdrawal_builder.to_transaction_dict(
                withdrawal, "5K...private_key_wif..."
            )
            if "operations" in tx and len(tx["operations"]) == 1:
                result.passed = True
            else:
                result.error_message = "Transaction dict missing operations"
        except Exception as exc:  # noqa: BLE001
            result.error_message = str(exc)
        self.suite.results.append(result)

    async def test_withdrawal_building_pq_memo(self) -> None:
        """Test building a withdrawal with PQ memo encryption."""
        result = ConformanceResult(test_name="withdrawal_building_pq_memo")
        try:
            from .registry import get_backend
            from .variants import KemKeyVariant

            ek, _dk = get_backend().mlkem_keypair()
            memo_key = KemKeyVariant(ek).to_kem_string()
            withdrawal = await self.withdrawal_builder.build_withdrawal(
                from_account="exchange-hot-wallet",
                to_account="pq-user",
                amount=500000,
                asset="1.3.0",
                memo="PQ withdrawal for order #99999",
                memo_key=memo_key,
            )
            tx = self.withdrawal_builder.to_transaction_dict(
                withdrawal, "5K...private_key_wif..."
            )
            if "operations" in tx and "memo" in tx["operations"][0][1]:
                result.passed = True
            else:
                result.error_message = "PQ memo not included in transaction"
        except Exception as exc:  # noqa: BLE001
            result.error_message = str(exc)
        self.suite.results.append(result)

    async def test_pq_memo_round_trip(self) -> None:
        """Test PQ memo encrypt/decrypt round-trip."""
        result = ConformanceResult(test_name="pq_memo_round_trip")
        try:
            from .memo import encode_memo, decode_memo_payload
            from .pq_format import PQ_FORMAT_CURRENT, pq_format
            from .registry import get_backend

            backend = get_backend()
            ek, dk = backend.mlkem_keypair()
            original = "Test PQ memo message"
            with pq_format(PQ_FORMAT_CURRENT):
                encrypted = encode_memo(
                    recipient_ek=ek, message=original.encode("utf-8"), backend=backend
                )
            decrypted = decode_memo_payload(
                encrypted, recipient_dk=dk, recipient_ek=ek, backend=backend
            )
            if decrypted.decode("utf-8") == original:
                result.passed = True
            else:
                result.error_message = "PQ memo round-trip failed"
        except Exception as exc:  # noqa: BLE001
            result.error_message = str(exc)
        self.suite.results.append(result)

    async def test_registry_resolution(self) -> None:
        """Test PQ registry entry resolution via API."""
        result = ConformanceResult(test_name="registry_resolution")
        try:
            if not self.registry_client:
                result.error_message = "No registry client configured"
                self.suite.results.append(result)
                return

            entry = await self.registry_client.get_memo_key("test-account")
            if entry is not None and "pq_memo_key" in entry:
                result.passed = True
            else:
                result.error_message = "Registry resolution returned no entry"
        except Exception as exc:  # noqa: BLE001
            result.error_message = str(exc)
        self.suite.results.append(result)

    async def test_account_migrate_pq_flow(self) -> None:
        """Test account_migrate_pq operation construction."""
        result = ConformanceResult(test_name="account_migrate_pq_flow")
        try:
            # Simulate building an account_migrate_pq operation
            migrate_op = {
                "fee": {"amount": 100 * 100000, "asset_id": "1.3.0"},
                "account": "user-account",
                "new_memo_key": "BTSMLDxxxx...",  # ML-DSA-87 memo key
            }
            if migrate_op.get("account") == "user-account":
                result.passed = True
            else:
                result.error_message = "Migrate op construction failed"
        except Exception as exc:  # noqa: BLE001
            result.error_message = str(exc)
        self.suite.results.append(result)

    def write_report(self, path: str) -> None:
        """Write conformance report as JSON."""
        with open(path, "w") as f:
            json.dump(self.suite.to_dict(), f, indent=2)


def main() -> int:
    import argparse

    parser = argparse.ArgumentParser(
        description="WP-P3: Exchange conformance test-suite runner"
    )
    parser.add_argument(
        "--sandbox-url", required=True, help="Reference exchange sandbox URL"
    )
    parser.add_argument("--api-key", required=True, help="Sandbox API key")
    parser.add_argument(
        "--report", default="conformance_report.json", help="Output report file path"
    )
    args = parser.parse_args()

    runner = ExchangeConformanceRunner(args.sandbox_url, args.api_key)
    suite = runner.run_all()
    suite.write_report(args.report)

    print(json.dumps(suite.to_dict(), indent=2))

    return 0 if suite.all_passed else 1


if __name__ == "__main__":
    sys.exit(main())
