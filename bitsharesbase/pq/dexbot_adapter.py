# -*- coding: utf-8 -*-
"""DEXBot / Beet coordination stubs and adapters (WP-P2 subtask 3).

Provides a thin adapter layer so trading bots (DEXBot, Beet) can resolve
PQ memo keys from the registry and construct PQ memos using the bitshares
SDK. These are coordination stubs — full integration requires a live
chain API and registry indexer (WP-C8).
"""

from __future__ import annotations

import asyncio
from typing import Any, Dict, Optional

from bitsharesbase.pq.memo import encode_memo
from bitsharesbase.pq.registry_client import (
    RegistryClient,
    RegistryClientError,
    encode_registry_custom_op_data,
    encode_registry_entry,
)
from bitsharesbase.pq.variants import PublicKeyVariant


class PqMemoAdapter:
    """Adapter for trading bots to resolve PQ memo keys and encode PQ memos.

    Wraps a :class:`RegistryClient` and provides synchronous convenience
    methods for bot code that cannot use async/await directly.
    """

    def __init__(self, api, op_id: int, options: Optional[dict] = None):
        self._client = RegistryClient(api, options or {})
        self._client._op_id = op_id
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    @property
    def loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None:
            try:
                self._loop = asyncio.get_event_loop()
            except RuntimeError:
                self._loop = asyncio.new_event_loop()
                asyncio.set_event_loop(self._loop)
        return self._loop

    def resolve_memo_key(self, account: str) -> Optional[dict]:
        """Synchronously resolve an account's PQ memo key from the registry.

        Parameters
        ----------
        account:
            Account ID to look up.

        Returns
        -------
        dict or None
            Dict with ``account``, ``pq_memo_key``, ``fingerprint``,
            or ``None`` if no entry exists.
        """
        return self.loop.run_until_complete(self._client.get_memo_key(account))

    def publish_memo_key(
        self, payer: str, pq_memo_key: str, fingerprint: str = ""
    ) -> dict:
        """Build a custom_operation to publish a PQ memo key for ``payer``.

        Parameters
        ----------
        payer:
            Account ID paying the fee.
        pq_memo_key:
            BTSKEM-prefixed ML-KEM-1024 encapsulation key.
        fingerprint:
            Optional out-of-band verification fingerprint.

        Returns
        -------
        dict
            Custom operation fields (fee, payer, required_auths, id, data).
        """
        entry = {
            "account": payer,
            "pq_memo_key": pq_memo_key,
            "fingerprint": fingerprint,
            "witness_quorum": [],
        }
        return encode_registry_custom_op_data(payer, entry, self._client._op_id)

    def encode_pq_memo(
        self, recipient_ek: bytes, message: str, hybrid: bool = False
    ) -> bytes:
        """Encode a PQ memo for a recipient.

        Parameters
        ----------
        recipient_ek:
            Recipient's ML-KEM-1024 encapsulation key (raw bytes).
        message:
            Plaintext memo message.
        hybrid:
            Use hybrid context string (transition window).

        Returns
        -------
        bytes
            Canonical PQ memo payload.
        """
        return encode_memo(recipient_ek, message=message.encode("utf-8"), hybrid=hybrid)

    def validate_pq_memo_key(self, pq_memo_key: str) -> bool:
        """Validate that a string is a valid BTSKEM-prefixed ML-KEM key.

        Parameters
        ----------
        pq_memo_key:
            Base58-encoded key string.

        Returns
        -------
        bool
            True if valid, False otherwise.
        """
        try:
            PublicKeyVariant.from_public_key_string(pq_memo_key)
            return True
        except (ValueError, RegistryClientError):
            return False


def make_pq_memo_adapter(
    api, op_id: int, options: Optional[dict] = None
) -> PqMemoAdapter:
    """Factory function to create a PqMemoAdapter.

    Convenience constructor for bot integration code.

    Parameters
    ----------
    api:
        Chain API object with a ``get_registry_entry`` method.
    op_id:
        Custom operation type ID for the registry.
    options:
        Optional client options (e.g. ``{"lookup_method": "get_registry_entry"}``).

    Returns
    -------
    PqMemoAdapter
        Configured adapter instance.
    """
    return PqMemoAdapter(api, op_id, options)
