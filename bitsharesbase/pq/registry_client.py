# -*- coding: utf-8 -*-
"""PQ key registry client (BSIP-140 / WP-P2).

Client-side half of the no-fork PQ key registry. Reads and writes PQ memo
key registry entries as custom_operations, and resolves an account to its
published PQ memo key (BTSKEM) + fingerprint for memo encryption.

Registry entry (stored in the custom_operation ``data`` field as JSON
UTF-8 bytes, matching the JS SDK for simple JS<->Python interop)::

    {
        "account": "1.2.x",          # account owning the PQ memo key
        "pq_memo_key": "BTSKEM...",  # recipient's ML-KEM-1024 encapsulation key
        "fingerprint": "abcd1234",   # user-chosen out-of-band verification string
        "witness_quorum": [...]      # optional witness countersignatures
    }

The entry is signed by the account's active key (handled by the caller via
TransactionBuilder).
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from bitsharesbase.objects import ObjectId
from bitsharesbase.operations import Custom
from bitsharesbase.pq.variants import PublicKeyVariant, KemKeyVariant

__all__ = [
    "RegistryClientError",
    "compute_fingerprint",
    "encode_registry_entry",
    "decode_registry_entry",
    "encode_registry_custom_op_data",
    "parse_registry_data",
    "RegistryClient",
]


class RegistryClientError(Exception):
    """Raised on registry client errors."""


def compute_fingerprint(pq_memo_key) -> str:
    """Short fingerprint derived from a PQ memo key for out-of-band display.

    Accepts either a base58-encoded BTSKEM string, a PublicKeyVariant,
    or a KemKeyVariant instance. Returns the full 96-hex SHA-384(key bytes)
    matching core's registry fingerprint format.
    """
    import hashlib

    if isinstance(pq_memo_key, KemKeyVariant):
        key_bytes = pq_memo_key.data
    elif isinstance(pq_memo_key, PublicKeyVariant):
        key_bytes = pq_memo_key.data
    elif isinstance(pq_memo_key, str) and pq_memo_key.startswith("BTSKEM"):
        # ML-KEM memo keys live in their own namespace; from_public_key_string
        # deliberately rejects BTSKEM.
        key_bytes = PublicKeyVariant.from_kem_string(pq_memo_key).data
    else:
        key_bytes = PublicKeyVariant.from_public_key_string(pq_memo_key).data
    return hashlib.sha384(key_bytes).hexdigest()


def encode_registry_entry(entry: dict) -> bytes:
    """Serialize a registry entry to JSON UTF-8 bytes for the custom_operation
    data field.

    Parameters
    ----------
    entry:
        Dict with ``account``, ``pq_memo_key``, optional ``fingerprint``,
        optional ``witness_quorum``.

    Returns
    -------
    bytes
        JSON UTF-8 encoded registry entry.
    """
    account = entry.get("account")
    pq_memo_key = entry.get("pq_memo_key")
    if not account or not isinstance(account, str):
        raise RegistryClientError("account is required")
    if not pq_memo_key or not isinstance(pq_memo_key, str):
        raise RegistryClientError("pq_memo_key is required")
    if not pq_memo_key.startswith("BTSKEM"):
        raise RegistryClientError("pq_memo_key must use the BTSKEM prefix")

    data = {
        "account": account,
        "pq_memo_key": pq_memo_key,
        "fingerprint": entry.get("fingerprint") or "",
        "witness_quorum": entry.get("witness_quorum") or [],
    }
    return json.dumps(data, separators=(",", ":")).encode("utf-8")


def decode_registry_entry(data: bytes) -> dict:
    """Parse registry entry bytes back into an entry object.

    Parameters
    ----------
    data:
        JSON UTF-8 bytes or string.

    Returns
    -------
    dict
        Parsed registry entry with ``account``, ``pq_memo_key``,
        ``fingerprint``, ``witness_quorum``.
    """
    if isinstance(data, bytes):
        text = data.decode("utf-8")
    else:
        text = data

    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, ValueError) as exc:
        raise RegistryClientError("invalid registry entry: not valid JSON") from exc

    if not obj.get("account") or not obj.get("pq_memo_key"):
        raise RegistryClientError(
            "invalid registry entry: missing account or pq_memo_key"
        )

    return {
        "account": obj["account"],
        "pq_memo_key": obj["pq_memo_key"],
        "fingerprint": obj.get("fingerprint") or "",
        "witness_quorum": obj.get("witness_quorum") or [],
    }


def encode_registry_custom_op_data(payer: str, entry: dict, op_id: int) -> dict:
    """Build the serialized data for a registry custom_operation.

    Parameters
    ----------
    payer:
        Account ID paying the fee.
    entry:
        Registry entry dict.
    op_id:
        Custom operation type ID assigned to the registry.

    Returns
    -------
    dict
        Fields suitable for constructing a ``Custom`` operation:
        ``fee``, ``payer``, ``required_auths``, ``id``, ``data`` (bytearray).
    """
    data_bytes = encode_registry_entry(entry)
    return {
        "fee": {"amount": 0, "asset_id": "1.3.0"},
        "payer": payer,
        "required_auths": [payer],
        "id": op_id,
        "data": bytearray(data_bytes),
    }


def parse_registry_data(data_bytes: bytes) -> dict:
    """Parse the ``data`` field bytes of a custom operation back into a
    registry entry.

    Parameters
    ----------
    data_bytes:
        Byte array from the custom operation's data field.

    Returns
    -------
    dict
        Parsed registry entry.
    """
    if isinstance(data_bytes, bytearray):
        data_bytes = bytes(data_bytes)
    return decode_registry_entry(data_bytes)


class RegistryClient:
    """Registry client bound to a chain API.

    ``api`` must provide a method to look up a registry entry by account.
    The method name is configurable via ``lookup_method`` (default:
    ``get_registry_entry``). It receives ``{"account": account}`` and returns
    the entry object or ``None`` if none exists. This is satisfied by the
    WP-C8 core indexer API; tests inject a mock.
    """

    def __init__(self, api, options: Optional[dict] = None):
        self._api = api
        self._lookup_method = (options or {}).get("lookup_method", "get_registry_entry")
        self._op_id = (options or {}).get("op_id")

    async def get_memo_key(self, account: str) -> Optional[dict]:
        """Look up the published PQ memo key + fingerprint for ``account``.

        Returns a dict with ``account``, ``pq_memo_key``, ``fingerprint``,
        or ``None`` if no entry exists.

        Core's get_registry_entry(account_id_or_name) takes a string, not a dict.
        """
        if not self._api or not hasattr(self._api, self._lookup_method):
            raise RegistryClientError(
                "chain API does not expose %s" % self._lookup_method
            )
        method = getattr(self._api, self._lookup_method)
        entry = await method(account)
        if not entry:
            return None
        return {
            "account": entry.get("account", account),
            "pq_memo_key": entry.get("pq_memo_key") or entry.get("pqMemoKey", ""),
            "fingerprint": entry.get("fingerprint") or "",
        }

    def publish_entry(self, payer: str, entry: dict) -> dict:
        """Build the custom_operation data fields to publish ``entry`` for
        ``payer``.

        Parameters
        ----------
        payer:
            Account ID paying the fee.
        entry:
            Registry entry dict.

        Returns
        -------
        dict
            Custom operation fields (fee, payer, required_auths, id, data).
        """
        if not self._op_id:
            raise RegistryClientError(
                "op_id not configured; set it when constructing the client"
            )
        return encode_registry_custom_op_data(payer, entry, self._op_id)
