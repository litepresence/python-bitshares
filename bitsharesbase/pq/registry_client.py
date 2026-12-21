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
    "compute_key_id",
    "encode_registry_entry",
    "decode_registry_entry",
    "encode_registry_custom_op_data",
    "parse_registry_data",
    "RegistryClient",
]


class RegistryClientError(Exception):
    """Raised on registry client errors."""


def _kem_key_bytes(pq_memo_key) -> bytes:
    """Return the raw 1568-byte ML-KEM encapsulation key bytes."""
    if isinstance(pq_memo_key, KemKeyVariant):
        return pq_memo_key.data
    if isinstance(pq_memo_key, PublicKeyVariant):
        if pq_memo_key.type != 0xFF or len(pq_memo_key.data) != 1568:
            raise RegistryClientError(
                "pq_memo_key must be an ML-KEM-1024 encapsulation key (1568 bytes)"
            )
        return pq_memo_key.data
    if isinstance(pq_memo_key, str):
        if pq_memo_key.startswith("BTSKEM"):
            try:
                return KemKeyVariant.from_kem_string(pq_memo_key).data
            except ValueError:
                # Older Python helper encoded the BTSKEM sentinel tag 0xFF.
                return PublicKeyVariant.from_kem_string(pq_memo_key).data
        raise RegistryClientError("pq_memo_key must use the BTSKEM prefix")
    raise RegistryClientError("pq_memo_key must be a BTSKEM string or KEM key")


def compute_fingerprint(pq_memo_key) -> str:
    """Full 96-hex SHA-384 fingerprint over the ML-KEM key bytes.

    Matches core ``registry_object.fingerprint`` (account_evaluator.cpp
    computes SHA-384 over the raw key bytes and stores all 96 hex chars).
    """
    import hashlib

    key_bytes = _kem_key_bytes(pq_memo_key)
    return hashlib.sha384(key_bytes).hexdigest()


def compute_key_id(pq_memo_key) -> str:
    """Return the 64-hex key id bound into the registry entry.

    Matches core ``pq_kem_key_type::key_id()`` = SHA-384(tag 0x00 || data)[:32]
    (pq_key.cpp / BSIP-151). Binding the entry to this key_id prevents a
    registry lookup from silently substituting another key for the account.
    """
    import hashlib

    key_bytes = _kem_key_bytes(pq_memo_key)
    return hashlib.sha384(b"\x00" + key_bytes).digest()[:32].hex()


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

    key_id = compute_key_id(pq_memo_key)
    supplied_key_id = entry.get("key_id")
    if supplied_key_id is not None and supplied_key_id != key_id:
        raise RegistryClientError(
            "registry entry key_id does not match pq_memo_key"
        )

    data = {
        "account": account,
        "pq_memo_key": pq_memo_key,
        "fingerprint": entry.get("fingerprint") or "",
        "witness_quorum": entry.get("witness_quorum") or [],
        "key_id": key_id,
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

    pq_memo_key = obj["pq_memo_key"]
    if not isinstance(pq_memo_key, str) or not pq_memo_key.startswith("BTSKEM"):
        raise RegistryClientError(
            "invalid registry entry: pq_memo_key must use the BTSKEM prefix"
        )
    key_id = compute_key_id(pq_memo_key)
    if obj.get("key_id") is not None and obj["key_id"] != key_id:
        raise RegistryClientError(
            "invalid registry entry: key_id does not match pq_memo_key"
        )

    return {
        "account": obj["account"],
        "pq_memo_key": pq_memo_key,
        "fingerprint": obj.get("fingerprint") or "",
        "witness_quorum": obj.get("witness_quorum") or [],
        "key_id": key_id,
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
    if entry.get("account") != payer:
        raise RegistryClientError(
            "registry entry account must match the paying account"
        )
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
    ``get_registry_entry``, a core database_api RPC that takes a string
    account id or name, not a dict). It returns the entry object or ``None``
    if none exists. Tests inject a mock.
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
        returned_account = entry.get("account", account)
        # Bind the entry to the requested account when the request is an
        # object id. (A name request resolves to the account id server-side.)
        if "." in str(account) and str(returned_account) != str(account):
            raise RegistryClientError(
                "registry entry account mismatch: requested %s, got %s"
                % (account, returned_account)
            )
        pq_memo_key = entry.get("pq_memo_key") or entry.get("pqMemoKey", "")
        if not pq_memo_key:
            raise RegistryClientError("registry entry missing pq_memo_key")
        key_id = compute_key_id(pq_memo_key)
        supplied_key_id = entry.get("key_id")
        if supplied_key_id is not None and supplied_key_id != key_id:
            raise RegistryClientError(
                "registry entry key_id does not match pq_memo_key"
            )
        return {
            "account": returned_account,
            "pq_memo_key": pq_memo_key,
            "fingerprint": entry.get("fingerprint") or "",
            "key_id": key_id,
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
