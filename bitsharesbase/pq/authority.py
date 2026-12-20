# -*- coding: utf-8 -*-
"""PQ-aware authority evaluation (Spec v2.0 Sections 4.14 and 13.1).

Client-side half of the PQ discovery surface. The node's legacy
``get_required_signatures`` / ``get_potential_signatures`` /
``verify_account_authority`` RPCs only understand secp256k1 keys, so the SDK
evaluates authorities locally for PQ keys. Everything here is pure
computation over the account JSON returned by the node; no RPC calls.

Authority shape used throughout (as returned by ``get_account``)::

    {
        "weight_threshold": 1,
        "account_auths": [["1.2.x", 1]],
        "key_auths": [["BTS...", 1], ["BTSMLD...", 1]],
        "pq_key_auths": [...],   # optional; merged with key_auths
        "pq_hybrid": false        # optional; set for and-hybrid authorities
    }

The weight accumulator is a 64-bit sum. A sum above 65535 must not wrap,
which Python integers satisfy inherently; the tests pin the behaviour.
"""

from __future__ import annotations

from typing import Iterable, Optional

from .variants import ALL_KEY_TYPES, PublicKeyVariant

__all__ = [
    "AUTHORITY_CLASSICAL_ONLY",
    "AUTHORITY_MIXED",
    "AUTHORITY_PQ_ONLY",
    "AUTHORITY_AND_HYBRID",
    "PQ_KEY_PREFIXES",
    "key_kind",
    "key_ref",
    "authority_key_auths",
    "authority_account_auths",
    "authority_class",
    "authority_weight",
    "authority_satisfied",
    "is_authority_impossible",
    "satisfy_authority",
    "potential_signatures_pq",
    "required_signatures_pq",
    "verify_account_authority",
]

AUTHORITY_CLASSICAL_ONLY = "classical-only"
AUTHORITY_MIXED = "mixed"
AUTHORITY_PQ_ONLY = "pq-only"
AUTHORITY_AND_HYBRID = "and-hybrid"

# Base58 prefixes that identify a PQ key. Ordered longest first so BTSMLD65
# wins over BTSMLD when both could match.
PQ_KEY_PREFIXES = ("BTSMLD65", "BTSMLD", "BTSLHS", "BTSCOM", "BTSKEM")


def _field(obj, name, default=None):
    """Read ``name`` from a dict, an object attribute, or its ``.data`` dict."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(name, default)
    getter = getattr(obj, "get", None)
    if callable(getter):
        try:
            return getter(name, default)
        except TypeError:  # pragma: no cover - non-dict get()
            pass
    data = getattr(obj, "data", None)
    if isinstance(data, dict):
        return data.get(name, default)
    return getattr(obj, name, default)


def key_kind(key) -> str:
    """Return ``"pq"`` or ``"classical"`` for a public key input."""
    if isinstance(key, PublicKeyVariant):
        return "pq"
    if isinstance(key, dict):
        if key.get("is_pq") or key.get("pq"):
            return "pq"
        type_id = key.get("type")
        if isinstance(type_id, int) and type_id in ALL_KEY_TYPES:
            return "pq"
        key = key.get("key") or key.get("public_key") or ""
    if isinstance(key, (tuple, list)) and len(key) == 2:
        if isinstance(key[0], int) and key[0] in ALL_KEY_TYPES:
            return "pq"
    text = str(key)
    if text.startswith(PQ_KEY_PREFIXES):
        return "pq"
    return "classical"


def key_ref(key) -> str:
    """Canonical string for comparing a key against signer inputs."""
    if isinstance(key, PublicKeyVariant):
        return key.to_public_key_string()
    if isinstance(key, dict):
        inner = key.get("key") or key.get("public_key")
        if inner is not None:
            return key_ref(inner)
        type_id = key.get("type")
        data = key.get("data")
        if isinstance(type_id, int) and data is not None:
            return PublicKeyVariant((type_id, data)).to_public_key_string()
    if (
        isinstance(key, (tuple, list))
        and len(key) == 2
        and isinstance(key[0], int)
        and key[0] in ALL_KEY_TYPES
    ):
        return PublicKeyVariant((key[0], key[1])).to_public_key_string()
    return str(key)


def _key_auth_entries(authority) -> list:
    """Merge ``key_auths``, ``pq_key_auths``, and ``address_auths`` into ``(key, weight, hybrid)``."""
    entries = []
    for field_name in ("key_auths", "pq_key_auths", "address_auths"):
        for entry in _field(authority, field_name) or []:
            if isinstance(entry, dict):
                key = entry.get("key") or entry.get("public_key") or entry.get("address")
                weight = entry.get("weight", 0)
            else:
                key = entry[0]
                weight = entry[1]
            entries.append((key, int(weight)))
    return entries


def authority_key_auths(authority) -> list:
    """Return ``[(key_ref, weight), ...]`` for an authority."""
    return [(key_ref(key), weight) for key, weight in _key_auth_entries(authority)]


def authority_account_auths(authority) -> list:
    """Return ``[(account_id, weight), ...]`` for an authority."""
    auths = []
    for entry in _field(authority, "account_auths") or []:
        if isinstance(entry, dict):
            account = entry.get("account") or entry.get("account_id")
            weight = entry.get("weight", 0)
        else:
            account = entry[0]
            weight = entry[1]
        auths.append((str(account), int(weight)))
    return auths


def authority_class(authority) -> str:
    """Classify an authority as classical-only, mixed, pq-only or and-hybrid.

    Classification is based on whether classical weight and/or PQ weight
    reaches the authority threshold, per Spec 4.14:

    - classical-only: Classical weight >= threshold (PQ keys may exist but
      don't help)
    - pq-only: PQ weight >= threshold (classical keys may exist but don't help)
    - and-hybrid: Both classical and PQ weight >= threshold (both alone
      sufficient), OR both exist but neither alone sufficient (both needed
      together)
    - mixed: Both classical and PQ keys exist but neither alone reaches
      threshold (needs both together)

    Parameters
    ----------
    authority : dict or object
        Authority object with ``weight_threshold``, ``key_auths`` and
        optional ``pq_key_auths`` fields.

    Returns
    -------
    str
        One of ``AUTHORITY_CLASSICAL_ONLY``, ``AUTHORITY_PQ_ONLY``,
        ``AUTHORITY_AND_HYBRID`` or ``AUTHORITY_MIXED``.
    """
    if not authority:
        return AUTHORITY_CLASSICAL_ONLY

    if isinstance(authority, dict):
        weight_threshold = authority.get("weight_threshold", 0)
        key_auths = authority.get("key_auths", [])
        pq_key_auths = authority.get("pq_key_auths", [])
    else:
        weight_threshold = getattr(authority, "weight_threshold", 0)
        key_auths = getattr(authority, "key_auths", [])
        pq_key_auths = getattr(authority, "pq_key_auths", [])

    if weight_threshold is None:
        weight_threshold = 0

    try:
        threshold = int(weight_threshold)
    except (TypeError, ValueError):
        threshold = 0

    classical_weight = 0
    pq_weight = 0
    classical_count = 0
    pq_count = 0

    for entry in key_auths or []:
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            try:
                classical_weight += int(entry[1])
                classical_count += 1
            except (TypeError, ValueError):
                pass

    for entry in pq_key_auths or []:
        if isinstance(entry, (list, tuple)) and len(entry) >= 2:
            try:
                pq_weight += int(entry[1])
                pq_count += 1
            except (TypeError, ValueError):
                pass

    classical_reaches = threshold > 0 and classical_weight >= threshold
    pq_reaches = threshold > 0 and pq_weight >= threshold

    # No keys at all → classical-only
    if classical_count == 0 and pq_count == 0:
        return AUTHORITY_CLASSICAL_ONLY

    # PQ alone suffices → pq-only, regardless of classical presence (A3 §4.12)
    if pq_reaches:
        return AUTHORITY_PQ_ONLY

    # Only PQ keys exist (but PQ doesn't reach threshold) → pq-only
    if pq_count > 0 and classical_count == 0:
        return AUTHORITY_PQ_ONLY

    # Only classical keys exist and classical suffices → classical-only
    if classical_reaches and pq_count == 0:
        return AUTHORITY_CLASSICAL_ONLY

    # Neither leg alone suffices, but both together do → and-hybrid
    if (
        not classical_reaches
        and not pq_reaches
        and classical_weight + pq_weight >= threshold
    ):
        return AUTHORITY_AND_HYBRID

    # Everything else → mixed
    return AUTHORITY_MIXED


def authority_weight(authority) -> int:
    """64-bit sum of key and account weights (never wraps)."""
    return sum(weight for _key, weight in authority_key_auths(authority)) + sum(
        weight for _account, weight in authority_account_auths(authority)
    )


def authority_satisfied(
    authority,
    signers: Optional[Iterable] = None,
    satisfied_accounts: Optional[Iterable] = None,
) -> bool:
    """True when the signers reach the authority's ``weight_threshold``."""
    if authority is None:
        return False
    threshold = int(_field(authority, "weight_threshold", 1) or 0)
    if threshold <= 0:
        return True
    signer_refs = {key_ref(signer) for signer in (signers or [])}
    account_refs = {str(account) for account in (satisfied_accounts or [])}
    total = 0
    for key, weight in authority_key_auths(authority):
        if key in signer_refs:
            total += weight
    for account, weight in authority_account_auths(authority):
        if account in account_refs:
            total += weight
    return total >= threshold


def _select(authority, available_refs: Optional[set], greedy: bool = True) -> dict:
    """Pick key auths grouped by key kind.

    When ``greedy`` is True (used by ``required_signatures_pq`` with available
    keys), entries are taken in deterministic order until the threshold is
    reached. When ``greedy`` is False, every referenced entry is returned
    (used by ``potential_signatures_pq`` and by
    ``required_signatures_pq`` without available keys).
    """
    entries = _key_auth_entries(authority)
    if available_refs is not None:
        entries = [
            (key, weight) for key, weight in entries if key_ref(key) in available_refs
        ]
    threshold = int(_field(authority, "weight_threshold", 1) or 0)
    # Deterministic order: heaviest key first, then canonical key string.
    ordered = sorted(entries, key=lambda item: (-item[1], key_ref(item[0])))
    selected = []
    total = 0
    for key, weight in ordered:
        selected.append((key, weight))
        total += weight
        if greedy and threshold and total >= threshold:
            break
    result = {"classical": [], "pq": []}
    for key, weight in selected:
        ref = key_ref(key)
        bucket = "pq" if key_kind(key) == "pq" else "classical"
        if ref not in result[bucket]:
            result[bucket].append(ref)
    for bucket in result:
        result[bucket].sort()
    return result


def potential_signatures_pq(authority) -> dict:
    """Every key that could sign for ``authority``: ``{classical, pq}``."""
    return _select(authority, None, greedy=False)


def required_signatures_pq(authority, available_keys=None) -> dict:
    """Keys still required to satisfy ``authority``.

    With ``available_keys``, the result holds only keys the caller holds and
    that the authority references, chosen greedily to reach the threshold.
    Without it, every referenced key is returned.
    """
    if available_keys is None:
        return _select(authority, None, greedy=False)
    available_refs = {key_ref(key) for key in available_keys}
    return _select(authority, available_refs, greedy=True)


def verify_account_authority(
    account,
    signatures,
    permission: str = "active",
    satisfied_accounts: Optional[Iterable] = None,
) -> bool:
    """Verify that ``signatures`` satisfy ``account[permission]``.

    ``signatures`` is an iterable of public keys (base58 strings,
    ``PublicKeyVariant`` instances, or ``(type, data)`` pairs). PQ keys are
    matched against ``key_auths`` / ``pq_key_auths`` by canonical encoding.
    """
    authority = _field(account, permission)
    if authority is None:
        raise ValueError("account has no %s authority" % permission)
    if isinstance(signatures, (str, bytes, PublicKeyVariant)):
        signatures = [signatures]
    return authority_satisfied(authority, signatures, satisfied_accounts)


def is_authority_impossible(authority) -> bool:
    """True when the authority's total weight cannot reach its threshold.

    The weight sum is computed with 64-bit precision (Python ints are
    arbitrary-precision), so a sum above 65535 does not wrap.
    """
    if authority is None:
        return True
    threshold = int(_field(authority, "weight_threshold", 1) or 0)
    total = authority_weight(authority)
    return total < threshold


def satisfy_authority(authority, signers) -> bool:
    """True when the given signers satisfy the authority's threshold."""
    if authority is None:
        return False
    if isinstance(signers, (str, bytes, PublicKeyVariant)):
        signers = [signers]
    return authority_satisfied(authority, signers)
