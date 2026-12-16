# -*- coding: utf-8 -*-
"""Pure parsers for post-quantum chain status (Spec v2.0 Sections 4.14 and 13.1).

The three discovery surfaces required by Spec v2.0 Sections 4.14 and 13.1
(get_protection_status, get_scheme_status, get_anchor_status) need the same
chain parameters and block-header fields. The parsing lives here so the Python
client can compute status locally without depending on core RPC exposure,
mirroring JS pq-status.js exactly.

Chain parameters are read from chain_parameters.extensions (the ``ext`` field
of ``chain_parameters`` as returned by ``get_global_properties``):

   pq_serialization_active   bool     PQ wire serialization is latched on
   pq_emergency_sunset       bool     one-way emergency sunset latch
   disabled_pq_schemes       uint32   bit set over pq_public_key_type tags
   pq_authority_deadline     time     legacy authority sunset, 0 = disabled
   pq_protected_profile_active bool   protected-profile enforcement is on

Extensions may arrive as ``{"value": {...}}`` (pq_gated wrapper) or as the
bare object ``{...}`` directly; both forms are accepted.
"""

from __future__ import annotations

from typing import Any, Optional

# Hard fork activation constant (Spec 10.1, HARDFORK_BTS_PQ_1_TIME).
HARDFORK_BTS_PQ_1_TIME = 1924992000  # 2031-01-01T00:00:00Z

# PQ schemes indexed by pq_public_key_type tag (Spec Appendix F.3).
# Bit N of disabled_pq_schemes disables the scheme with tag N.
PQ_SCHEMES = [
    {"tag": 0, "key": "mldsa87", "algorithm": "ML-DSA-87", "implemented": True},
    {"tag": 1, "key": "mldsa65", "algorithm": "ML-DSA-65", "implemented": False},
    {"tag": 2, "key": "slhdsa", "algorithm": "SLH-DSA", "implemented": True},
    {
        "tag": 3,
        "key": "sha256_commitment",
        "algorithm": "SHA-256 commitment",
        "implemented": True,
    },
]


def _uint32(value: Any) -> int:
    """Clamp value to unsigned 32-bit range."""
    if value is None:
        return 0
    try:
        return int(value) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return 0


def _extensions_value(chain_parameters: Any) -> dict:
    """Read the extensions object from chain_parameters.

    Accepts either ``{"extensions": {"value": {...}, ...}}`` (pq_gated wrapper)
    or ``{"extensions": {...}}`` (bare object).
    """
    if not isinstance(chain_parameters, dict):
        return {}
    extensions = chain_parameters.get("extensions", {})
    if (
        isinstance(extensions, dict)
        and "value" in extensions
        and isinstance(extensions["value"], dict)
    ):
        return extensions["value"]
    if isinstance(extensions, dict):
        return extensions
    return {}


def _pq_gated_value(obj: Any, key: str) -> Any:
    """Read a possibly pq_gated field: ``{"value": ...}`` or bare value."""
    if not isinstance(obj, dict):
        return None
    val = obj.get(key)
    if isinstance(val, dict) and "value" in val:
        return val["value"]
    return val


def read_pq_parameters(chain_parameters: Any) -> dict:
    """Read the PQ fields from a chain_parameters object.

    Parameters
    ----------
    chain_parameters : dict or object
        The ``parameters`` object from ``get_global_properties``, which
        contains an ``extensions`` field (possibly pq_gated).

    Returns
    -------
    dict
        {
            "serialization_active": bool,
            "emergency_sunset": bool,
            "disabled_schemes": int,       # bit mask over pq_public_key_type tags
            "authority_deadline": int,     # unix seconds, 0 = disabled
            "protected_profile_active": bool,
        }
    """
    value = _extensions_value(chain_parameters)
    return {
        "serialization_active": bool(_pq_gated_value(value, "pq_serialization_active")),
        "emergency_sunset": bool(_pq_gated_value(value, "pq_emergency_sunset")),
        "disabled_schemes": _uint32(_pq_gated_value(value, "disabled_pq_schemes")),
        "authority_deadline": _uint32(_pq_gated_value(value, "pq_authority_deadline")),
        "protected_profile_active": bool(
            _pq_gated_value(value, "pq_protected_profile_active")
        ),
    }


def authority_class(authority: Any) -> str:
    """Four-class authority classification (Spec 4.14).

    Classifies an authority object as classical-only, mixed, pq-only, or
    and-hybrid based on whether classical weight and/or PQ weight reaches
    the authority threshold.

    Parameters
    ----------
    authority : dict or object
        Authority object with ``weight_threshold``, ``key_auths`` (classical),
        and ``pq_key_auths`` (post-quantum) fields.

    Returns
    -------
    str
        "classical-only", "mixed", "pq-only", or "and-hybrid".
    """
    if not authority:
        return "classical-only"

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
        return "classical-only"

    # PQ alone suffices → pq-only, regardless of classical presence (A3 §4.12)
    if pq_reaches:
        return "pq-only"

    # Only PQ keys exist (but PQ doesn't reach threshold) → pq-only
    if pq_count > 0 and classical_count == 0:
        return "pq-only"

    # Only classical keys exist and classical suffices → classical-only
    if classical_reaches and pq_count == 0:
        return "classical-only"

    # Neither leg alone suffices, but both together do → and-hybrid
    if (
        not classical_reaches
        and not pq_reaches
        and classical_weight + pq_weight >= threshold
    ):
        return "and-hybrid"

    # Everything else → mixed
    return "mixed"


def migration_class(chain_parameters: Any, authority: Any = None) -> str:
    """Authority migration class (Spec 4.14).

    With per-account authority data, classifies as classical-only, mixed,
    pq-only, or and-hybrid based on whether classical/PQ weight reaches
    threshold. Without authority data, falls back to chain parameter:
    classical-only before activation and and-hybrid after.

    Parameters
    ----------
    chain_parameters : dict or object
        chain_parameters from get_global_properties.
    authority : dict or object, optional
        Account authority with weight_threshold, key_auths, pq_key_auths.

    Returns
    -------
    str
        "classical-only", "mixed", "pq-only", or "and-hybrid".
    """
    if authority is not None:
        return authority_class(authority)
    pq = read_pq_parameters(chain_parameters)
    if pq["serialization_active"]:
        return "and-hybrid"
    return "classical-only"


def compute_scheme_status(chain_parameters: Any) -> dict:
    """Per-scheme enablement from the disabled_pq_schemes bit set.

    Parameters
    ----------
    chain_parameters : dict or object
        chain_parameters from get_global_properties.

    Returns
    -------
    dict
        {
            "disabled_bitmask": int,
            "emergency_sunset": bool,
            "serialization_active": bool,
            "mldsa87": bool,
            "mldsa65": bool,
            "slhdsa": bool,
            "sha256_commitment": bool,
        }
    """
    pq = read_pq_parameters(chain_parameters)
    status = {
        "disabled_bitmask": pq["disabled_schemes"],
        "emergency_sunset": pq["emergency_sunset"],
        "serialization_active": pq["serialization_active"],
    }
    for scheme in PQ_SCHEMES:
        status[scheme["key"]] = (pq["disabled_schemes"] & (1 << scheme["tag"])) == 0
    return status


def get_hard_fork_time(chain_parameters: Any = None) -> int:
    """Get hard fork activation time from chain parameters or spec constant.

    Parameters
    ----------
    chain_parameters : dict or object, optional
        chain_parameters from get_global_properties.

    Returns
    -------
    int
        Unix timestamp of hard fork activation.
    """
    if chain_parameters is not None:
        value = _extensions_value(chain_parameters)
        hf_time = _pq_gated_value(value, "hardfork_bts_pq_1_time")
        if hf_time is not None:
            try:
                return int(hf_time)
            except (TypeError, ValueError):
                pass
    return HARDFORK_BTS_PQ_1_TIME


def _normalize_profile(profile: Any) -> Optional[dict]:
    """Normalize a protected_profile object to a plain dict."""
    if not profile:
        return None
    if isinstance(profile, dict):
        return {
            "owner_change_delay_sec": _uint32(profile.get("owner_change_delay_sec")),
            "recovery_contest_period_sec": _uint32(
                profile.get("recovery_contest_period_sec")
            ),
            "guardians": profile.get("guardians", []),
            "vault_mode": bool(profile.get("vault_mode")),
            "light_profile": bool(profile.get("light_profile")),
        }
    return None


def compute_protection_status(chain_parameters: Any, account: Any = None) -> dict:
    """Protected-account status for one account.

    Parameters
    ----------
    chain_parameters : dict or object
        chain_parameters from get_global_properties.
    account : dict or object, optional
        Account object from get_accounts. May contain ``protected_profile`` or
        ``protectedProfile`` field, plus ``owner``/``active`` authority objects.

    Returns
    -------
    dict
        {
            "authority_class": str,   # "classical-only", "mixed", "pq-only", "and-hybrid"
            "is_protected": bool,     # protected profile active
            "enabled_schemes": dict,  # per-scheme enabled flags
            "disabled_schemes": int,  # disabled_pq_schemes bitmask
            "anchor_state": object,   # state anchor status
            "history_root": str or None,
            "sync_source": str,
            "fork_time": int,         # hard fork activation time
            "deadline": int,          # authority_deadline unix seconds
            "account": str or None,
        }
    """
    pq = read_pq_parameters(chain_parameters)
    profile = (
        _normalize_profile(
            account.get("protected_profile")
            if isinstance(account, dict)
            else getattr(account, "protected_profile", None)
            if account
            else None
        )
        if account
        else None
    )
    account_id = None
    if account:
        if isinstance(account, dict):
            account_id = account.get("id") or account.get("name")
        else:
            account_id = getattr(account, "id", None) or getattr(account, "name", None)

    # Compute four-class authority classification from account authority
    authority = None
    if account:
        if isinstance(account, dict):
            authority = account.get("active") or account.get("owner")
        else:
            authority = getattr(account, "active", None) or getattr(
                account, "owner", None
            )
    authority_class_result = migration_class(chain_parameters, authority)

    # Enabled/disabled schemes bitmask
    disabled_schemes = pq["disabled_schemes"]
    enabled_schemes = {}
    for scheme in PQ_SCHEMES:
        enabled_schemes[scheme["key"]] = (disabled_schemes & (1 << scheme["tag"])) == 0

    # Anchor state from chain parameters
    anchor_state = {
        "active": False,
        "history_root": None,
        "sync_source": "chain",
    }

    fork_time = get_hard_fork_time(chain_parameters)

    return {
        # Backward-compatible field names
        "account": account_id,
        "active": pq["protected_profile_active"],
        "protected": profile is not None,
        "class": authority_class_result,
        "deadline": pq["authority_deadline"],
        "fork_time": fork_time,
        "profile": profile,
        # Documented field names per Spec v2.0 Section 13.1
        "authority_class": authority_class_result,
        "is_protected": profile is not None,
        "enabled_schemes": enabled_schemes,
        "disabled_schemes": disabled_schemes,
        "anchor_state": anchor_state,
        "history_root": anchor_state.get("latest_anchor"),
        "sync_source": anchor_state.get("sync_source"),
    }


def parse_anchor_status(block_header: Any = None, block_num: Any = None) -> dict:
    """Canonical state-hash anchor status from a block header.

    ``state_anchor`` is ``fc::raw::pq_gated<fc::sha256>`` (BSIP-145): absent
    from block headers in legacy format, a 32-byte state hash in current
    format. RPC responses give the bare hex string; a decoded
    ``{"value": ...}`` wrapper is also accepted.

    Parameters
    ----------
    block_header : dict or object, optional
        signed_block_header from get_block_header.
    block_num : int, optional
        Block number the header belongs to.

    Returns
    -------
    dict
        {
            "active": bool,
            "latest_anchor": str or None,
            "anchor_block": int or None,
            "source": str,   # "block_header"
        }
    """
    anchor = None
    if block_header is not None:
        if isinstance(block_header, dict):
            anchor = block_header.get("state_anchor")
        else:
            anchor = getattr(block_header, "state_anchor", None)

    if anchor is not None and isinstance(anchor, dict) and "value" in anchor:
        anchor = anchor["value"]

    if isinstance(anchor, (bytes, bytearray)):
        anchor = bytes(anchor).hex()

    if isinstance(anchor, str) and len(anchor) > 0:
        return {
            "active": True,
            "latest_anchor": anchor,
            "anchor_block": block_num if isinstance(block_num, int) else None,
            "source": "block_header",
        }
    return {
        "active": False,
        "latest_anchor": None,
        "anchor_block": None,
        "source": "block_header",
    }


__all__ = [
    "HARDFORK_BTS_PQ_1_TIME",
    "PQ_SCHEMES",
    "read_pq_parameters",
    "get_hard_fork_time",
    "migration_class",
    "authority_class",
    "compute_scheme_status",
    "compute_protection_status",
    "parse_anchor_status",
]
