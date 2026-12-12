# -*- coding: utf-8 -*-
"""PQ wire-format selection for python-bitshares (mirrors fc::raw::pq_format).

Core serializes genesis-era structures in two formats:

``legacy``
    Emit only genesis-era bytes. PQ-gated fields emit zero bytes. Historical
    blocks and pre-fork transaction bytes must stay byte-identical.

``current``
    Emit the full bytes, including PQ-gated fields appended after the
    genesis-era fields.

The default is ``legacy`` so nothing gains PQ fields by accident. A caller
that builds a post-fork transaction (for example ``account_migrate_pq``)
enters ``pq_format(PQ_FORMAT_CURRENT)`` for the serialization pass.

Mirrors ``libraries/fc/include/fc/io/pq_format.hpp``.
"""

from __future__ import annotations

from contextlib import contextmanager

#: Genesis-era bytes only. PQ-gated fields emit zero bytes.
PQ_FORMAT_LEGACY = 0
#: Full bytes including PQ-gated fields.
PQ_FORMAT_CURRENT = 1

_current = PQ_FORMAT_LEGACY


def get_pq_format() -> int:
    """Return the active PQ wire format (``PQ_FORMAT_LEGACY`` by default)."""
    return _current


def set_pq_format(fmt: int) -> int:
    """Set the active PQ wire format and return the previous value."""
    global _current
    if fmt not in (PQ_FORMAT_LEGACY, PQ_FORMAT_CURRENT):
        raise ValueError("unknown PQ format %r" % (fmt,))
    previous = _current
    _current = fmt
    return previous


@contextmanager
def pq_format(fmt: int):
    """Temporarily select a PQ wire format, restoring it on exit."""
    previous = set_pq_format(fmt)
    try:
        yield
    finally:
        set_pq_format(previous)
