# -*- coding: utf-8 -*-
"""Backend selection and registry.

The active backend is chosen by the ``BITSHARES_PQ_BACKEND`` environment
variable (``cryptography`` or ``liboqs``), defaulting to ``cryptography``.
The liboqs backend is optional: it is only registered when ``liboqs-python``
is installed, so the package imports cleanly without it.
"""

from __future__ import annotations

import os
from typing import Optional

from .backend import AbstractPQBackend, BackendUnavailable

BACKEND_CRYPTOGRAPHY = "cryptography"
BACKEND_LIBOQS = "liboqs"

_backend: Optional[AbstractPQBackend] = None


def get_backend() -> AbstractPQBackend:
    """Return the active PQ backend, instantiating it on first use."""
    global _backend
    if _backend is not None:
        return _backend
    requested = os.environ.get("BITSHARES_PQ_BACKEND", BACKEND_CRYPTOGRAPHY)
    _backend = _load_backend(requested)
    return _backend


def set_backend(backend: AbstractPQBackend) -> None:
    """Override the active backend (mainly for tests)."""
    global _backend
    _backend = backend


def reset_backend() -> None:
    """Clear the cached backend so it is re-selected on next ``get_backend``."""
    global _backend
    _backend = None


def _load_backend(name: str) -> AbstractPQBackend:
    if name == BACKEND_CRYPTOGRAPHY:
        from .cryptography import CryptographyBackend

        return CryptographyBackend()
    if name == BACKEND_LIBOQS:
        from .liboqs import LibOQSBackend

        return LibOQSBackend()
    raise BackendUnavailable(
        "unknown PQ backend %r; use %s or %s"
        % (name, BACKEND_CRYPTOGRAPHY, BACKEND_LIBOQS)
    )
