# SPDX-License-Identifier: Apache-2.0
"""Codebase integrity: hash computation and verification."""
from __future__ import annotations

from integrity import compute_codebase_hash

_DEPLOYMENT_INTEGRITY: dict = {}


def _init_integrity() -> dict:
    """Compute the hash once. An error stops the start: no audit entry without a hash."""
    global _DEPLOYMENT_INTEGRITY
    if not _DEPLOYMENT_INTEGRITY:
        _DEPLOYMENT_INTEGRITY = compute_codebase_hash()
    return _DEPLOYMENT_INTEGRITY


def get_deployment_integrity() -> dict:
    """Return current codebase hash and metadata (for audit and /system/integrity)."""
    return _init_integrity()


def verify_codebase_hash(expected: str) -> dict:
    """Re-walk the tree and compare to expected. Does not use the startup cache."""
    current = compute_codebase_hash()
    current_hash = current.get("codebase_hash", "unknown")
    return {
        "verified": current_hash == expected,
        "expected_hash": expected,
        "current_hash": current_hash,
        "computed_at": current.get("computed_at", ""),
        "file_count": current.get("file_count", 0),
    }
