# SPDX-License-Identifier: Apache-2.0
"""Shared test helpers."""
from functools import lru_cache

import tenseal as ts
from app.core.tokens import issue_access_token
from app.services.bundle import dump_bundle
from app.services.user_service import ensure_user
from securecollab.crypto import generate_contexts

TEST_PASSWORD = "test-pass-ok"


def auth_headers(email: str) -> dict[str, str]:
    ensure_user(email, TEST_PASSWORD)
    token = issue_access_token(email)
    return {"Authorization": f"Bearer {token}"}


@lru_cache
def _key_pair(name: str) -> tuple[bytes, bytes]:
    return generate_contexts()


def key_pair(name: str = "study") -> tuple[bytes, bytes]:
    """A real (public, secret) CKKS key pair, created once per test run."""
    return _key_pair(name)


def encrypted(columns: dict[str, list[float]], key: str = "study") -> dict:
    """Encrypt columns with a test key. Returns an in-memory bundle."""
    public, _ = key_pair(key)
    ctx = ts.context_from(public)
    return {
        "public_context": public,
        "vectors": {name: ts.ckks_vector(ctx, v).serialize() for name, v in columns.items()},
        "columns": list(columns),
        "n": len(next(iter(columns.values()))),
    }


def dummy_bundle_bytes(columns: list[str] | None = None, n: int = 1) -> bytes:
    return dump_bundle(encrypted({c: [1.0] * n for c in columns or ["col1"]}))
