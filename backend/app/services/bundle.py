# SPDX-License-Identifier: Apache-2.0
"""Ciphertext codec. Implementation lives in the SDK so the two copies cannot drift."""
from __future__ import annotations

import sys
from pathlib import Path

_SDK_ROOT = Path(__file__).resolve().parents[3] / "sdk"
if str(_SDK_ROOT) not in sys.path:
    sys.path.insert(0, str(_SDK_ROOT))

from securecollab.bundle import BUNDLE_VERSION, BundleError, dump_bundle, load_bundle  # noqa: E402
from securecollab.crypto import load_public_context  # noqa: E402
from securecollab.exceptions import CryptoError  # noqa: E402

__all__ = [
    "BUNDLE_VERSION",
    "BundleError",
    "CryptoError",
    "dump_bundle",
    "load_bundle",
    "load_public_context",
]
