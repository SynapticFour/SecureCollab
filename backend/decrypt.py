# SPDX-License-Identifier: Apache-2.0
#!/usr/bin/env python3
"""Finalize an encrypted result.json with a local secret context. Never run on the server."""
from __future__ import annotations

import getpass
import json
import sys
from pathlib import Path

from algorithms import finalize_encrypted_result  # also makes the SDK importable
from securecollab.crypto import unwrap_secret


def format_result(data: dict) -> str:
    lines = ["========== Result (decrypted locally) =========="]
    for k, v in data.items():
        lines.append(f"  {k}: {v}")
    lines.append("")
    lines.append("Raw data was not decrypted on the server.")
    return "\n".join(lines)


def main() -> None:
    result_path = Path("result.json")
    secret_path = Path("encrypted.secret")
    if len(sys.argv) >= 2:
        result_path = Path(sys.argv[1])
    if len(sys.argv) >= 3:
        secret_path = Path(sys.argv[2])
    if not result_path.exists():
        print(f"Error: {result_path} not found.", file=sys.stderr)
        sys.exit(1)
    if not secret_path.exists():
        print(f"Error: secret file {secret_path} not found.", file=sys.stderr)
        sys.exit(1)
    data = json.loads(result_path.read_text(encoding="utf-8"))
    if data.get("encrypted"):
        password = sys.argv[3] if len(sys.argv) >= 4 else getpass.getpass("Password of the secret key: ")
        data = finalize_encrypted_result(unwrap_secret(secret_path.read_bytes(), password), data)
    print(format_result(data))


if __name__ == "__main__":
    main()
