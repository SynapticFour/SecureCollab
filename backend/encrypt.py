# SPDX-License-Identifier: Apache-2.0
#!/usr/bin/env python3
"""Encrypt a CSV locally. The secret key is never written into the .bin."""
from __future__ import annotations

import getpass
import json
import sys
from pathlib import Path

import tenseal as ts

from app.services.bundle import dump_bundle  # also makes the SDK importable
from securecollab.crypto import (
    CryptoError,
    check_value_range,
    new_secret_context,
    read_csv_for_encryption,
    wrap_secret,
    write_private_file,
)


def _read_numeric_columns(csv_path: Path) -> tuple[list[str], dict[str, list[float]], int]:
    try:
        return read_csv_for_encryption(csv_path, "exclude")
    except CryptoError as e:
        raise SystemExit(str(e)) from e


def main() -> None:
    csv_path = Path("sample_clinical_data.csv")
    out_path = Path("encrypted.bin")
    if len(sys.argv) >= 2:
        csv_path = Path(sys.argv[1])
    if len(sys.argv) >= 3:
        out_path = Path(sys.argv[2])
    if not csv_path.exists():
        print(f"Error: {csv_path} not found.", file=sys.stderr)
        sys.exit(1)

    numeric_columns, column_vectors, n = _read_numeric_columns(csv_path)
    print("Encrypted columns:", ", ".join(numeric_columns))

    password = sys.argv[3] if len(sys.argv) >= 4 else getpass.getpass("Password for the secret key: ")
    try:
        check_value_range(column_vectors)
        context = new_secret_context()
        secret_path = out_path.with_suffix(".secret")
        write_private_file(secret_path, wrap_secret(context.serialize(save_secret_key=True), password))
    except CryptoError as e:
        raise SystemExit(f"Error: {e}") from e
    vectors_serialized = {
        col: ts.ckks_vector(context, column_vectors[col]).serialize()
        for col in numeric_columns
    }
    context.make_context_public()
    bundle = {
        "public_context": context.serialize(),
        "vectors": vectors_serialized,
        "columns": numeric_columns,
        "n": n,
    }
    out_path.write_bytes(dump_bundle(bundle))
    print(f"Encrypted {len(numeric_columns)} columns, {n} rows -> {out_path}")
    print(f"Secret key written to {secret_path} (not uploaded).")
    print("Columns JSON (upload form field 'columns'):")
    print(json.dumps(numeric_columns))


if __name__ == "__main__":
    main()
