# SPDX-License-Identifier: Apache-2.0
#!/usr/bin/env python3
"""Encrypt a CSV locally. The secret key is never written into the .bin."""
from __future__ import annotations

import base64
import json
import os
import sys
from pathlib import Path

import tenseal as ts
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes as crypto_hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from app.services.bundle import dump_bundle


def _read_numeric_columns(csv_path: Path) -> tuple[list[str], dict[str, list[float]], int]:
    from securecollab.crypto import CryptoError, read_csv_for_encryption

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

    context = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=8192,
        coeff_mod_bit_sizes=[60, 40, 40, 60],
    )
    context.generate_galois_keys()
    context.global_scale = 2**40
    secret_path = out_path.with_suffix(".secret")
    raw_secret = context.serialize(save_secret_key=True)
    password = (sys.argv[3] if len(sys.argv) >= 4 else "").strip()
    if not password:
        raise SystemExit(
            "Error: pass the password as the third argument "
            "(secret is Fernet-wrapped; never written in plaintext)."
        )
    salt = os.urandom(16)
    kdf = PBKDF2HMAC(algorithm=crypto_hashes.SHA256(), length=32, salt=salt, iterations=600_000)
    key = base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))
    secret_path.write_bytes(b"SCF1" + salt + Fernet(key).encrypt(raw_secret))
    try:
        secret_path.chmod(0o600)
    except OSError as e:
        secret_path.unlink(missing_ok=True)
        raise SystemExit(f"Error: could not restrict secret key permissions: {e}") from e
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
