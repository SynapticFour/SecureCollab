# SPDX-License-Identifier: Apache-2.0
"""HE key generation, Fernet-protected secret storage, local encrypt. No XOR fallback."""
from __future__ import annotations

import base64
import csv
import hashlib
import math
import os
from pathlib import Path
from typing import Any

from .bundle import dump_bundle
from .exceptions import CryptoError

try:
    import tenseal as ts
except ImportError:
    ts = None  # type: ignore

try:
    from cryptography.fernet import Fernet, InvalidToken
    from cryptography.hazmat.primitives import hashes as crypto_hashes
    from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
except ImportError:
    Fernet = None  # type: ignore
    InvalidToken = ValueError  # type: ignore
    crypto_hashes = None  # type: ignore
    PBKDF2HMAC = None  # type: ignore

PBKDF2_ITERATIONS = 600_000
SECRET_KEY_SALT_LEN = 16
FERNET_MAGIC = b"SCF1"


def _sha3(*parts: bytes | str) -> str:
    h = hashlib.sha3_256()
    for p in parts:
        h.update(p.encode("utf-8") if isinstance(p, str) else p)
    return h.hexdigest()


def state_root() -> Path:
    """Directory for local keys, audit logs, and commitment logs."""
    override = os.environ.get("SECURECOLLAB_STATE_DIR", "").strip()
    path = Path(override) if override else Path.home() / ".securecollab"
    path.mkdir(parents=True, exist_ok=True)
    return path


def local_state_path(*parts: str) -> Path:
    """Path under the state directory, not the process working directory."""
    path = state_root().joinpath(*parts)
    path.parent.mkdir(parents=True, exist_ok=True)
    return path


def secret_key_dir() -> Path:
    """Directory for Fernet-wrapped secret contexts. Not the process working directory."""
    override = os.environ.get("SECURECOLLAB_KEY_DIR", "").strip()
    path = Path(override) if override else state_root() / "keys"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _safe_name(institution_email: str) -> str:
    return "".join(c if c.isalnum() or c in "._-" else "_" for c in institution_email)


def _secret_key_path(institution_email: str) -> Path:
    return secret_key_dir() / f"{_safe_name(institution_email)}_secret.key"


# CKKS parameters. The products x*x*x and x*x*mask need two rescales. After them only
# the 60- and 27-bit primes are left, which leaves 2^51 for a sum at this scale. With the
# former [60, 40, 40, 60] at 2^40 it was 2^19, so real data wrapped around unnoticed.
# 217 bits is below the 218 allowed for 128-bit security at N=8192.
# The scale is the 35-bit prime that the first rescale divides by, so that a square
# keeps its scale exactly.
CKKS_POLY_DEGREE = 8192
CKKS_MODULUS_BITS = (60, 27, 35, 35, 60)
CKKS_SCALE = 34359410689
# Largest allowed sum of |x|^3 in one column of one upload. 2^51 is the hard limit for
# all uploads of a study together; this leaves room for 64 of them.
MAX_CUBE_SUM = 2.0**45


def new_secret_context() -> Any:
    """Create a CKKS context that holds the secret key."""
    if ts is None:
        raise CryptoError("TenSEAL is not installed")
    ctx = ts.context(
        ts.SCHEME_TYPE.CKKS,
        poly_modulus_degree=CKKS_POLY_DEGREE,
        coeff_mod_bit_sizes=list(CKKS_MODULUS_BITS),
    )
    ctx.generate_galois_keys()
    ctx.global_scale = CKKS_SCALE
    return ctx


def load_public_context(public_ctx_bytes: bytes) -> Any:
    """Load a study key. Refuses secret keys and contexts made with other parameters."""
    if ts is None:
        raise CryptoError("TenSEAL is not installed")
    try:
        ctx = ts.context_from(public_ctx_bytes)
    except Exception as e:  # TenSEAL raises several unrelated types here
        raise CryptoError("Not a TenSEAL context") from e
    if ctx.has_secret_key():
        raise CryptoError("This context contains the secret key. It must stay on your machine.")
    if not ctx.has_galois_keys() or ctx.global_scale != CKKS_SCALE:
        raise CryptoError(
            "The key was made with other CKKS parameters. Create a new one with generate-key."
        )
    return ctx


def generate_contexts() -> tuple[bytes, bytes]:
    """Return (public_context_bytes, secret_context_bytes)."""
    ctx = new_secret_context()
    secret_ctx = ctx.serialize(save_secret_key=True)
    ctx.make_context_public()
    return ctx.serialize(), secret_ctx


def wrap_secret(context_bytes: bytes, password: str) -> bytes:
    """Encrypt a secret context with a password."""
    if not password:
        raise CryptoError("Password must not be empty")
    salt = os.urandom(SECRET_KEY_SALT_LEN)
    return FERNET_MAGIC + salt + _fernet(password, salt).encrypt(context_bytes)


def unwrap_secret(raw: bytes, password: str) -> bytes:
    """Undo ``wrap_secret``."""
    start = len(FERNET_MAGIC) + SECRET_KEY_SALT_LEN
    if not raw.startswith(FERNET_MAGIC) or len(raw) <= start:
        raise CryptoError("Secret key file is not in Fernet format (legacy XOR files are not supported)")
    try:
        return _fernet(password, raw[len(FERNET_MAGIC):start]).decrypt(raw[start:])
    except InvalidToken as e:
        raise CryptoError("Wrong password or damaged secret key file") from e


def _fernet(password: str, salt: bytes) -> Any:
    if Fernet is None:
        raise CryptoError("cryptography is required for secret keys (no XOR fallback)")
    kdf = PBKDF2HMAC(
        algorithm=crypto_hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=PBKDF2_ITERATIONS,
    )
    return Fernet(base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8"))))


def write_private_file(path: Path, data: bytes) -> None:
    """Write a file that only the owner can read, from the first byte on."""
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(data)


def public_key_path(institution_email: str) -> Path:
    """Where generate-key stores the public context (tens of MB, too large to paste)."""
    return _secret_key_path(institution_email).with_name(
        f"{_safe_name(institution_email)}_public.key"
    )


def save_secret_key(context_bytes: bytes, institution_email: str, password: str) -> Path:
    path = _secret_key_path(institution_email)
    write_private_file(path, wrap_secret(context_bytes, password))
    return path


def load_secret_key(institution_email: str, password: str) -> bytes:
    path = _secret_key_path(institution_email)
    if not path.exists():
        raise FileNotFoundError(f"Secret key file not found: {path}")
    return unwrap_secret(path.read_bytes(), password)


def generate_key_share(institution_email: str, password: str) -> dict[str, Any]:
    """Create a key pair. An existing key is never replaced: it may protect results."""
    if not password:
        raise CryptoError("Password must not be empty")
    if _secret_key_path(institution_email).exists():
        raise CryptoError(
            f"A key already exists: {_secret_key_path(institution_email)}. "
            "Without it, results of its studies cannot be read. Move it away to create a new one."
        )
    public_ctx, secret_ctx = generate_contexts()
    path = save_secret_key(secret_ctx, institution_email, password)
    public_path = public_key_path(institution_email)
    public_path.write_bytes(public_ctx)
    return {
        "public_key_share": base64.b64encode(public_ctx).decode("ascii"),
        "public_key_file": str(public_path),
        "key_fingerprint": _sha3(public_ctx),
        "key_commitment": _sha3(secret_ctx),
        "secret_key_file": str(path),
    }


def read_csv_for_encryption(
    csv_path: Path, missing_value_strategy: str = "exclude"
) -> tuple[list[str], dict[str, list[float]], int]:
    """Numeric columns after applying the protocol missing-value strategy.

    ``exclude`` drops a row when any numeric column is empty. A column that
    contains a non-numeric value is not encrypted. Other strategies are refused.
    """
    if missing_value_strategy != "exclude":
        raise CryptoError(
            f"missing_value_strategy '{missing_value_strategy}' is not implemented; only 'exclude' is supported"
        )
    with open(csv_path, newline="", encoding="utf-8") as f:
        reader = csv.DictReader(f)
        keys = list(reader.fieldnames or [])
        rows = list(reader)
    if not keys or not rows:
        raise CryptoError("CSV is empty")
    numeric: list[str] = []
    for key in keys:
        values: list[float] = []
        usable = False
        for row in rows:
            raw = row.get(key, "")
            text = "" if raw is None else str(raw).strip()
            if text == "":
                continue
            try:
                values.append(float(text))
            except (ValueError, TypeError):
                usable = False
                break
        else:
            usable = bool(values)
        if usable:
            numeric.append(key)
    if not numeric:
        raise CryptoError("No numeric columns")
    kept: list[dict[str, float]] = []
    for row in rows:
        parsed: dict[str, float] = {}
        skip = False
        for key in numeric:
            raw = row.get(key, "")
            text = "" if raw is None else str(raw).strip()
            if text == "":
                skip = True
                break
            parsed[key] = float(text)
        if not skip:
            kept.append(parsed)
    if not kept:
        raise CryptoError("No rows left after excluding missing values")
    columns = {key: [item[key] for item in kept] for key in numeric}
    return numeric, columns, len(kept)


def check_value_range(columns: dict[str, list[float]]) -> None:
    """Refuse values that would wrap around in the encrypted sums."""
    for name, values in columns.items():
        if not all(math.isfinite(v) for v in values):
            raise CryptoError(f"Column '{name}' contains nan or inf")
        total = sum(abs(v) ** 3 for v in values)
        if total > MAX_CUBE_SUM:
            factor = 10 ** math.ceil(math.log10(total / MAX_CUBE_SUM) / 3)
            raise CryptoError(
                f"Column '{name}' has values that are too large for exact sums. Use a larger unit: "
                f"divide by {factor} or more, for example thousands instead of single units. "
                "All institutions must use the same unit."
            )


def encrypt_csv_with_public_context(
    csv_path: Path,
    public_ctx_bytes: bytes,
    missing_value_strategy: str = "exclude",
) -> tuple[bytes, list[str], int]:
    """Encrypt numeric columns under a public CKKS context. Returns (bundle_bytes, columns, n)."""
    ctx = load_public_context(public_ctx_bytes)
    numeric, cols, n = read_csv_for_encryption(csv_path, missing_value_strategy)
    check_value_range(cols)
    vectors = {col: ts.ckks_vector(ctx, cols[col]).serialize() for col in numeric}
    blob = dump_bundle({
        "public_context": public_ctx_bytes,
        "vectors": vectors,
        "columns": numeric,
        "n": n,
    })
    return blob, numeric, n
