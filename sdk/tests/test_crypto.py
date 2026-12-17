# SPDX-License-Identifier: Apache-2.0
from pathlib import Path

import pytest

from securecollab.exceptions import CryptoError, SchemaError


def test_generate_contexts():
    pytest.importorskip("tenseal")
    from securecollab.crypto import generate_contexts

    public_ctx, secret_ctx = generate_contexts()
    assert isinstance(public_ctx, (bytes, bytearray)) and len(public_ctx) > 0
    assert isinstance(secret_ctx, (bytes, bytearray)) and len(secret_ctx) > 0
    assert secret_ctx != public_ctx


def test_save_secret_key_refuses_empty_password(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURECOLLAB_KEY_DIR", str(tmp_path))
    from securecollab.crypto import save_secret_key

    with pytest.raises(CryptoError, match="empty"):
        save_secret_key(b"not-a-real-context", "inst@test.com", "")


def test_save_and_load_secret_key(tmp_path, monkeypatch):
    pytest.importorskip("cryptography")
    monkeypatch.setenv("SECURECOLLAB_KEY_DIR", str(tmp_path))
    from securecollab.crypto import load_secret_key, save_secret_key

    path = save_secret_key(b"secret-bytes-payload", "inst@test.com", "correct-horse")
    assert Path(path).exists()
    assert load_secret_key("inst@test.com", "correct-horse") == b"secret-bytes-payload"


def test_unknown_missing_value_strategy_is_refused(tmp_path):
    import pytest
    from securecollab.crypto import CryptoError, read_csv_for_encryption

    csv_path = tmp_path / "rows.csv"
    csv_path.write_text("a\n1\n", encoding="utf-8")
    with pytest.raises(CryptoError):
        read_csv_for_encryption(csv_path, "impute")


def test_exclude_drops_incomplete_rows(tmp_path):
    from securecollab.crypto import read_csv_for_encryption

    csv_path = tmp_path / "rows.csv"
    csv_path.write_text("a,b\n1,2\n3,\n4,5\n", encoding="utf-8")
    names, cols, n = read_csv_for_encryption(csv_path, "exclude")
    assert names == ["a", "b"]
    assert n == 2
    assert cols["a"] == [1.0, 4.0]
    assert cols["b"] == [2.0, 5.0]


def test_dump_bundle_refuses_secret_context():
    from securecollab.bundle import BundleError, dump_bundle

    with pytest.raises(BundleError, match="secret_context"):
        dump_bundle({
            "public_context": b"pub",
            "secret_context": b"sec",
            "vectors": {"x": b"ct"},
            "columns": ["x"],
            "n": 1,
        })
