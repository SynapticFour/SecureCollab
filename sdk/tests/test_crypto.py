# SPDX-License-Identifier: Apache-2.0
from pathlib import Path

import pytest

from securecollab.exceptions import CryptoError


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


def test_values_that_would_wrap_around_are_refused():
    from securecollab.crypto import check_value_range

    check_value_range({"blood_pressure": [130.0] * 10_000, "salary_thousands": [62.0] * 10_000})
    with pytest.raises(CryptoError, match="larger unit"):
        check_value_range({"salary": [62_000.0] * 1000})
    with pytest.raises(CryptoError, match="nan"):
        check_value_range({"x": [float("nan")]})


def test_an_existing_key_is_not_replaced(tmp_path, monkeypatch):
    monkeypatch.setenv("SECURECOLLAB_KEY_DIR", str(tmp_path))
    from securecollab import crypto

    share = crypto.generate_key_share("a@test.com", "correct-horse")
    assert Path(share["secret_key_file"]).stat().st_mode & 0o077 == 0
    with pytest.raises(CryptoError, match="already exists"):
        crypto.generate_key_share("a@test.com", "correct-horse")
    with pytest.raises(CryptoError, match="Wrong password"):
        crypto.load_secret_key("a@test.com", "wrong")
    crypto.load_public_context(Path(share["public_key_file"]).read_bytes())


def test_contexts_with_other_parameters_are_refused():
    import tenseal as ts
    from securecollab.crypto import load_public_context

    ctx = ts.context(ts.SCHEME_TYPE.CKKS, 8192, coeff_mod_bit_sizes=[60, 40, 40, 60])
    ctx.generate_galois_keys()
    ctx.global_scale = 2**40
    ctx.make_context_public()
    with pytest.raises(CryptoError, match="other CKKS parameters"):
        load_public_context(ctx.serialize())
