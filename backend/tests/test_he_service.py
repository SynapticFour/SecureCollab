# SPDX-License-Identifier: Apache-2.0
"""Unit tests for HE operations. Independent of running server."""
import pytest

from app.core.algorithms import ALGORITHM_REGISTRY
from app.services.bundle import BundleError, dump_bundle, load_bundle
from tests.helpers import encrypted, key_pair

try:
    import tenseal as ts
    import numpy as np
    TENSEAL_AVAILABLE = True
except ImportError:
    TENSEAL_AVAILABLE = False


def _make_simple_bundle(values: list[float], col_name: str = "col1"):
    """A bundle made with the shipped parameters, plus the secret context."""
    return load_bundle(encrypted({col_name: values})), key_pair()[1]


def _make_two_column_bundle(col1: list[float], col2: list[float], name1: str = "a", name2: str = "b"):
    return load_bundle(encrypted({name1: col1, name2: col2})), key_pair()[1]


def test_algorithm_registry_non_empty():
    assert len(ALGORITHM_REGISTRY) > 0
    assert "mean" in ALGORITHM_REGISTRY
    assert "descriptive_statistics" in ALGORITHM_REGISTRY
    assert "correlation" in ALGORITHM_REGISTRY


def test_run_computation_unknown_algorithm():
    from app.services.he_service import run_computation
    with pytest.raises(ValueError, match="Unknown algorithm"):
        run_computation({}, "invalid_algorithm")


def test_load_bundle_rejects_pickle():
    with pytest.raises(BundleError, match="Pickle"):
        load_bundle(b"\x80\x04dummy")


def test_dump_bundle_rejects_secret_context():
    with pytest.raises(BundleError, match="secret_context"):
        dump_bundle({
            "public_context": b"pub",
            "secret_context": b"sec",
            "vectors": {"x": b"ct"},
            "columns": ["x"],
            "n": 1,
        })


@pytest.mark.skipif(not TENSEAL_AVAILABLE, reason="tenseal not installed")
def test_encrypt_decrypt_roundtrip():
    ctx = ts.context_from(key_pair()[1])
    plain = [1.0, 2.0, 3.0, 4.0, 5.0]
    enc = ts.ckks_vector(ctx, plain)
    dec = enc.decrypt()
    for i, (p, d) in enumerate(zip(plain, dec)):
        assert abs(p - d) < 0.01, f"Index {i}: expected {p}, got {d}"


@pytest.mark.skipif(not TENSEAL_AVAILABLE, reason="tenseal not installed")
def test_mean_computation():
    from algorithms import finalize_encrypted_result
    from app.services.he_service import run_computation

    values = [10.0, 20.0, 30.0, 40.0, 50.0]
    expected_mean = sum(values) / len(values)
    bundle, secret = _make_simple_bundle(values)
    enc_result = run_computation(bundle, "mean", ["col1"])
    assert enc_result.get("encrypted") is True
    assert "mean" not in enc_result
    result = finalize_encrypted_result(secret, enc_result)
    assert abs(result["mean"] - expected_mean) < 0.5


@pytest.mark.skipif(not TENSEAL_AVAILABLE, reason="tenseal not installed")
def test_correlation_computation():
    from algorithms import finalize_encrypted_result
    from app.services.he_service import run_computation

    a = [1.0, 2.0, 3.0, 4.0, 5.0]
    b = [2.0, 4.0, 5.0, 4.0, 6.0]
    bundle, secret = _make_two_column_bundle(a, b)
    enc_result = run_computation(bundle, "correlation", ["a", "b"])
    assert enc_result.get("encrypted") is True
    result = finalize_encrypted_result(secret, enc_result)
    expected = np.corrcoef(a, b)[0, 1]
    assert abs(result["correlation"] - expected) < 0.1


@pytest.mark.skipif(not TENSEAL_AVAILABLE, reason="tenseal not installed")
def test_ciphertext_size_reasonable():
    bundle, _secret = _make_simple_bundle([1.0, 2.0, 3.0] * 10)
    raw = bundle["vectors"]["col1"]
    assert len(raw) < 10 * 1024 * 1024, "Ciphertext should be under 10 MB for small vector"


def test_distribution_is_not_in_the_registry():
    assert "distribution" not in ALGORITHM_REGISTRY


@pytest.mark.skipif(not TENSEAL_AVAILABLE, reason="tenseal not installed")
def test_descriptive_and_survival_finalize_only_report_computed_fields():
    from algorithms import finalize_encrypted_result
    from app.services.he_service import run_computation

    values = [10.0, 20.0, 30.0, 40.0]
    bundle, secret = _make_simple_bundle(values)
    descriptive = finalize_encrypted_result(
        secret, run_computation(bundle, "descriptive_statistics", ["col1"])
    )
    assert set(descriptive) == {"mean", "std_dev", "variance", "skewness_approx", "n"}

    times = [5.0, 10.0, 15.0, 20.0]
    events = [1.0, 0.0, 1.0, 0.0]
    pair, secret_pair = _make_two_column_bundle(times, events, "time", "event")
    survival = finalize_encrypted_result(
        secret_pair, run_computation(pair, "survival_analysis_approx", ["time", "event"])
    )
    assert set(survival) == {"mean_time", "event_count", "hazard_rate", "note"}
    assert abs(survival["mean_time"] - (sum(times) / len(times))) < 0.5
    assert abs(survival["event_count"] - sum(events)) < 0.5


def test_combine_encrypted_results_single_and_empty():
    from app.services.he_service import combine_encrypted_results

    one = {"encrypted": True, "algorithm": "mean", "n": 3, "public_context": "YQ==", "ciphertexts": {"sum": "Yg=="}, "plain_meta": {}}
    assert combine_encrypted_results([one]) == one
    with pytest.raises(ValueError):
        combine_encrypted_results([])


def _result(algorithm: str, parts: list[dict], columns: list[str]) -> dict:
    from algorithms import finalize_encrypted_result
    from app.services.he_service import combine_encrypted_results, run_computation

    return finalize_encrypted_result(
        key_pair()[1],
        combine_encrypted_results([run_computation(p, algorithm, columns) for p in parts]),
    )


def test_statistics_are_right_for_realistic_values():
    """With the former parameters the subgroup deviation was always 0 and the skewness garbage."""
    rng = np.random.default_rng(1)
    for mean, sd, rows in ((130.0, 15.0, 1000), (62.0, 14.0, 300)):
        values = rng.normal(mean, sd, rows)
        values[:20] += 4 * sd
        mask = np.arange(rows) % 2
        data = [encrypted({"v": values.tolist(), "m": mask.astype(float).tolist()})]
        skew = float(np.mean((values - values.mean()) ** 3) / values.std() ** 3)
        result = _result("descriptive_statistics", data, ["v"])
        assert result["mean"] == pytest.approx(values.mean(), abs=0.001)
        assert result["std_dev"] == pytest.approx(values.std(), abs=0.01)
        assert result["skewness_approx"] == pytest.approx(skew, abs=0.02)
        group = _result("subgroup_analysis", data, ["v", "m"])["subgroups"][0]
        chosen = values[mask == 1]
        assert group["mean"] == pytest.approx(chosen.mean(), abs=0.001)
        assert group["std_dev"] == pytest.approx(chosen.std(), abs=0.01)


def test_institutions_together_give_the_pooled_result():
    rng = np.random.default_rng(2)
    x = rng.normal(50, 10, 90)
    y = 0.5 * x + rng.normal(0, 3, 90)
    m = (np.arange(90) % 3 == 0).astype(float)
    # The second file has its columns in another order.
    first = encrypted({"x": x[:40].tolist(), "y": y[:40].tolist(), "m": m[:40].tolist()})
    second = encrypted({"m": m[40:].tolist(), "y": y[40:].tolist(), "x": x[40:].tolist()})
    both = [first, second]
    assert _result("correlation", both, ["x", "y"])["correlation"] == pytest.approx(
        np.corrcoef(x, y)[0, 1], abs=0.001
    )
    slope, intercept = np.polyfit(x, y, 1)
    line = _result("linear_regression", both, ["x", "y"])
    assert (line["slope"], line["intercept"]) == pytest.approx((slope, intercept), abs=0.02)
    group = _result("subgroup_analysis", both, ["x", "m"])["subgroups"][0]
    assert group["std_dev"] == pytest.approx(x[m == 1].std(), abs=0.01)
    matrix = _result("pearson_correlation_matrix", both, ["x", "y"])["matrix"]
    assert matrix["x"]["y"] == pytest.approx(np.corrcoef(x, y)[0, 1], abs=0.001)


def test_combining_refuses_what_has_no_common_meaning(tmp_path):
    from app.services.he_service import run_on_datasets

    paths = []
    for i, data in enumerate((
        encrypted({"age": [50.0] * 4, "chol": [200.0] * 4}),
        encrypted({"chol": [200.0] * 4, "age": [50.0] * 4}),
        encrypted({"age": [50.0] * 4}, key="other"),
    )):
        paths.append(tmp_path / f"{i}.bin")
        paths[-1].write_bytes(dump_bundle(data))
    with pytest.raises(ValueError, match="Name the columns"):
        run_on_datasets(paths[:2], "mean", [])
    with pytest.raises(ValueError, match="different keys"):
        run_on_datasets(paths[::2], "mean", ["age"])
    with pytest.raises(ValueError, match="cannot combine"):
        run_on_datasets(paths[:2], "group_comparison", ["age"])
    with pytest.raises(ValueError, match="row position"):
        run_on_datasets(paths[:2], "multi_group_comparison", ["age"])
    assert "public_context" not in run_on_datasets(paths[:2], "mean", ["age"])


def test_uploads_are_checked():
    from app.services.he_service import check_ciphertexts

    good = load_bundle(encrypted({"x": [1.0, 2.0]}))
    check_ciphertexts(good, key_pair()[0])
    for change, message in (
        ({"n": 999}, "claims 999"),
        ({"n": 0}, "no rows"),
        ({"vectors": {"x": b"junk"}}, "not a ciphertext"),
        ({"public_context": b"junk"}, "Not a TenSEAL"),
        ({"public_context": key_pair()[1]}, "secret key"),
    ):
        with pytest.raises(BundleError, match=message):
            check_ciphertexts({**good, **change})
    with pytest.raises(BundleError, match="key of this study"):
        check_ciphertexts(good, key_pair("other")[0])
