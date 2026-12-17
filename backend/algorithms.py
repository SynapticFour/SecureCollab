# SPDX-License-Identifier: Apache-2.0
"""
Homomorphic algorithms on encrypted CKKS bundles.

The server never decrypts. Each algorithm returns encrypted sufficient
statistics (base64 TenSEAL ciphertexts). Callers with a secret context
finalize locally via finalize_encrypted_result().

In-memory bundle: public_context (bytes), vectors (dict[str, bytes]),
columns (JSON list), n (int). secret_context is rejected.
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path
from typing import Any

import tenseal as ts

EncryptedResult = dict[str, Any]


def _b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


def _pack(enc) -> str:
    return _b64e(enc.serialize())


def _get_vectors_bundle(bundle: dict[str, Any]) -> bool:
    return "vectors" in bundle and isinstance(bundle.get("vectors"), dict)


def _reject_secret(bundle: dict[str, Any]) -> None:
    if "secret_context" in bundle:
        raise ValueError("Bundles must not contain secret_context")


def _load_vectors(bundle: dict[str, Any], column_names: list[str]):
    _reject_secret(bundle)
    if not _get_vectors_bundle(bundle):
        raise ValueError("Multiple columns require a bundle with 'vectors'")
    ctx = ts.context_from(bundle["public_context"])
    n = bundle.get("n")
    if n is None:
        raise ValueError("Bundle missing 'n' (number of rows).")
    encs = {}
    vectors = bundle["vectors"]
    for col in column_names:
        if col not in vectors:
            raise ValueError(
                f"Column '{col}' not found in dataset. Available: {list(vectors.keys())}."
            )
        enc = ts.lazy_ckks_vector_from(bundle["vectors"][col])
        enc.link_context(ctx)
        encs[col] = enc
    return ctx, encs, n


def _require_columns(
    bundle: dict[str, Any],
    selected_columns: list[str],
    min_columns: int,
    algorithm_id: str,
    description: str = "",
) -> None:
    available = list(bundle["vectors"].keys()) if _get_vectors_bundle(bundle) else []
    if len(selected_columns) < min_columns:
        raise ValueError(
            f"Algorithm '{algorithm_id}' requires at least {min_columns} column(s). "
            f"Got {len(selected_columns)}: {selected_columns}. {description}"
        )
    for col in selected_columns[:min_columns]:
        if col not in (bundle.get("vectors") or {}):
            raise ValueError(
                f"Algorithm '{algorithm_id}': column '{col}' not found in dataset. "
                f"Available columns: {available}"
            )


def _load_bundle(bundle: dict[str, Any], column_name: str | None = None):
    _reject_secret(bundle)
    ctx = ts.context_from(bundle["public_context"])
    n = bundle.get("n")
    if n is None:
        raise ValueError("Bundle missing 'n' (number of rows).")
    if _get_vectors_bundle(bundle):
        vectors = bundle["vectors"]
        col = column_name
        if not col:
            try:
                cols = json.loads(bundle.get("columns", "[]"))
                col = cols[0] if cols else next(iter(vectors.keys()))
            except (json.JSONDecodeError, TypeError, StopIteration):
                col = next(iter(vectors.keys()))
        if col not in vectors:
            raise ValueError(
                f"Column '{col}' not found in dataset. Available: {list(vectors.keys())}."
            )
        enc = ts.lazy_ckks_vector_from(vectors[col])
    else:
        raise ValueError("Bundle missing vectors")
    enc.link_context(ctx)
    return ctx, enc, n


def _load_two_vectors(bundle: dict[str, Any], col1: str, col2: str):
    _reject_secret(bundle)
    if not _get_vectors_bundle(bundle):
        raise ValueError(
            "Multi-column algorithms require a bundle with 'vectors' (one encrypted vector per column). "
            "Single-vector bundles are not supported for this operation."
        )
    ctx = ts.context_from(bundle["public_context"])
    n = bundle.get("n")
    if n is None:
        raise ValueError("Bundle missing 'n' (number of rows).")
    vectors = bundle["vectors"]
    for c in (col1, col2):
        if c not in vectors:
            available = list(vectors.keys())
            raise ValueError(
                f"Column '{c}' not found in dataset. Available columns: {available}. "
                f"Use selected_columns from the dataset's column list."
            )
    enc1 = ts.lazy_ckks_vector_from(vectors[col1])
    enc2 = ts.lazy_ckks_vector_from(vectors[col2])
    enc1.link_context(ctx)
    enc2.link_context(ctx)
    return ctx, enc1, enc2, n


def _masked_sum_serialized(enc_vec, plain_vec) -> str:
    """(enc_vec * plain_vec).sum() as base64 ciphertext. No pickle."""
    n = enc_vec.size()
    mask = list(plain_vec)[:n]
    if len(mask) < n:
        mask.extend([0.0] * (n - len(mask)))
    return _pack((enc_vec * mask).sum())


def _result(algorithm: str, n: int, public_context: bytes, ciphertexts: dict[str, str], **meta: Any) -> EncryptedResult:
    return {
        "encrypted": True,
        "algorithm": algorithm,
        "n": n,
        "public_context": _b64e(public_context),
        "ciphertexts": ciphertexts,
        "plain_meta": meta,
    }


def run_descriptive_statistics(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    col = selected_columns[0] if selected_columns else None
    ctx, enc, n = _load_bundle(bundle, col)
    if n < 1:
        raise ValueError("Algorithm 'descriptive_statistics' requires n >= 1")
    squared = enc.square()
    return _result(
        "descriptive_statistics",
        n,
        bundle["public_context"],
        {
            "sum": _pack(enc.sum()),
            "sum_sq": _pack(squared.sum()),
            "sum_cubes": _pack((squared * enc).sum()),
        },
        column=col,
    )


def run_correlation(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    _require_columns(bundle, selected_columns, 2, "correlation", "Need two numeric columns.")
    c1, c2 = selected_columns[0], selected_columns[1]
    ctx, enc1, enc2, n = _load_two_vectors(bundle, c1, c2)
    return _result(
        "correlation",
        n,
        bundle["public_context"],
        {
            "sum1": _pack(enc1.sum()),
            "sum2": _pack(enc2.sum()),
            "sum12": _pack((enc1 * enc2).sum()),
            "sum_sq1": _pack(enc1.square().sum()),
            "sum_sq2": _pack(enc2.square().sum()),
        },
        column1=c1,
        column2=c2,
    )


def run_group_comparison(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    col = selected_columns[0] if selected_columns else None
    ctx, enc, n = _load_bundle(bundle, col)
    if n < 2:
        raise ValueError("Algorithm 'group_comparison' requires n >= 2")
    half = n // 2
    n2 = n - half
    mask1 = [1.0] * half + [0.0] * n2
    mask2 = [0.0] * half + [1.0] * n2
    return _result(
        "group_comparison",
        n,
        bundle["public_context"],
        {
            "sum1": _masked_sum_serialized(enc, mask1),
            "sum2": _masked_sum_serialized(enc, mask2),
        },
        n1=half,
        n2=n2,
        column=col,
    )


def run_linear_regression(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    _require_columns(bundle, selected_columns, 2, "linear_regression", "Need predictor and target.")
    c1, c2 = selected_columns[0], selected_columns[1]
    ctx, enc_x, enc_y, n = _load_two_vectors(bundle, c1, c2)
    return _result(
        "linear_regression",
        n,
        bundle["public_context"],
        {
            "sum_x": _pack(enc_x.sum()),
            "sum_y": _pack(enc_y.sum()),
            "sum_xy": _pack((enc_x * enc_y).sum()),
            "sum_xx": _pack(enc_x.square().sum()),
        },
        predictor=c1,
        target=c2,
    )


def run_mean_legacy(bundle: dict[str, Any], selected_columns: list[str] | None = None) -> EncryptedResult:
    col = selected_columns[0] if selected_columns else None
    ctx, enc, n = _load_bundle(bundle, col)
    if n < 1:
        raise ValueError("Algorithm 'mean' requires n >= 1")
    return _result(
        "mean",
        n,
        bundle["public_context"],
        {"sum": _pack(enc.sum())},
        column=col,
    )


def run_multi_group_comparison(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    col = selected_columns[0] if selected_columns else None
    ctx, enc, n = _load_bundle(bundle, col)
    if n < 2:
        raise ValueError("Algorithm 'multi_group_comparison' requires n >= 2")
    if _get_vectors_bundle(bundle) and len(selected_columns) >= 2:
        cols = [selected_columns[0]]
        for g in range(1, len(selected_columns)):
            if selected_columns[g] in bundle.get("vectors", {}):
                cols.append(selected_columns[g])
        if len(cols) > 1:
            ctx, encs, n = _load_vectors(bundle, cols)
            value_enc = encs[cols[0]]
            groups_ct: dict[str, str] = {}
            names: list[str] = []
            for mask_col in cols[1:]:
                mask_enc = encs[mask_col]
                names.append(mask_col)
                groups_ct[f"{mask_col}__sum"] = _pack((value_enc * mask_enc).sum())
                groups_ct[f"{mask_col}__sum_sq"] = _pack((value_enc.square() * mask_enc).sum())
                groups_ct[f"{mask_col}__n"] = _pack(mask_enc.sum())
            return _result(
                "multi_group_comparison",
                n,
                bundle["public_context"],
                groups_ct,
                mode="masks",
                group_names=names,
                value_column=cols[0],
            )
    n_groups = 4
    segment_size = max(1, n // n_groups)
    groups_ct = {}
    sizes: list[int] = []
    names = []
    for g in range(n_groups):
        start = g * segment_size
        end = n if g == n_groups - 1 else (g + 1) * segment_size
        size = end - start
        mask = [1.0 if start <= i < end else 0.0 for i in range(n)]
        name = f"group_{g + 1}"
        names.append(name)
        sizes.append(size)
        groups_ct[f"{name}__sum"] = _masked_sum_serialized(enc, mask)
        groups_ct[f"{name}__sum_sq"] = _masked_sum_serialized(enc.square(), mask)
    return _result(
        "multi_group_comparison",
        n,
        bundle["public_context"],
        groups_ct,
        mode="segments",
        group_names=names,
        group_sizes=sizes,
        value_column=col,
    )


def run_logistic_regression_approx(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    _require_columns(
        bundle,
        selected_columns,
        2,
        "logistic_regression_approx",
        "Need at least one feature column and a binary target.",
    )
    target_col = selected_columns[-1]
    feature_cols = selected_columns[:-1]
    ctx, encs, n = _load_vectors(bundle, selected_columns)
    y_enc = encs[target_col]
    cts: dict[str, str] = {"sum_y": _pack(y_enc.sum())}
    for fc in feature_cols:
        x_enc = encs[fc]
        cts[f"{fc}__sum"] = _pack(x_enc.sum())
        cts[f"{fc}__xy"] = _pack((x_enc * y_enc).sum())
        cts[f"{fc}__xx"] = _pack(x_enc.square().sum())
    return _result(
        "logistic_regression_approx",
        n,
        bundle["public_context"],
        cts,
        feature_columns=feature_cols,
        target_column=target_col,
    )


def run_pearson_correlation_matrix(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    _require_columns(bundle, selected_columns, 2, "pearson_correlation_matrix", "Need 2–6 numeric columns.")
    cols = selected_columns[:6]
    ctx, encs, n = _load_vectors(bundle, cols)
    cts: dict[str, str] = {}
    for c in cols:
        cts[f"{c}__sum"] = _pack(encs[c].sum())
        cts[f"{c}__sum_sq"] = _pack(encs[c].square().sum())
    for i, ca in enumerate(cols):
        for cb in cols[i + 1 :]:
            cts[f"{ca}__{cb}__prod"] = _pack((encs[ca] * encs[cb]).sum())
    return _result(
        "pearson_correlation_matrix",
        n,
        bundle["public_context"],
        cts,
        columns=cols,
    )


def run_survival_analysis_approx(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    _require_columns(bundle, selected_columns, 2, "survival_analysis_approx", "Need time_column and event_column.")
    t_col, e_col = selected_columns[0], selected_columns[1]
    ctx, enc_t, enc_e, n = _load_two_vectors(bundle, t_col, e_col)
    return _result(
        "survival_analysis_approx",
        n,
        bundle["public_context"],
        {
            "sum_t": _pack(enc_t.sum()),
            "sum_e": _pack(enc_e.sum()),
        },
        time_column=t_col,
        event_column=e_col,
    )


def run_prevalence_and_risk(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    _require_columns(
        bundle, selected_columns, 2, "prevalence_and_risk",
        "Need outcome_column and exposure_column (binary 0/1).",
    )
    o_col, e_col = selected_columns[0], selected_columns[1]
    ctx, enc_o, enc_e, n = _load_two_vectors(bundle, o_col, e_col)
    return _result(
        "prevalence_and_risk",
        n,
        bundle["public_context"],
        {
            "sum_o": _pack(enc_o.sum()),
            "sum_e": _pack(enc_e.sum()),
            "sum_oe": _pack((enc_o * enc_e).sum()),
        },
        outcome_column=o_col,
        exposure_column=e_col,
    )


def run_federated_mean_aggregation(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    col = selected_columns[0] if selected_columns else None
    weight_col = None
    w_enc = None
    if _get_vectors_bundle(bundle) and selected_columns and len(selected_columns) >= 2:
        weight_col = selected_columns[1]
        if weight_col not in bundle.get("vectors", {}):
            raise ValueError(
                f"Algorithm 'federated_mean_aggregation': weight column '{weight_col}' not found."
            )
        _ctx, encs, n = _load_vectors(bundle, [selected_columns[0], weight_col])
        enc = encs[selected_columns[0]]
        w_enc = encs[weight_col]
    else:
        _ctx, enc, n = _load_bundle(bundle, col)
    cts = {
        "sum": _pack(enc.sum()),
        "sum_sq": _pack(enc.square().sum()),
    }
    meta: dict[str, Any] = {"value_column": col, "per_institution_n": [n]}
    if w_enc is not None and weight_col is not None:
        cts["sum_w"] = _pack(w_enc.sum())
        cts["sum_vw"] = _pack((enc * w_enc).sum())
        meta["weight_column"] = weight_col
    return _result("federated_mean_aggregation", n, bundle["public_context"], cts, **meta)


def run_subgroup_analysis(
    bundle: dict[str, Any], selected_columns: list[str]
) -> EncryptedResult:
    _require_columns(
        bundle, selected_columns, 2, "subgroup_analysis",
        "Need value_column and at least one subgroup mask column (0/1).",
    )
    value_col = selected_columns[0]
    mask_cols = selected_columns[1:]
    ctx, encs, n = _load_vectors(bundle, selected_columns)
    cts: dict[str, str] = {}
    for mask_col in mask_cols:
        v_enc = encs[value_col]
        m_enc = encs[mask_col]
        cts[f"{mask_col}__sum"] = _pack((v_enc * m_enc).sum())
        cts[f"{mask_col}__sum_sq"] = _pack((v_enc.square() * m_enc).sum())
        cts[f"{mask_col}__n"] = _pack(m_enc.sum())
    return _result(
        "subgroup_analysis",
        n,
        bundle["public_context"],
        cts,
        value_column=value_col,
        mask_columns=mask_cols,
    )


ALGORITHMS = {
    "descriptive_statistics": run_descriptive_statistics,
    "correlation": run_correlation,
    "group_comparison": run_group_comparison,
    "linear_regression": run_linear_regression,
    "mean": run_mean_legacy,
    "multi_group_comparison": run_multi_group_comparison,
    "logistic_regression_approx": run_logistic_regression_approx,
    "pearson_correlation_matrix": run_pearson_correlation_matrix,
    "survival_analysis_approx": run_survival_analysis_approx,
    "prevalence_and_risk": run_prevalence_and_risk,
    "federated_mean_aggregation": run_federated_mean_aggregation,
    "subgroup_analysis": run_subgroup_analysis,
}

# Every statistic is a set of sums, so encrypted sums of several datasets can be added.
# Only the split by row position has no meaning across datasets.
FEDERATED_ALGORITHMS = frozenset(ALGORITHMS) - {"group_comparison"}


def _load_finalize():
    """Client-side finalize lives in the SDK. Fall back to the sibling checkout."""
    try:
        from securecollab.finalize import finalize_encrypted_result as fn
        return fn
    except ImportError:
        sdk = Path(__file__).resolve().parents[1] / "sdk"
        if str(sdk) not in sys.path:
            sys.path.insert(0, str(sdk))
        from securecollab.finalize import finalize_encrypted_result as fn
        return fn


finalize_encrypted_result = _load_finalize()
