# SPDX-License-Identifier: Apache-2.0
"""Homomorphic encryption operations: run algorithms on encrypted bundles.

Never decrypts. Never loads pickle. secret_context is rejected by the bundle codec.
"""
from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any

import tenseal as ts

from algorithms import ALGORITHMS, FEDERATED_ALGORITHMS
from app.core.security import sha3_256_hex
from app.services.bundle import BundleError, CryptoError, load_bundle, load_public_context


def _column_defaults(bundle: dict[str, Any], algorithm: str, selected_columns: list[str]) -> list[str]:
    if selected_columns:
        return selected_columns
    try:
        cols = json.loads(bundle.get("columns", "[]"))
    except (json.JSONDecodeError, TypeError):
        cols = list(bundle.get("vectors", {}).keys())
    if algorithm in ("correlation", "linear_regression", "prevalence_and_risk", "survival_analysis_approx"):
        return cols[:2]
    if algorithm == "pearson_correlation_matrix":
        return cols[: min(6, len(cols))]
    if algorithm in ("logistic_regression_approx", "multi_group_comparison", "subgroup_analysis"):
        return cols[: min(6, len(cols))]
    if algorithm == "federated_mean_aggregation":
        return cols[:2] if len(cols) >= 2 else cols[:1]
    return cols[:1]


def check_ciphertexts(bundle: dict[str, Any], study_key: bytes | None = None) -> None:
    """Refuse an upload that could not be computed on, or would spoil a joint result.

    This cannot show which values were encrypted.
    """
    if study_key is not None and bundle["public_context"] != study_key:
        raise BundleError("The file was not encrypted with the key of this study")
    try:
        ctx = load_public_context(bundle["public_context"])
    except CryptoError as e:
        raise BundleError(str(e)) from e
    if bundle["n"] < 1:
        raise BundleError("The file has no rows")
    for name, raw in bundle["vectors"].items():
        try:
            vector = ts.ckks_vector_from(ctx, raw)
        except Exception as e:  # TenSEAL raises several unrelated types here
            raise BundleError(f"Column '{name}' is not a ciphertext for this key") from e
        if vector.size() != bundle["n"]:
            raise BundleError(f"Column '{name}' has {vector.size()} rows, the file claims {bundle['n']}")


def run_computation(
    bundle: dict[str, Any] | str | Path | bytes,
    algorithm: str,
    selected_columns: list[str] | None = None,
    parameters: dict | None = None,
) -> dict[str, Any]:
    """
    Run a registered HE algorithm on an encrypted bundle.
    Returns encrypted sufficient statistics. `parameters` is ignored.
    The study API rejects a non-empty parameters object.
    """
    if algorithm not in ALGORITHMS:
        raise ValueError(f"Unknown algorithm: {algorithm}. Allowed: {list(ALGORITHMS.keys())}")
    loaded = load_bundle(bundle)
    cols = _column_defaults(loaded, algorithm, selected_columns or [])
    return ALGORITHMS[algorithm](loaded, cols)


def combine_encrypted_results(results: list[dict[str, Any]]) -> dict[str, Any]:
    """Homomorphically add encrypted sums from multiple datasets (same study key)."""
    if not results:
        raise ValueError("No results to combine")
    if len(results) == 1:
        return results[0]
    first = results[0]
    if (first.get("plain_meta") or {}).get("mode") == "segments":
        raise ValueError("Groups by row position cannot be combined. Use mask columns.")
    ctx = ts.context_from(base64.b64decode(first["public_context"]))
    keys = sorted(first["ciphertexts"])
    for r in results[1:]:
        if r["public_context"] != first["public_context"]:
            raise ValueError("Datasets were encrypted with different keys")
        if sorted(r["ciphertexts"]) != keys:
            raise ValueError("Datasets do not provide the same statistics")
    combined_ct = {}
    for key in keys:
        acc = ts.lazy_ckks_vector_from(base64.b64decode(first["ciphertexts"][key]))
        acc.link_context(ctx)
        for r in results[1:]:
            nxt = ts.lazy_ckks_vector_from(base64.b64decode(r["ciphertexts"][key]))
            nxt.link_context(ctx)
            acc = acc + nxt
        combined_ct[key] = base64.b64encode(acc.serialize()).decode("ascii")
    total_n = sum(int(r.get("n") or 0) for r in results)
    meta = dict(first.get("plain_meta") or {})
    meta["per_institution_n"] = [int(r.get("n") or 0) for r in results]
    return {
        "encrypted": True,
        "algorithm": first.get("algorithm"),
        "n": total_n,
        "public_context": first["public_context"],
        "ciphertexts": combined_ct,
        "plain_meta": meta,
    }


def run_on_datasets(
    paths: list[str | Path],
    algorithm: str,
    selected_columns: list[str] | None = None,
    parameters: dict | None = None,
) -> dict[str, Any]:
    """Run an algorithm on one or more on-disk bundles and add the encrypted sums.

    The same column names are used in every file. A file that lacks one is an
    error; it is never replaced by another column.
    """
    if not paths:
        raise ValueError("No dataset files")
    if len(paths) > 1 and algorithm not in FEDERATED_ALGORITHMS:
        raise ValueError(f"Algorithm '{algorithm}' cannot combine {len(paths)} datasets.")
    if len(paths) > 1 and not selected_columns:
        raise ValueError("Name the columns to combine several datasets.")
    parts = [run_computation(p, algorithm, selected_columns, parameters) for p in paths]
    result = combine_encrypted_results(parts)
    # The key is tens of MB, and whoever can decrypt has it already. Its fingerprint
    # lets the SDK refuse a wrong key, which would otherwise give meaningless numbers.
    fingerprint = sha3_256_hex(base64.b64decode(result["public_context"]))
    return {k: v for k, v in result.items() if k != "public_context"} | {"key_fingerprint": fingerprint}
