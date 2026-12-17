# SPDX-License-Identifier: Apache-2.0
"""Decrypt encrypted sufficient statistics and finish scalar math. Local only.

The server never calls this. A wheel of this package can finalize without the
backend tree.
"""
from __future__ import annotations

import base64
import math
from typing import Any

import tenseal as ts


def _dec_scalar(ctx: Any, b64: str) -> float:
    vec = ts.lazy_ckks_vector_from(base64.b64decode(b64))
    vec.link_context(ctx)
    return float(vec.decrypt()[0])


def finalize_encrypted_result(secret_context_bytes: bytes, result: dict[str, Any]) -> dict[str, Any]:
    """Decrypt encrypted sufficient statistics and finish scalar math."""
    if not result.get("encrypted"):
        return result
    ctx = ts.context_from(secret_context_bytes)
    alg = result.get("algorithm")
    n = int(result.get("n") or 0)
    ct = result.get("ciphertexts") or {}
    meta = dict(result.get("plain_meta") or {})

    def d(key: str) -> float:
        if key not in ct:
            raise ValueError(f"Missing ciphertext '{key}' for algorithm '{alg}'")
        return _dec_scalar(ctx, ct[key])

    if alg == "mean":
        return {"mean": round(d("sum") / n, 4) if n else 0.0}

    if alg == "descriptive_statistics":
        s, s2, s3 = d("sum"), d("sum_sq"), d("sum_cubes")
        mean_val = s / n
        mean_sq = s2 / n
        var = max(mean_sq - mean_val * mean_val, 0.0)
        std_dev = math.sqrt(var)
        mean_cubes = s3 / n
        mu3 = mean_cubes - 3 * mean_val * mean_sq + 2 * mean_val**3
        skew = (mu3 / (std_dev**3)) if std_dev and std_dev > 1e-10 else 0.0
        return {
            "mean": round(mean_val, 4),
            "std_dev": round(std_dev, 4),
            "variance": round(var, 4),
            "skewness_approx": round(skew, 4),
            "n": n,
        }

    if alg == "correlation":
        s1, s2, s12 = d("sum1"), d("sum2"), d("sum12")
        ss1, ss2 = d("sum_sq1"), d("sum_sq2")
        m1, m2 = s1 / n, s2 / n
        var1 = max(ss1 / n - m1 * m1, 0.0)
        var2 = max(ss2 / n - m2 * m2, 0.0)
        cov = s12 / n - m1 * m2
        denom = math.sqrt(var1 * var2)
        corr = (cov / denom) if denom else 0.0
        return {"correlation": round(corr, 4), "column1": meta.get("column1"), "column2": meta.get("column2")}

    if alg == "group_comparison":
        n1, n2 = int(meta["n1"]), int(meta["n2"])
        m1 = d("sum1") / n1
        m2 = d("sum2") / n2
        return {
            "group1_mean": round(m1, 4),
            "group2_mean": round(m2, 4),
            "mean_difference": round(m1 - m2, 4),
            "split": "index_halves",
        }

    if alg == "linear_regression":
        mx = d("sum_x") / n
        my = d("sum_y") / n
        cov_xy = d("sum_xy") / n - mx * my
        var_x = d("sum_xx") / n - mx * mx
        slope = (cov_xy / var_x) if var_x else 0.0
        intercept = my - slope * mx
        return {
            "slope": round(slope, 4),
            "intercept": round(intercept, 4),
            "predictor": meta.get("predictor"),
            "target": meta.get("target"),
        }

    if alg == "multi_group_comparison":
        names = list(meta.get("group_names") or [])
        groups_out = []
        if meta.get("mode") == "masks":
            for name in names:
                ni = max(d(f"{name}__n"), 1e-6)
                sv = d(f"{name}__sum")
                sv2 = d(f"{name}__sum_sq")
                mean_i = sv / ni
                var_i = max((sv2 / ni) - mean_i * mean_i, 0.0)
                groups_out.append(
                    {"name": name, "mean": round(mean_i, 4), "std_dev": round(math.sqrt(var_i), 4), "n": int(round(ni))}
                )
        else:
            sizes = list(meta.get("group_sizes") or [])
            for name, size in zip(names, sizes):
                sv = d(f"{name}__sum")
                sv2 = d(f"{name}__sum_sq")
                mean_g = sv / size
                var_g = max((sv2 / size) - mean_g * mean_g, 0.0)
                groups_out.append(
                    {"name": name, "mean": round(mean_g, 4), "std_dev": round(math.sqrt(var_g), 4), "n": size}
                )
        pairwise = []
        for i in range(len(groups_out)):
            for j in range(i + 1, len(groups_out)):
                diff = groups_out[i]["mean"] - groups_out[j]["mean"]
                pairwise.append(
                    {
                        "group_a": groups_out[i]["name"],
                        "group_b": groups_out[j]["name"],
                        "mean_difference": round(diff, 4),
                    }
                )
        return {"groups": groups_out, "pairwise_mean_differences": pairwise, "mode": meta.get("mode")}

    if alg == "logistic_regression_approx":
        feature_cols = list(meta.get("feature_columns") or [])
        mean_y = d("sum_y") / n
        coeffs = {}
        means: dict[str, float] = {}
        for fc in feature_cols:
            mean_x = d(f"{fc}__sum") / n
            means[fc] = mean_x
            cov_xy = d(f"{fc}__xy") / n - mean_x * mean_y
            var_x = d(f"{fc}__xx") / n - mean_x * mean_x
            coeffs[fc] = round((cov_xy / var_x) if var_x else 0.0, 4)
        intercept = mean_y - sum(coeffs[fc] * means[fc] for fc in feature_cols)
        return {
            "coefficients": coeffs,
            "intercept": round(intercept, 4),
            "fit": "one_pass_linear",
            "note": "Linear fit on a binary target. Not a logistic MLE and not for clinical decisions.",
        }

    if alg == "pearson_correlation_matrix":
        cols = list(meta.get("columns") or [])
        means = {c: d(f"{c}__sum") / n for c in cols}
        matrix: dict[str, dict[str, float]] = {c: {} for c in cols}
        pairs = []
        for i, ca in enumerate(cols):
            matrix[ca][ca] = 1.0
            for cb in cols[i + 1 :]:
                cov = d(f"{ca}__{cb}__prod") / n - means[ca] * means[cb]
                var_a = max(d(f"{ca}__sum_sq") / n - means[ca] ** 2, 1e-10)
                var_b = max(d(f"{cb}__sum_sq") / n - means[cb] ** 2, 1e-10)
                r = cov / math.sqrt(var_a * var_b)
                matrix[ca][cb] = round(r, 4)
                matrix[cb][ca] = round(r, 4)
                pairs.append({"col_a": ca, "col_b": cb, "r": round(r, 4)})
        pairs.sort(key=lambda x: -abs(x["r"]))
        return {"matrix": matrix, "strongest_correlations": pairs[:5]}

    if alg == "survival_analysis_approx":
        total_time = d("sum_t")
        total_events = d("sum_e")
        mean_time = total_time / n if n else 0.0
        hazard_rate = total_events / total_time if total_time else 0.0
        return {
            "mean_time": round(mean_time, 4),
            "event_count": round(total_events, 4),
            "hazard_rate": round(hazard_rate, 6),
            "note": "CKKS totals only: event_count / total_time. Not a Kaplan-Meier curve.",
        }

    if alg == "prevalence_and_risk":
        n_o, n_e, a = d("sum_o"), d("sum_e"), d("sum_oe")
        if not (-0.5 < a < min(n_o, n_e) + 0.5 and max(n_o, n_e) < n + 0.5):
            raise ValueError("Outcome and exposure must be 0/1 columns")
        n_unexposed = max(n - n_e, 1)
        c = n_o - a
        rate_exposed = a / n_e if n_e else 0.0
        rate_unexposed = c / n_unexposed
        prevalence = n_o / n if n else 0.0
        relative_risk = (rate_exposed / rate_unexposed) if rate_unexposed else 0.0
        b = n_e - a
        dd = n_unexposed - c
        odds_ratio = (a * dd) / (b * c) if (b * c) else 0.0
        return {
            "prevalence": round(prevalence, 4),
            "relative_risk": round(relative_risk, 4),
            "odds_ratio": round(odds_ratio, 4),
            "n_exposed": int(round(n_e)),
            "n_unexposed": int(round(n_unexposed)),
            "note": "Counts are decrypted CKKS sums. Intervals are not computed here.",
        }

    if alg == "federated_mean_aggregation":
        mean_val = d("sum") / n if n else 0.0
        mean_sq = d("sum_sq") / n if n else 0.0
        var = max(mean_sq - mean_val * mean_val, 0.0)
        std_error = math.sqrt(var / n) if n else 0.0
        weighted_mean = mean_val
        if "sum_w" in ct and "sum_vw" in ct:
            sw = d("sum_w")
            if sw:
                weighted_mean = d("sum_vw") / sw
        return {
            "global_mean": round(mean_val, 4),
            "weighted_mean": round(weighted_mean, 4),
            "per_institution_n": meta.get("per_institution_n", [n]),
            "total_n": n,
            "std_error": round(std_error, 4),
        }

    if alg == "subgroup_analysis":
        subgroups_out = []
        for mask_col in meta.get("mask_columns") or []:
            nm = max(d(f"{mask_col}__n"), 1e-6)
            sv = d(f"{mask_col}__sum")
            sv2 = d(f"{mask_col}__sum_sq")
            mean_s = sv / nm
            var_s = max((sv2 / nm) - mean_s * mean_s, 0.0)
            subgroups_out.append(
                {
                    "name": mask_col,
                    "mean": round(mean_s, 4),
                    "std_dev": round(math.sqrt(var_s), 4),
                    "n_approx": int(round(nm)),
                }
            )
        return {"subgroups": subgroups_out}

    raise ValueError(f"Cannot finalize unknown algorithm '{alg}'")
