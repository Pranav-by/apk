"""Task 4G: Comprehensive Feature Quality Audit (Read-Only on source datasets)."""

from __future__ import annotations

import json
import math
from collections import Counter
from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
from scipy import stats

from src.config import ML_EXCLUDED_COLUMNS, OUTPUTS_DIR, PROJECT_ROOT

AUDIT_DIR = PROJECT_ROOT / "task_4G_feature_quality_audit"

PIPELINE_COLS = {
    "sample_id", "duplicate_group", "apk_filename", "relative_apk_path",
    "sha256", "label", "android_version", "extraction_status",
    "manifest_parse_ok", "dex_parse_ok", "cert_parse_ok",
    "media_parse_ok", "native_parse_ok", "total_extract_s",
}

RAW_ID_COLS = {"sample_id", "sha256", "label"}


def benjamini_hochberg(pvals: list[float]) -> list[float]:
    """Return Benjamini-Hochberg FDR-adjusted p-values, preserving NaN."""
    n_valid = sum(1 for p in pvals if not math.isnan(p))
    if n_valid == 0:
        return [math.nan] * len(pvals)
    indexed = sorted(
        [(i, p) for i, p in enumerate(pvals) if not math.isnan(p)],
        key=lambda x: x[1],
    )
    adj = [math.nan] * len(pvals)
    prev = 1.0
    for rank in range(len(indexed) - 1, -1, -1):
        orig_idx, p = indexed[rank]
        val = min(prev, p * n_valid / (rank + 1))
        adj[orig_idx] = round(val, 8)
        prev = val
    return adj


def run_audit() -> dict[str, Any]:
    AUDIT_DIR.mkdir(parents=True, exist_ok=True)
    full_dir = OUTPUTS_DIR / "full"

    mas = pd.read_csv(full_dir / "android_static_features.csv")
    raw = pd.read_csv(full_dir / "android_static_raw_features.csv")
    st = pd.read_csv(full_dir / "extraction_status.csv")
    fdict = pd.read_csv(PROJECT_ROOT / "documentation" / "feature_dictionary.csv")

    structured_cols = [c for c in mas.columns if c not in PIPELINE_COLS]
    raw_feat_cols = [c for c in raw.columns if c not in RAW_ID_COLS]

    # 1. Dataset Integrity Summary
    id_match_raw = set(mas["sample_id"]) == set(raw["sample_id"])
    id_match_st = set(mas["sample_id"]) == set(st["sample_id"])
    lbl_match_raw = (mas.sort_values("sample_id")["label"].values == raw.sort_values("sample_id")["label"].values).all()
    lbl_match_st = (mas.sort_values("sample_id")["label"].values == st.sort_values("sample_id")["label"].values).all()
    dict_match = set(mas.columns) == set(fdict["feature_name"])

    integrity_rows = [
        {"check": "android_static_features_shape", "value": f"{mas.shape[0]}x{mas.shape[1]}", "status": "PASS" if mas.shape == (1869, 83) else "WARN"},
        {"check": "android_static_raw_features_shape", "value": f"{raw.shape[0]}x{raw.shape[1]}", "status": "PASS" if raw.shape == (1869, 22) else "WARN"},
        {"check": "extraction_status_shape", "value": f"{st.shape[0]}x{st.shape[1]}", "status": "PASS" if len(st) == 1869 else "WARN"},
        {"check": "feature_dictionary_shape", "value": f"{fdict.shape[0]}x{fdict.shape[1]}", "status": "PASS" if len(fdict) == 83 else "WARN"},
        {"check": "structured_feature_count", "value": len(structured_cols), "status": "PASS" if len(structured_cols) == 69 else "WARN"},
        {"check": "pipeline_metadata_count", "value": len(PIPELINE_COLS), "status": "PASS" if len(PIPELINE_COLS) == 14 else "WARN"},
        {"check": "raw_feature_count", "value": len(raw_feat_cols), "status": "PASS" if len(raw_feat_cols) == 19 else "WARN"},
        {"check": "duplicate_sample_ids_master", "value": int(mas["sample_id"].duplicated().sum()), "status": "PASS" if mas["sample_id"].duplicated().sum() == 0 else "FAIL"},
        {"check": "sample_id_match_raw_and_status", "value": f"raw={id_match_raw}, status={id_match_st}", "status": "PASS" if (id_match_raw and id_match_st) else "FAIL"},
        {"check": "label_consistency_across_files", "value": f"raw={lbl_match_raw}, status={lbl_match_st}", "status": "PASS" if (lbl_match_raw and lbl_match_st) else "FAIL"},
        {"check": "dictionary_covers_all_83_cols", "value": str(dict_match), "status": "PASS" if dict_match else "FAIL"},
    ]
    pd.DataFrame(integrity_rows).to_csv(AUDIT_DIR / "dataset_integrity_summary.csv", index=False)

    dict_meta = fdict.set_index("feature_name").to_dict(orient="index")

    # 2. Feature Distribution Analysis & 3. Missing Value Analysis & 4. Constant/Low-Variance
    dist_rows = []
    miss_rows = []
    const_rows = []

    for col in structured_cols:
        s = mas[col]
        n_tot = len(s)
        n_miss = int(s.isna().sum())
        miss_pct = round(100.0 * n_miss / n_tot, 3)
        dtype_dict = dict_meta.get(col, {}).get("data_type", str(s.dtype))
        role = dict_meta.get(col, {}).get("feature_role", "unknown")

        non_null = s.dropna()
        n_uniq = int(non_null.nunique())
        vc = non_null.value_counts(dropna=True)
        top_val = vc.index[0] if len(vc) > 0 else None
        top_cnt = int(vc.iloc[0]) if len(vc) > 0 else 0
        top_pct = round(100.0 * top_cnt / len(non_null), 3) if len(non_null) > 0 else math.nan

        is_numeric = dtype_dict in ("int", "float") and pd.api.types.is_numeric_dtype(non_null)
        if is_numeric and len(non_null) > 0:
            vals = non_null.astype(float)
            q25, q50, q75 = np.percentile(vals, [25, 50, 75])
            iqr = q75 - q25
            outliers = int(((vals < (q25 - 1.5 * iqr)) | (vals > (q75 + 1.5 * iqr))).sum()) if iqr > 0 else int((vals != q50).sum())
            n_zero = int((vals == 0).sum())
            zero_pct = round(100.0 * n_zero / len(vals), 3)
            var_val = round(float(vals.var(ddof=1)), 6) if len(vals) > 1 else 0.0
            dist_rows.append({
                "feature_name": col,
                "dict_type": dtype_dict,
                "feature_role": role,
                "non_null": len(non_null),
                "missing": n_miss,
                "missing_pct": miss_pct,
                "zeros": n_zero,
                "zero_pct": zero_pct,
                "min": round(float(vals.min()), 6),
                "q25": round(float(q25), 6),
                "median": round(float(q50), 6),
                "mean": round(float(vals.mean()), 6),
                "q75": round(float(q75), 6),
                "max": round(float(vals.max()), 6),
                "std": round(float(vals.std(ddof=1)), 6) if len(vals) > 1 else 0.0,
                "iqr_outliers": outliers,
                "unique_values": n_uniq,
            })
        else:
            n_zero = int((non_null == False).sum()) if dtype_dict == "boolean" else 0  # noqa: E712
            zero_pct = round(100.0 * n_zero / len(non_null), 3) if (dtype_dict == "boolean" and len(non_null) > 0) else math.nan
            var_val = round(float(non_null.astype(float).var(ddof=1)), 6) if (dtype_dict == "boolean" and len(non_null) > 1) else math.nan
            dist_rows.append({
                "feature_name": col,
                "dict_type": dtype_dict,
                "feature_role": role,
                "non_null": len(non_null),
                "missing": n_miss,
                "missing_pct": miss_pct,
                "zeros": n_zero if dtype_dict == "boolean" else math.nan,
                "zero_pct": zero_pct,
                "min": math.nan, "q25": math.nan, "median": math.nan,
                "mean": round(float(non_null.astype(float).mean()), 6) if (dtype_dict == "boolean" and len(non_null) > 0) else math.nan,
                "q75": math.nan, "max": math.nan, "std": math.nan,
                "iqr_outliers": math.nan,
                "unique_values": n_uniq,
            })

        # Missingness classification
        miss_in_failed = int(mas.loc[mas["extraction_status"] == "failed", col].isna().sum())
        miss_in_partial = int(mas.loc[mas["extraction_status"] == "partial", col].isna().sum())
        miss_in_ok = int(mas.loc[mas["extraction_status"] == "ok", col].isna().sum())
        if n_miss == 0:
            miss_cause = "No missing values"
        elif miss_in_ok > 0 and col in ("allow_backup_explicit", "uses_cleartext_traffic_explicit"):
            miss_cause = "Genuine omitted manifest attribute + 6 failed APKs"
        elif miss_in_ok > 0 and col in ("cert_validity_days", "cert_is_self_issued"):
            miss_cause = "Not applicable (unsigned APKs) + 9 cert/ZIP failures"
        elif miss_in_ok > 0 and col in ("min_sdk_version", "target_sdk_version", "version_code", "version_name"):
            miss_cause = "Omitted in manifest + 6 failed APKs"
        elif miss_in_ok > 0 and col in ("avg_methods_per_class", "pct_short_class_names"):
            miss_cause = "0 classes in DEX (N/A) + 7 DEX/ZIP failures"
        elif miss_in_ok > 0 and col == "dex_to_apk_size_ratio":
            miss_cause = "0 DEX/size or DEX failure"
        else:
            miss_cause = "Extraction failure only (failed/partial APKs)"

        miss_rows.append({
            "feature_name": col,
            "missing_count": n_miss,
            "missing_pct": miss_pct,
            "missing_in_ok": miss_in_ok,
            "missing_in_partial": miss_in_partial,
            "missing_in_failed": miss_in_failed,
            "primary_cause": miss_cause,
        })

        # Constant / low-variance detection
        if n_uniq <= 1:
            c_flag = "constant_always_zero" if top_val == 0 else "constant"
        elif top_pct >= 99.0:
            c_flag = "near_constant_>=99%"
        elif top_pct >= 95.0:
            c_flag = "low_variance_>=95%"
        else:
            c_flag = "normal"

        const_rows.append({
            "feature_name": col,
            "dict_type": dtype_dict,
            "unique_values": n_uniq,
            "most_frequent_value": str(top_val),
            "most_frequent_pct": top_pct,
            "variance": var_val,
            "status_flag": c_flag,
            "retain_for_investigation": True,
        })

    pd.DataFrame(dist_rows).to_csv(AUDIT_DIR / "feature_distribution_summary.csv", index=False)
    pd.DataFrame(miss_rows).sort_values("missing_count", ascending=False).to_csv(AUDIT_DIR / "missing_value_report.csv", index=False)
    pd.DataFrame(const_rows).sort_values("most_frequent_pct", ascending=False).to_csv(AUDIT_DIR / "constant_low_variance_features.csv", index=False)

    # Logical sanity checks
    sanity = {
        "negative_num_permissions": int((mas["num_permissions"].dropna() < 0).sum()),
        "negative_num_activities": int((mas["num_activities"].dropna() < 0).sum()),
        "non_positive_apk_size": int((mas["apk_size_bytes"].dropna() <= 0).sum()),
        "dangerous_gt_total_perms": int((mas["num_dangerous_permissions"] > mas["num_permissions"]).sum()),
        "pct_short_class_names_gt_1": int((mas["pct_short_class_names"].dropna() > 1.0).sum()),
        "dex_ratio_gt_1": int((mas["dex_to_apk_size_ratio"].dropna() > 1.0).sum()),
        "defined_methods_gt_method_ids": int((mas["num_defined_methods"] > mas["num_method_ids"]).sum()),
    }

    # 5. Class-wise Distribution & Statistical Tests (Benign=0 vs Malware=1)
    cls_rows = []
    raw_pvals = []
    for col in structured_cols:
        dtype_dict = dict_meta.get(col, {}).get("data_type", "")
        s0 = mas.loc[mas["label"] == 0, col]
        s1 = mas.loc[mas["label"] == 1, col]
        m0_pct = round(100.0 * s0.isna().sum() / len(s0), 3)
        m1_pct = round(100.0 * s1.isna().sum() / len(s1), 3)

        if dtype_dict in ("int", "float", "boolean"):
            v0 = s0.dropna().astype(float)
            v1 = s1.dropna().astype(float)
            z0 = round(100.0 * (v0 == 0).sum() / len(v0), 3) if len(v0) > 0 else math.nan
            z1 = round(100.0 * (v1 == 0).sum() / len(v1), 3) if len(v1) > 0 else math.nan
            if len(v0) > 0 and len(v1) > 0 and (v0.nunique() > 1 or v1.nunique() > 1):
                u_stat, p_val = stats.mannwhitneyu(v0, v1, alternative="two-sided")
                # Rank-biserial correlation: r = 1 - 2U/(n0*n1) -> positive means v1 > v0 if U computed as (v0, v1)
                eff_r = round(float(1.0 - (2.0 * u_stat) / (len(v0) * len(v1))), 4)
            else:
                u_stat, p_val, eff_r = math.nan, math.nan, math.nan
            raw_pvals.append(float(p_val) if not math.isnan(p_val) else math.nan)
            cls_rows.append({
                "feature_name": col,
                "dict_type": dtype_dict,
                "benign_mean": round(float(v0.mean()), 4) if len(v0) else math.nan,
                "benign_median": round(float(v0.median()), 4) if len(v0) else math.nan,
                "benign_std": round(float(v0.std(ddof=1)), 4) if len(v0) > 1 else math.nan,
                "benign_zero_pct": z0,
                "benign_missing_pct": m0_pct,
                "malware_mean": round(float(v1.mean()), 4) if len(v1) else math.nan,
                "malware_median": round(float(v1.median()), 4) if len(v1) else math.nan,
                "malware_std": round(float(v1.std(ddof=1)), 4) if len(v1) > 1 else math.nan,
                "malware_zero_pct": z1,
                "malware_missing_pct": m1_pct,
                "mann_whitney_u": round(float(u_stat), 2) if not math.isnan(u_stat) else math.nan,
                "p_value": p_val,
                "effect_size_r": eff_r,
            })
        else:
            raw_pvals.append(math.nan)
            cls_rows.append({
                "feature_name": col,
                "dict_type": dtype_dict,
                "benign_mean": math.nan, "benign_median": math.nan, "benign_std": math.nan,
                "benign_zero_pct": math.nan, "benign_missing_pct": m0_pct,
                "malware_mean": math.nan, "malware_median": math.nan, "malware_std": math.nan,
                "malware_zero_pct": math.nan, "malware_missing_pct": m1_pct,
                "mann_whitney_u": math.nan, "p_value": math.nan, "effect_size_r": math.nan,
            })

    bh_pvals = benjamini_hochberg(raw_pvals)
    for row, adj_p in zip(cls_rows, bh_pvals):
        row["p_value_bh_fdr"] = adj_p
    cls_df = pd.DataFrame(cls_rows)
    cls_df.to_csv(AUDIT_DIR / "class_wise_feature_comparison.csv", index=False)

    # 6. Android Version Analysis
    ver_rows = []
    for ver in sorted(mas["android_version"].fillna("MISSING").unique()):
        sub = mas[mas["android_version"].fillna("MISSING") == ver]
        b_cnt = int((sub["label"] == 0).sum())
        m_cnt = int((sub["label"] == 1).sum())
        tot = len(sub)
        ver_rows.append({
            "android_version": ver,
            "benign_count": b_cnt,
            "malware_count": m_cnt,
            "total": tot,
            "benign_pct_within_ver": round(100.0 * b_cnt / tot, 2),
            "malware_pct_within_ver": round(100.0 * m_cnt / tot, 2),
            "benign_min_sdk_median": sub.loc[sub["label"] == 0, "min_sdk_version"].median(),
            "malware_min_sdk_median": sub.loc[sub["label"] == 1, "min_sdk_version"].median(),
            "benign_target_sdk_median": sub.loc[sub["label"] == 0, "target_sdk_version"].median(),
            "malware_target_sdk_median": sub.loc[sub["label"] == 1, "target_sdk_version"].median(),
        })
    ver_df = pd.DataFrame(ver_rows)
    ver_df.to_csv(AUDIT_DIR / "android_version_class_distribution.csv", index=False)

    # 7. Data Leakage & Identifier Risk Audit
    pkg_non_null = mas.dropna(subset=["package_name"])
    pkg_counts = pkg_non_null.groupby("package_name")["label"].agg(["count", "nunique"])
    rep_pkgs = int((pkg_counts["count"] > 1).sum())
    cross_cls_pkgs = int((pkg_counts["nunique"] > 1).sum())

    cert_joined = raw[["sample_id", "label", "raw_cert_sha256"]].dropna(subset=["raw_cert_sha256"])
    cert_joined = cert_joined[cert_joined["raw_cert_sha256"].astype(str).str.len() > 0]
    cert_grp = cert_joined.groupby("raw_cert_sha256")["label"].agg(["count", "nunique"])
    rep_certs = int((cert_grp["count"] > 1).sum())
    cross_cls_certs = int((cert_grp["nunique"] > 1).sum())
    top_cert_cnt = int(cert_grp["count"].max()) if len(cert_grp) > 0 else 0

    leak_rows = [
        {"column": "sample_id", "source": "master/raw", "risk_level": "Critical", "classification": "Exclude (Identifier)", "evidence": "Unique row ID; zero predictive meaning"},
        {"column": "duplicate_group", "source": "master", "risk_level": "Critical", "classification": "Exclude (Identifier)", "evidence": f"SHA-256 prefix ({mas['duplicate_group'].nunique()} unique)"},
        {"column": "sha256", "source": "master/raw", "risk_level": "Critical", "classification": "Exclude (Identifier)", "evidence": f"{mas['sha256'].nunique()} unique file hashes"},
        {"column": "apk_filename", "source": "master", "risk_level": "Critical", "classification": "Exclude (Identifier)", "evidence": "SHA-256 hex filename; identifier only"},
        {"column": "relative_apk_path", "source": "master", "risk_level": "Critical", "classification": "Exclude (Direct Target Leakage)", "evidence": "Starts with b/ or m/ — directly encodes label"},
        {"column": "package_name", "source": "master", "risk_level": "Critical", "classification": "Retain as Metadata / Group Split Key", "evidence": f"{rep_pkgs} repeated packages, {cross_cls_pkgs} cross-class packages; high-cardinality ID"},
        {"column": "version_name", "source": "master", "risk_level": "Warning", "classification": "Retain as Metadata", "evidence": "Free-text app version identifier"},
        {"column": "version_code", "source": "master", "risk_level": "Warning", "classification": "Exclude (Audit-Only)", "evidence": "Build recency proxy"},
        {"column": "android_version", "source": "master", "risk_level": "Critical", "classification": "Exclude (Audit-Only / OS Skew)", "evidence": "Malware heavily skewed to Android12 (336) vs Android16 (15)"},
        {"column": "min_sdk_version", "source": "master", "risk_level": "Warning", "classification": "Exclude Initially (Audit-Only)", "evidence": "Correlates with Android12-16 sampling skew"},
        {"column": "target_sdk_version", "source": "master", "risk_level": "Critical", "classification": "Exclude Initially (Audit-Only)", "evidence": "Strongly correlates with Android12-16 folder skew"},
        {"column": "total_extract_s", "source": "master", "risk_level": "Critical", "classification": "Exclude (Audit-Only / Pipeline Artifact)", "evidence": "Runtime of extractor; currently missing from ML_EXCLUDED_COLUMNS"},
        {"column": "extraction_status_and_parse_ok_flags", "source": "master", "risk_level": "Critical", "classification": "Exclude (Audit-Only)", "evidence": "6 failed APKs are all benign (truncated ZIPs); pipeline status != app behavior"},
        {"column": "raw_cert_sha256", "source": "raw", "risk_level": "Critical", "classification": "Exclude (Identifier / Signer Leakage)", "evidence": f"{rep_certs} repeated certs (max cluster={top_cert_cnt}, cross-class={cross_cls_certs})"},
        {"column": "raw_cert_issuer / raw_cert_subject", "source": "raw", "risk_level": "Warning", "classification": "Investigate Further / Group-Aware Audit", "evidence": "Signer identity can leak dataset source or developer"},
        {"column": "cert_status / cert_validity_days / cert_is_self_issued", "source": "master", "risk_level": "Informational", "classification": "Safe Candidate Predictor (Monitor)", "evidence": "Legitimate security signals; monitor for signer-cluster bias"},
        {"column": "63_scalar_ml_features", "source": "master", "risk_level": "Informational", "classification": "Safe Candidate Predictors", "evidence": "Static structural/API/manifest counts (after excluding total_extract_s)"},
    ]
    pd.DataFrame(leak_rows).to_csv(AUDIT_DIR / "data_leakage_risk_report.csv", index=False)

    # 8. Raw Feature Quality Audit
    raw_audit_rows = []
    for col in raw_feat_cols:
        is_json_list = col not in ("raw_cert_sha256", "raw_cert_issuer", "raw_cert_subject")
        n_miss = int(raw[col].isna().sum())
        tok_counts_all = Counter()
        tok_counts_b = Counter()
        tok_counts_m = Counter()
        lengths = []
        dup_within_apk = 0
        n_empty = 0

        for lbl, val in zip(raw["label"], raw[col]):
            if pd.isna(val) or str(val).strip() == "":
                n_empty += 1
                continue
            if is_json_list:
                items = json.loads(str(val))
                if len(items) == 0:
                    n_empty += 1
                lengths.append(len(items))
                if len(items) != len(set(items)):
                    dup_within_apk += 1
                for tok in set(items):
                    tok_counts_all[tok] += 1
                    if lbl == 0:
                        tok_counts_b[tok] += 1
                    else:
                        tok_counts_m[tok] += 1
            else:
                sval = str(val)
                lengths.append(1)
                tok_counts_all[sval] += 1
                if lbl == 0:
                    tok_counts_b[sval] += 1
                else:
                    tok_counts_m[sval] += 1

        top3 = "; ".join(f"{k}({v})" for k, v in tok_counts_all.most_common(3))
        rare_cnt = sum(1 for v in tok_counts_all.values() if v == 1)
        # Max class frequency difference (in percentage points) among top 50 tokens
        max_diff_pp = 0.0
        for tok, _ in tok_counts_all.most_common(50):
            fb = 100.0 * tok_counts_b[tok] / 1041.0
            fm = 100.0 * tok_counts_m[tok] / 828.0
            max_diff_pp = max(max_diff_pp, abs(fb - fm))

        raw_audit_rows.append({
            "raw_column": col,
            "representation": "json_list" if is_json_list else "string",
            "missing_nan": n_miss,
            "empty_or_missing_total": n_empty,
            "unique_tokens": len(tok_counts_all),
            "avg_tokens_per_nonnull_apk": round(float(np.mean(lengths)), 2) if lengths else 0.0,
            "rare_singleton_tokens": rare_cnt,
            "apks_with_internal_duplicates": dup_within_apk,
            "max_class_freq_diff_pp_top50": round(max_diff_pp, 2),
            "top_3_tokens": top3,
        })
    pd.DataFrame(raw_audit_rows).to_csv(AUDIT_DIR / "raw_feature_analysis.csv", index=False)

    # 9. Feature Dictionary Audit
    fdict_rows = []
    for _, r in fdict.iterrows():
        fn = r["feature_name"]
        issues = []
        status = "OK"
        if pd.isna(r["description"]) or not str(r["description"]).strip():
            issues.append("Missing description")
        if fn == "pct_short_class_names":
            issues.append("Unit clarification: named pct_* but stored as 0.0-1.0 fraction, not 0-100%")
            status = "Clarification Needed"
        if fn == "total_extract_s":
            issues.append("Marked Audit-only in dict but missing from config.ML_EXCLUDED_COLUMNS")
            status = "Config Mismatch"
        if fn in ("num_icons", "num_pictures", "num_videos", "num_audio_files"):
            issues.append("Uses project-specific ZIP path/extension heuristics (may differ from CIC apktool)")
            status = "Clarification Needed"
        fdict_rows.append({
            "feature_name": fn,
            "category": r["category"],
            "data_type": r["data_type"],
            "feature_role": r["feature_role"],
            "in_master_csv": fn in mas.columns,
            "in_ml_excluded": fn in ML_EXCLUDED_COLUMNS,
            "audit_status": status,
            "notes": "; ".join(issues) if issues else "Documented and consistent",
        })
    pd.DataFrame(fdict_rows).to_csv(AUDIT_DIR / "feature_dictionary_audit.csv", index=False)

    # 10. Correlation & Redundancy Matrix (Spearman on 63 ML-eligible features)
    ml_63 = [c for c in mas.columns if c not in ML_EXCLUDED_COLUMNS and c not in ("label", "total_extract_s")]
    corr_df = mas[ml_63].astype(float).corr(method="spearman")
    corr_df.to_csv(AUDIT_DIR / "feature_correlation_matrix.csv")

    high_pairs = []
    cols_l = list(corr_df.columns)
    for i in range(len(cols_l)):
        for j in range(i + 1, len(cols_l)):
            val = corr_df.iloc[i, j]
            if not math.isnan(val) and abs(val) >= 0.80:
                high_pairs.append((cols_l[i], cols_l[j], round(float(val), 4)))
    high_pairs.sort(key=lambda x: abs(x[2]), reverse=True)

    # Key specific pairs
    key_pairs = {
        "perm_vs_dangerous": round(float(corr_df.loc["num_permissions", "num_dangerous_permissions"]), 4),
        "urls_vs_https": round(float(corr_df.loc["num_static_urls", "num_https_urls"]), 4),
        "urls_vs_http": round(float(corr_df.loc["num_static_urls", "num_http_urls"]), 4),
        "classes_vs_defined_methods": round(float(corr_df.loc["num_classes", "num_defined_methods"]), 4),
        "apk_size_vs_dex_size": round(float(corr_df.loc["apk_size_bytes", "total_dex_size_bytes"]), 4),
    }

    # Generate 4 PNG Visualizations
    # Plot 1: Android Version Class Distribution
    fig, ax = plt.subplots(figsize=(8, 4.5))
    x = np.arange(len(ver_df))
    w = 0.38
    ax.bar(x - w / 2, ver_df["benign_count"], width=w, label="Benign (0)", color="#2b6cb0")
    ax.bar(x + w / 2, ver_df["malware_count"], width=w, label="Malware (1)", color="#c53030")
    ax.set_xticks(x)
    ax.set_xticklabels(ver_df["android_version"])
    ax.set_ylabel("APK Count")
    ax.set_title("APK Class Distribution by Android Version Folder")
    ax.legend()
    plt.tight_layout()
    plt.savefig(AUDIT_DIR / "android_version_distribution.png", dpi=150)
    plt.close(fig)

    # Plot 2: Missingness summary (non-zero missing features)
    miss_df = pd.DataFrame(miss_rows).sort_values("missing_count", ascending=True)
    miss_nz = miss_df[miss_df["missing_count"] > 0]
    fig, ax = plt.subplots(figsize=(8, max(4, len(miss_nz) * 0.25)))
    ax.barh(miss_nz["feature_name"], miss_nz["missing_count"], color="#dd6b20")
    ax.set_xlabel("Missing Values (out of 1,869)")
    ax.set_title("Features With Missing Values (NaN)")
    plt.tight_layout()
    plt.savefig(AUDIT_DIR / "missing_values_chart.png", dpi=150)
    plt.close(fig)

    # Plot 3: Top-6 class-differing features (log1p box/violin comparison)
    top6 = cls_df.dropna(subset=["effect_size_r"]).assign(abs_r=lambda d: d["effect_size_r"].abs()).sort_values("abs_r", ascending=False).head(6)["feature_name"].tolist()
    fig, axes = plt.subplots(2, 3, figsize=(12, 7))
    for ax, feat in zip(axes.flat, top6):
        v0 = np.log1p(mas.loc[mas["label"] == 0, feat].dropna().astype(float))
        v1 = np.log1p(mas.loc[mas["label"] == 1, feat].dropna().astype(float))
        ax.violinplot([v0, v1], showmedians=True)
        ax.set_xticks([1, 2])
        ax.set_xticklabels(["Benign", "Malware"])
        ax.set_title(feat, fontsize=9)
        ax.set_ylabel("log1p(value)")
    plt.suptitle("Top 6 Features by Rank-Biserial Effect Size (log1p scale)")
    plt.tight_layout()
    plt.savefig(AUDIT_DIR / "class_distribution_top_features.png", dpi=150)
    plt.close(fig)

    # Plot 4: Correlation heatmap (subset of top 20 high-variance numeric features)
    top20_feats = ml_63[:20]
    sub_corr = corr_df.loc[top20_feats, top20_feats]
    fig, ax = plt.subplots(figsize=(10, 8))
    im = ax.imshow(sub_corr.values, cmap="coolwarm", vmin=-1, vmax=1)
    ax.set_xticks(range(len(top20_feats)))
    ax.set_yticks(range(len(top20_feats)))
    ax.set_xticklabels(top20_feats, rotation=90, fontsize=7)
    ax.set_yticklabels(top20_feats, fontsize=7)
    fig.colorbar(im, ax=ax, fraction=0.046, pad=0.04)
    ax.set_title("Spearman Correlation Heatmap (First 20 ML Features)")
    plt.tight_layout()
    plt.savefig(AUDIT_DIR / "feature_correlation_heatmap.png", dpi=150)
    plt.close(fig)

    summary = {
        "sanity": sanity,
        "high_corr_pairs_count": len(high_pairs),
        "top_high_corr_pairs": high_pairs[:12],
        "key_pairs": key_pairs,
        "rep_pkgs": rep_pkgs,
        "cross_cls_pkgs": cross_cls_pkgs,
        "rep_certs": rep_certs,
        "cross_cls_certs": cross_cls_certs,
        "top_cert_cnt": top_cert_cnt,
        "top6_effect": cls_df.dropna(subset=["effect_size_r"]).assign(abs_r=lambda d: d["effect_size_r"].abs()).sort_values("abs_r", ascending=False).head(6)[["feature_name", "effect_size_r", "p_value_bh_fdr"]].to_dict(orient="records"),
    }
    (AUDIT_DIR / "audit_metrics_summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print(json.dumps(summary, indent=2))
    return summary


if __name__ == "__main__":
    run_audit()

