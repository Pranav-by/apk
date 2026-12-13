"""Task 4H: Leakage-Resistant ML Dataset Construction (Config A & Config B).

Strictly read-only on outputs/full/ and documentation/feature_dictionary.csv.
Generates reproducible train (70%), validation (15%), and test (15%) splits
using connected-component grouping over sha256, duplicate_group, package_name,
and raw_cert_sha256, with train-only missing-value imputation.
"""

from __future__ import annotations

import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import joblib
import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.model_selection import StratifiedGroupKFold

from src.config import OUTPUTS_DIR, PROJECT_ROOT

RANDOM_SEED = 42
OUT_DIR = PROJECT_ROOT / "task_4H_ml_dataset_construction"

ALWAYS_EXCLUDED = {
    # Identifiers & paths
    "sample_id",
    "duplicate_group",
    "apk_filename",
    "relative_apk_path",
    "sha256",
    "package_name",
    "version_name",
    # Target
    "label",
    # Pipeline / audit-only
    "android_version",
    "extraction_status",
    "manifest_parse_ok",
    "dex_parse_ok",
    "cert_parse_ok",
    "media_parse_ok",
    "native_parse_ok",
    "total_extract_s",
    "cert_status",
    "version_code",
}

SDK_COLS = {"min_sdk_version", "target_sdk_version"}


def build_connected_groups(df: pd.DataFrame) -> tuple[np.ndarray, pd.DataFrame]:
    """Build connected components across sha256, duplicate_group, package_name, raw_cert_sha256."""
    n = len(df)
    parent = list(range(n))

    def find(x: int) -> int:
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for key_col in ("sha256", "duplicate_group", "package_name", "raw_cert_sha256"):
        buckets: dict[str, list[int]] = defaultdict(list)
        for idx, val in enumerate(df[key_col]):
            if pd.notna(val) and str(val).strip() != "":
                buckets[str(val).strip()].append(idx)
        for idxs in buckets.values():
            if len(idxs) > 1:
                first = idxs[0]
                for other in idxs[1:]:
                    union(first, other)

    roots = [find(i) for i in range(n)]
    unique_roots = sorted(set(roots))
    root_to_gid = {r: f"grp_{i:04d}" for i, r in enumerate(unique_roots)}
    group_ids = np.array([root_to_gid[r] for r in roots])

    # Group summary table
    tmp = pd.DataFrame({
        "group_id": group_ids,
        "sample_id": df["sample_id"].values,
        "label": df["label"].values,
        "package_name": df["package_name"].fillna("").values,
        "raw_cert_sha256": df["raw_cert_sha256"].fillna("").values,
    })
    grp_rows = []
    for gid, g in tmp.groupby("group_id"):
        if len(g) > 1:
            n_b = int((g["label"] == 0).sum())
            n_m = int((g["label"] == 1).sum())
            grp_rows.append({
                "group_id": gid,
                "group_size": len(g),
                "benign_count": n_b,
                "malware_count": n_m,
                "cross_class": n_b > 0 and n_m > 0,
                "distinct_packages": int(g["package_name"].replace("", np.nan).dropna().nunique()),
                "distinct_certs": int(g["raw_cert_sha256"].replace("", np.nan).dropna().nunique()),
                "sample_ids": ";".join(g["sample_id"].tolist()),
            })
    grp_df = pd.DataFrame(grp_rows).sort_values(["group_size", "group_id"], ascending=[False, True])
    return group_ids, grp_df


def fit_and_transform_config(
    train_df: pd.DataFrame,
    val_df: pd.DataFrame,
    test_df: pd.DataFrame,
    feature_cols: list[str],
    dict_types: dict[str, str],
    out_subdir: Path,
) -> dict[str, Any]:
    """Fit median/mode imputers strictly on train_df and transform train/val/test."""
    out_subdir.mkdir(parents=True, exist_ok=True)

    num_cols = [c for c in feature_cols if dict_types[c] in ("int", "float")]
    bool_cols = [c for c in feature_cols if dict_types[c] == "boolean"]

    num_imputer = SimpleImputer(strategy="median", add_indicator=True)
    bool_imputer = SimpleImputer(strategy="most_frequent", add_indicator=True)

    X_tr_num = num_imputer.fit_transform(train_df[num_cols].astype(float))
    X_va_num = num_imputer.transform(val_df[num_cols].astype(float))
    X_te_num = num_imputer.transform(test_df[num_cols].astype(float))

    num_out_names = list(num_imputer.get_feature_names_out(num_cols))

    X_tr_bool = bool_imputer.fit_transform(train_df[bool_cols].astype(float))
    X_va_bool = bool_imputer.transform(val_df[bool_cols].astype(float))
    X_te_bool = bool_imputer.transform(test_df[bool_cols].astype(float))

    bool_out_names = list(bool_imputer.get_feature_names_out(bool_cols))

    all_feat_names = num_out_names + bool_out_names

    def _assemble(split_df: pd.DataFrame, x_num: np.ndarray, x_bool: np.ndarray) -> pd.DataFrame:
        mat = np.hstack([x_num, x_bool])
        feat_frame = pd.DataFrame(mat, columns=all_feat_names, index=split_df.index)
        meta_frame = split_df[["sample_id", "label"]].reset_index(drop=True)
        return pd.concat([meta_frame, feat_frame.reset_index(drop=True)], axis=1)

    tr_out = _assemble(train_df, X_tr_num, X_tr_bool)
    va_out = _assemble(val_df, X_va_num, X_va_bool)
    te_out = _assemble(test_df, X_te_num, X_te_bool)

    tr_out.to_csv(out_subdir / "train.csv", index=False)
    va_out.to_csv(out_subdir / "validation.csv", index=False)
    te_out.to_csv(out_subdir / "test.csv", index=False)

    joblib.dump(
        {
            "num_cols": num_cols,
            "bool_cols": bool_cols,
            "num_imputer": num_imputer,
            "bool_imputer": bool_imputer,
            "output_feature_names": all_feat_names,
        },
        out_subdir / "preprocessor.joblib",
    )

    # Missing-value preprocessing report
    miss_rep = []
    for i, c in enumerate(num_cols):
        miss_rep.append({
            "feature_name": c,
            "data_type": dict_types[c],
            "strategy": "median + missing_indicator",
            "train_fit_fill_value": float(num_imputer.statistics_[i]),
            "train_missing": int(train_df[c].isna().sum()),
            "val_missing": int(val_df[c].isna().sum()),
            "test_missing": int(test_df[c].isna().sum()),
        })
    for i, c in enumerate(bool_cols):
        miss_rep.append({
            "feature_name": c,
            "data_type": dict_types[c],
            "strategy": "most_frequent + missing_indicator",
            "train_fit_fill_value": float(bool_imputer.statistics_[i]),
            "train_missing": int(train_df[c].isna().sum()),
            "val_missing": int(val_df[c].isna().sum()),
            "test_missing": int(test_df[c].isna().sum()),
        })
    pd.DataFrame(miss_rep).to_csv(out_subdir / "missing_value_preprocessing_report.csv", index=False)

    return {
        "input_features": len(feature_cols),
        "output_features_with_indicators": len(all_feat_names),
        "train_shape": list(tr_out.shape),
        "val_shape": list(va_out.shape),
        "test_shape": list(te_out.shape),
        "missing_indicators_added": len(all_feat_names) - len(feature_cols),
    }


def run_pipeline() -> dict[str, Any]:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    full_dir = OUTPUTS_DIR / "full"

    mas = pd.read_csv(full_dir / "android_static_features.csv")
    raw = pd.read_csv(full_dir / "android_static_raw_features.csv")
    fdict = pd.read_csv(PROJECT_ROOT / "documentation" / "feature_dictionary.csv")
    dict_types = dict(zip(fdict["feature_name"], fdict["data_type"]))

    # Merge raw_cert_sha256 strictly for connected-component grouping
    df = mas.merge(raw[["sample_id", "raw_cert_sha256"]], on="sample_id", how="left")
    assert len(df) == 1869

    # Exclude 6 completely failed APKs (corrupt/truncated ZIPs with all extracted features NaN)
    failed_mask = df["extraction_status"] == "failed"
    excluded_samples = df.loc[failed_mask, ["sample_id", "label", "android_version", "apk_size_bytes", "extraction_status"]]
    excluded_samples.to_csv(OUT_DIR / "excluded_samples.csv", index=False)

    usable = df.loc[~failed_mask].reset_index(drop=True)
    assert len(usable) == 1863

    # Connected components across sha256, duplicate_group, package_name, raw_cert_sha256
    group_ids, grp_df = build_connected_groups(usable)
    usable["connected_group_id"] = group_ids
    grp_df.to_csv(OUT_DIR / "duplicate_group_analysis.csv", index=False)

    # 20-fold StratifiedGroupKFold -> 14 train (70%), 3 val (15%), 3 test (15%)
    sgkf = StratifiedGroupKFold(n_splits=20, shuffle=True, random_state=RANDOM_SEED)
    split_labels = np.empty(len(usable), dtype=object)
    for fold_idx, (_, fold_test_idx) in enumerate(sgkf.split(usable, usable["label"], usable["connected_group_id"])):
        if fold_idx < 14:
            split_labels[fold_test_idx] = "train"
        elif fold_idx < 17:
            split_labels[fold_test_idx] = "validation"
        else:
            split_labels[fold_test_idx] = "test"

    usable["split"] = split_labels
    train_df = usable[usable["split"] == "train"].copy()
    val_df = usable[usable["split"] == "validation"].copy()
    test_df = usable[usable["split"] == "test"].copy()

    # Split distribution summary
    split_sum = []
    for sp_name, sp_df in [("train", train_df), ("validation", val_df), ("test", test_df)]:
        n_b = int((sp_df["label"] == 0).sum())
        n_m = int((sp_df["label"] == 1).sum())
        split_sum.append({
            "split": sp_name,
            "samples": len(sp_df),
            "pct_of_usable": round(100.0 * len(sp_df) / len(usable), 2),
            "benign_count": n_b,
            "malware_count": n_m,
            "malware_pct": round(100.0 * n_m / len(sp_df), 2),
            "unique_connected_groups": int(sp_df["connected_group_id"].nunique()),
        })
    pd.DataFrame(split_sum).to_csv(OUT_DIR / "split_distribution_summary.csv", index=False)

    # Leakage verification report
    leak_checks = []
    pairs = [("train", "validation", train_df, val_df), ("train", "test", train_df, test_df), ("validation", "test", val_df, test_df)]
    for col in ("sample_id", "sha256", "duplicate_group", "package_name", "raw_cert_sha256", "connected_group_id"):
        for n1, n2, d1, d2 in pairs:
            s1 = set(d1[col].dropna().astype(str)) - {""}
            s2 = set(d2[col].dropna().astype(str)) - {""}
            ov = len(s1 & s2)
            leak_checks.append({
                "identifier": col,
                "split_pair": f"{n1}_vs_{n2}",
                "overlap_count": ov,
                "status": "PASS" if ov == 0 else "FAIL",
            })
    pd.DataFrame(leak_checks).to_csv(OUT_DIR / "leakage_verification_report.csv", index=False)
    assert all(c["status"] == "PASS" for c in leak_checks), "Leakage check failed!"

    # Android version distribution by split
    ver_rows = []
    for sp_name, sp_df in [("train", train_df), ("validation", val_df), ("test", test_df)]:
        for ver in sorted(usable["android_version"].unique()):
            sub = sp_df[sp_df["android_version"] == ver]
            b_c = int((sub["label"] == 0).sum())
            m_c = int((sub["label"] == 1).sum())
            tot = len(sub)
            ver_rows.append({
                "split": sp_name,
                "android_version": ver,
                "benign_count": b_c,
                "malware_count": m_c,
                "total": tot,
                "malware_pct": round(100.0 * m_c / tot, 2) if tot > 0 else np.nan,
            })
    pd.DataFrame(ver_rows).to_csv(OUT_DIR / "android_version_distribution_by_split.csv", index=False)

    # Feature inclusion / exclusion report
    config_a_cols = [c for c in mas.columns if c not in ALWAYS_EXCLUDED]
    config_b_cols = [c for c in config_a_cols if c not in SDK_COLS]

    inc_rows = []
    for c in mas.columns:
        if c in ALWAYS_EXCLUDED:
            status_a = "Excluded"
            status_b = "Excluded"
            reason = "Target/Identifier/Pipeline/Audit-only metadata"
        elif c in SDK_COLS:
            status_a = "Included"
            status_b = "Excluded"
            reason = "SDK proxy for Android 12-16 sampling skew (ablation comparison)"
        else:
            status_a = "Included"
            status_b = "Included"
            reason = "Valid static APK feature"
        inc_rows.append({
            "feature_name": c,
            "data_type": dict_types.get(c, ""),
            "config_a": status_a,
            "config_b": status_b,
            "reason": reason,
        })
    pd.DataFrame(inc_rows).to_csv(OUT_DIR / "feature_inclusion_exclusion_report.csv", index=False)

    # Fit & transform Config A and Config B
    res_a = fit_and_transform_config(train_df, val_df, test_df, config_a_cols, dict_types, OUT_DIR / "config_a")
    res_b = fit_and_transform_config(train_df, val_df, test_df, config_b_cols, dict_types, OUT_DIR / "config_b")

    # Copy Config B missing report to root as canonical missing_value_preprocessing_report.csv (and keep both)
    pd.read_csv(OUT_DIR / "config_a" / "missing_value_preprocessing_report.csv").to_csv(
        OUT_DIR / "missing_value_preprocessing_report.csv", index=False
    )

    (OUT_DIR / "split_config.json").write_text(json.dumps({
        "random_seed": RANDOM_SEED,
        "method": "StratifiedGroupKFold(n_splits=20, shuffle=True, random_state=42) -> 14 train / 3 val / 3 test",
        "grouping_keys": ["sha256", "duplicate_group", "package_name", "raw_cert_sha256"],
        "total_inventory": 1869,
        "excluded_failed_apks": int(failed_mask.sum()),
        "usable_apks": len(usable),
        "total_connected_groups": int(usable["connected_group_id"].nunique()),
        "multi_sample_connected_groups": len(grp_df),
        "cross_class_connected_groups": int(grp_df["cross_class"].sum()) if len(grp_df) else 0,
        "splits": split_sum,
    }, indent=2), encoding="utf-8")

    (OUT_DIR / "preprocessing_config.json").write_text(json.dumps({
        "numeric_imputer": "SimpleImputer(strategy='median', add_indicator=True)",
        "boolean_imputer": "SimpleImputer(strategy='most_frequent', add_indicator=True)",
        "fit_scope": "train_only",
        "raw_features_included": False,
        "config_a": res_a,
        "config_b": res_b,
    }, indent=2), encoding="utf-8")

    print("Config A:", res_a)
    print("Config B:", res_b)
    print("Splits:", split_sum)
    print("Multi-sample groups:", len(grp_df), "Cross-class groups:", int(grp_df["cross_class"].sum()) if len(grp_df) else 0)
    return {"config_a": res_a, "config_b": res_b, "splits": split_sum}


if __name__ == "__main__":
    run_pipeline()

