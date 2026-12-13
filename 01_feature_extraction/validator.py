"""Task 4D: Dataset validator for master, raw, and inventory CSV consistency."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Any

import pandas as pd

from src.config import OUTPUTS_DIR

REQUIRED_MASTER_COLUMNS = [
    "sample_id",
    "duplicate_group",
    "sha256",
    "apk_filename",
    "relative_apk_path",
    "apk_size_bytes",
    "label",
    "android_version",
    "extraction_status",
    "manifest_parse_ok",
    "dex_parse_ok",
    "cert_parse_ok",
]


def validate_outputs(
    inventory_csv: Path,
    master_csv: Path,
    raw_csv: Path,
    report_csv: Path | None = None,
) -> tuple[bool, list[dict[str, Any]]]:
    """Validate master/raw/inventory consistency, missingness invariants, and types."""
    checks: list[dict[str, Any]] = []

    def add_check(name: str, passed: bool, details: str) -> None:
        checks.append({"check_name": name, "status": "PASS" if passed else "FAIL", "details": details})

    inv_df = pd.read_csv(inventory_csv)
    mas_df = pd.read_csv(master_csv)
    raw_df = pd.read_csv(raw_csv)

    # 1. Row count parity
    add_check(
        "row_count_parity",
        len(inv_df) == len(mas_df) == len(raw_df),
        f"inventory={len(inv_df)}, master={len(mas_df)}, raw={len(raw_df)}",
    )

    # 2. Sample ID uniqueness & set equality
    inv_ids = set(inv_df["sample_id"].astype(str))
    mas_ids = set(mas_df["sample_id"].astype(str))
    raw_ids = set(raw_df["sample_id"].astype(str))
    add_check(
        "sample_id_unique_and_consistent",
        len(mas_df) == len(mas_ids) and inv_ids == mas_ids == raw_ids,
        f"unique_master={len(mas_ids)}, match_inv={inv_ids == mas_ids}, match_raw={mas_ids == raw_ids}",
    )

    # 3. SHA-256 consistency with inventory
    merged = inv_df[["sample_id", "sha256"]].merge(
        mas_df[["sample_id", "sha256"]], on="sample_id", suffixes=("_inv", "_mas")
    )
    sha_ok = (merged["sha256_inv"].fillna("") == merged["sha256_mas"].fillna("")).all()
    add_check("sha256_consistency", bool(sha_ok), f"checked={len(merged)} rows")

    # 4. Required columns present
    missing_cols = [c for c in REQUIRED_MASTER_COLUMNS if c not in mas_df.columns]
    add_check("required_columns_present", len(missing_cols) == 0, f"missing={missing_cols}")

    # 5. Label validity (0 or 1)
    valid_labels = set(mas_df["label"].dropna().unique()).issubset({0, 1})
    add_check("label_validity", valid_labels, f"labels={sorted(mas_df['label'].dropna().unique().tolist())}")

    # 6. Failed parser invariant: !manifest_parse_ok => num_permissions is NaN (not artificial 0)
    if "num_permissions" in mas_df.columns and "manifest_parse_ok" in mas_df.columns:
        failed_man = mas_df[mas_df["manifest_parse_ok"] == False]  # noqa: E712
        man_nan_ok = failed_man["num_permissions"].isna().all() if len(failed_man) > 0 else True
        add_check(
            "manifest_failure_produces_nan",
            bool(man_nan_ok),
            f"failed_manifest_rows={len(failed_man)}",
        )

    if "num_classes" in mas_df.columns and "dex_parse_ok" in mas_df.columns:
        failed_dex = mas_df[mas_df["dex_parse_ok"] == False]  # noqa: E712
        dex_nan_ok = failed_dex["num_classes"].isna().all() if len(failed_dex) > 0 else True
        add_check(
            "dex_failure_produces_nan",
            bool(dex_nan_ok),
            f"failed_dex_rows={len(failed_dex)}",
        )

    if report_csv is not None:
        report_csv.parent.mkdir(parents=True, exist_ok=True)
        with open(report_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=["check_name", "status", "details"])
            writer.writeheader()
            writer.writerows(checks)

    all_passed = all(c["status"] == "PASS" for c in checks)
    return all_passed, checks


if __name__ == "__main__":
    inv = OUTPUTS_DIR / "inventory.csv"
    mas = OUTPUTS_DIR / "android_static_features.csv"
    raw = OUTPUTS_DIR / "android_static_raw_features.csv"
    rep = OUTPUTS_DIR / "validation_report.csv"
    ok, results = validate_outputs(inv, mas, raw, rep)
    for r in results:
        print(f"[{r['status']}] {r['check_name']}: {r['details']}")

