"""Task 4E: 30-APK small-sample static feature extraction pilot and validation."""

from __future__ import annotations

import csv
import json
import resource
import time
from collections import Counter
from pathlib import Path
from typing import Any

import pandas as pd

from src.aggregator import run_batch_extraction
from src.config import OUTPUTS_DIR, PROJECT_ROOT
from src.ml_builder import build_ml_base_features
from src.validator import validate_outputs


def select_pilot_apks(inventory_csv: Path) -> list[dict[str, Any]]:
    """Select 30 diverse APKs (15 benign, 15 malware) across Android versions and sizes."""
    with open(inventory_csv, newline="", encoding="utf-8") as f:
        rows = list(csv.DictReader(f))

    for r in rows:
        r["apk_size_bytes"] = int(r["apk_size_bytes"])
        r["label"] = int(r["label"])

    selected: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    def add_rec(rec: dict[str, Any], reason: str) -> None:
        if rec["sample_id"] not in seen_ids:
            seen_ids.add(rec["sample_id"])
            rec_copy = dict(rec)
            rec_copy["selection_reason"] = reason
            selected.append(rec_copy)

    for label_val, cls_name in [(0, "benign"), (1, "malware")]:
        cls_rows = [r for r in rows if r["label"] == label_val]
        versions = sorted({r["android_version"] for r in cls_rows})

        # 1) One smallest and one largest overall per class
        by_size = sorted(cls_rows, key=lambda r: r["apk_size_bytes"])
        add_rec(by_size[0], f"{cls_name}_smallest")
        add_rec(by_size[-1], f"{cls_name}_largest")
        add_rec(by_size[len(by_size) // 2], f"{cls_name}_median_size")

        # 2) Cover all 6 Android versions (2 per version where possible, up to 15 total per class)
        for ver in versions:
            ver_rows = sorted(
                [r for r in cls_rows if r["android_version"] == ver],
                key=lambda r: r["apk_size_bytes"],
            )
            for idx, tag in [(0, "small"), (len(ver_rows) - 1, "large")]:
                if len([s for s in selected if s["label"] == label_val]) >= 15:
                    break
                if ver_rows:
                    add_rec(ver_rows[idx], f"{cls_name}_{ver}_{tag}")

        # 3) Top up to 15 if needed with evenly spaced sizes
        step = max(1, len(by_size) // 10)
        for r in by_size[::step]:
            if len([s for s in selected if s["label"] == label_val]) >= 15:
                break
            add_rec(r, f"{cls_name}_spaced_sample")

    return selected


def run_pilot() -> dict[str, Any]:
    pilot_dir = OUTPUTS_DIR / "pilot"
    pilot_dir.mkdir(parents=True, exist_ok=True)
    inv_csv = OUTPUTS_DIR / "inventory.csv"

    selected = select_pilot_apks(inv_csv)
    assert len(selected) == 30, f"Expected 30 pilot APKs, got {len(selected)}"

    pilot_manifest = pilot_dir / "pilot_manifest.csv"
    manifest_fields = list(selected[0].keys())
    with open(pilot_manifest, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=manifest_fields)
        w.writeheader()
        w.writerows(selected)

    t0 = time.perf_counter()
    counts = run_batch_extraction(
        selected,
        project_root=PROJECT_ROOT,
        outputs_dir=pilot_dir,
        timeout_sec=120,
    )
    elapsed_s = round(time.perf_counter() - t0, 3)

    master_csv = pilot_dir / "android_static_features.csv"
    raw_csv = pilot_dir / "android_static_raw_features.csv"
    err_csv = pilot_dir / "extraction_errors.csv"
    val_csv = pilot_dir / "validation_report.csv"
    ml_csv = pilot_dir / "android_static_ml_features.csv"

    val_ok, val_checks = validate_outputs(pilot_manifest, master_csv, raw_csv, val_csv)
    ml_df = build_ml_base_features(master_csv, ml_csv)

    mas_df = pd.read_csv(master_csv)
    raw_df = pd.read_csv(raw_csv)
    err_df = pd.read_csv(err_csv)

    # Check JSON serialization in raw_df
    json_cols = [c for c in raw_df.columns if c.startswith("raw_") or c == "native_abis"]
    json_cols = [c for c in json_cols if c not in ("raw_cert_sha256", "raw_cert_issuer", "raw_cert_subject")]
    json_errors = 0
    for c in json_cols:
        for val in raw_df[c].dropna():
            try:
                json.loads(str(val))
            except Exception:
                json_errors += 1

    # Per-extractor stats
    mod_flags = ["manifest_parse_ok", "dex_parse_ok", "cert_parse_ok", "media_parse_ok", "native_parse_ok"]
    mod_stats = {f: int(mas_df[f].sum()) for f in mod_flags if f in mas_df.columns}

    # Peak RSS of self + children (Linux ru_maxrss is in KiB)
    max_rss_self_mb = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 2)
    max_rss_child_mb = round(resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024, 2)

    status_lines = [
        "Task 4E: 30-APK Pilot Extraction Status Report",
        "=" * 50,
        f"Total selected:          {len(selected)} (benign={sum(1 for r in selected if r['label']==0)}, malware={sum(1 for r in selected if r['label']==1)})",
        f"Batch counts:            {counts}",
        f"Wall-clock runtime (s):  {elapsed_s}",
        f"Max RSS self / child MB: {max_rss_self_mb} / {max_rss_child_mb}",
        f"Master rows x cols:      {mas_df.shape}",
        f"Raw rows x cols:         {raw_df.shape}",
        f"ML rows x cols:          {ml_df.shape}",
        f"Error log rows:          {len(err_df)}",
        f"Raw JSON parse errors:   {json_errors}",
        f"Validator passed:        {val_ok}",
        "",
        "Module success counts (out of 30):",
    ]
    for k, v in mod_stats.items():
        status_lines.append(f"  {k}: {v}/30")

    status_lines.append("")
    status_lines.append("Android version breakdown in pilot:")
    for (lbl, ver), cnt in sorted(Counter((r["label"], r["android_version"]) for r in selected).items()):
        status_lines.append(f"  label={lbl} | {ver:10s} | {cnt}")

    (pilot_dir / "pilot_status_report.txt").write_text("\n".join(status_lines) + "\n", encoding="utf-8")
    print("\n".join(status_lines))
    return {
        "counts": counts,
        "elapsed_s": elapsed_s,
        "val_ok": val_ok,
        "mod_stats": mod_stats,
        "json_errors": json_errors,
        "max_rss_child_mb": max_rss_child_mb,
    }


if __name__ == "__main__":
    run_pilot()

