"""CSV metadata writers and dataset summary report generators."""

from __future__ import annotations

import csv
import threading
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List

from .config import ANDROID_BUCKETS, METADATA_DIR, REPORTS_DIR

APK_METADATA_FIELDS = [
    "apk_filename",
    "sha256",
    "package_name",
    "version_name",
    "version_code",
    "minSdkVersion",
    "targetSdkVersion",
    "android_release_detail",
    "android_version_bucket",
    "label",
    "original_source",
    "source_identifier",
    "malware_tags",
    "malware_signature",
    "submission_date",
    "download_date",
    "validation_status",
    "duplicate_status",
    "file_size_bytes",
]

DOWNLOAD_LOG_FIELDS = [
    "timestamp_utc",
    "source",
    "candidate_id",
    "sha256",
    "outcome",
    "detail",
]

DUPLICATE_REPORT_FIELDS = [
    "timestamp_utc",
    "source",
    "candidate_id",
    "sha256",
    "package_name",
    "version_code",
    "duplicate_scope",
    "matched_location",
]

FAILED_DOWNLOAD_FIELDS = [
    "timestamp_utc",
    "source",
    "candidate_id",
    "sha256",
    "reason",
]

UNCLASSIFIED_FIELDS = [
    "timestamp_utc",
    "apk_filename",
    "sha256",
    "package_name",
    "version_name",
    "version_code",
    "minSdkVersion",
    "targetSdkVersion",
    "source",
    "source_identifier",
    "candidate_label",
    "quarantine_reason",
    "file_size_bytes",
]


class CsvStore:
    """Thread-safe append-only CSV manager for pipeline metadata."""

    def __init__(self, metadata_dir: Path = METADATA_DIR) -> None:
        self._dir = metadata_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._schemas: Dict[str, List[str]] = {
            "apk_metadata.csv": APK_METADATA_FIELDS,
            "download_log.csv": DOWNLOAD_LOG_FIELDS,
            "duplicate_report.csv": DUPLICATE_REPORT_FIELDS,
            "failed_downloads.csv": FAILED_DOWNLOAD_FIELDS,
            "unclassified_samples.csv": UNCLASSIFIED_FIELDS,
        }
        self._ensure_headers()

    def _ensure_headers(self) -> None:
        for filename, fields in self._schemas.items():
            path = self._dir / filename
            if not path.is_file() or path.stat().st_size == 0:
                with open(path, "w", newline="", encoding="utf-8") as handle:
                    writer = csv.DictWriter(handle, fieldnames=fields)
                    writer.writeheader()

    def append_row(self, filename: str, row: Dict[str, object]) -> None:
        fields = self._schemas[filename]
        path = self._dir / filename
        with self._lock:
            with open(path, "a", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore")
                writer.writerow(row)


def _read_csv_rows(path: Path) -> List[Dict[str, str]]:
    if not path.is_file():
        return []
    with open(path, "r", encoding="utf-8", newline="") as handle:
        return list(csv.DictReader(handle))


def generate_reports(
    metadata_dir: Path = METADATA_DIR,
    reports_dir: Path = REPORTS_DIR,
    target_per_cell: int = 1000,
) -> Dict[str, object]:
    """Generate summary CSVs and human-readable dataset_report.txt."""
    reports_dir.mkdir(parents=True, exist_ok=True)

    existing_rows = _read_csv_rows(metadata_dir / "existing_dataset_hashes.csv")
    expanded_rows = _read_csv_rows(metadata_dir / "apk_metadata.csv")
    unclassified_rows = _read_csv_rows(metadata_dir / "unclassified_samples.csv")
    dup_rows = _read_csv_rows(metadata_dir / "duplicate_report.csv")
    failed_rows = _read_csv_rows(metadata_dir / "failed_downloads.csv")

    existing_counts: Counter[tuple[str, str]] = Counter()
    for r in existing_rows:
        folder = r.get("folder", "")
        bucket = (
            "Android_12"
            if folder in ("Android12", "Android12L")
            else folder.replace("Android", "Android_")
        )
        existing_counts[(r.get("class", ""), bucket)] += 1

    expanded_counts: Counter[tuple[str, str]] = Counter()
    source_counts: Counter[str] = Counter()
    expanded_bytes = 0
    for r in expanded_rows:
        expanded_counts[(r.get("label", ""), r.get("android_version_bucket", ""))] += 1
        source_counts[r.get("original_source", "")] += 1
        try:
            expanded_bytes += int(r.get("file_size_bytes") or 0)
        except ValueError:
            pass

    for r in unclassified_rows:
        try:
            expanded_bytes += int(r.get("file_size_bytes") or 0)
        except ValueError:
            pass

    # 1. android_version_distribution.csv
    av_path = reports_dir / "android_version_distribution.csv"
    with open(av_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "android_version_bucket",
                "existing_benign",
                "expanded_benign",
                "total_benign",
                "benign_shortage",
                "existing_malicious",
                "expanded_malicious",
                "total_malicious",
                "malicious_shortage",
            ],
        )
        writer.writeheader()
        for bucket in ANDROID_BUCKETS:
            eb = existing_counts[("Benign", bucket)]
            xb = expanded_counts[("Benign", bucket)]
            em = existing_counts[("Malicious", bucket)]
            xm = expanded_counts[("Malicious", bucket)]
            writer.writerow(
                {
                    "android_version_bucket": bucket,
                    "existing_benign": eb,
                    "expanded_benign": xb,
                    "total_benign": eb + xb,
                    "benign_shortage": max(0, target_per_cell - (eb + xb)),
                    "existing_malicious": em,
                    "expanded_malicious": xm,
                    "total_malicious": em + xm,
                    "malicious_shortage": max(0, target_per_cell - (em + xm)),
                }
            )

    # 2. class_distribution.csv
    total_eb = sum(existing_counts[("Benign", b)] for b in ANDROID_BUCKETS)
    total_em = sum(existing_counts[("Malicious", b)] for b in ANDROID_BUCKETS)
    total_xb = sum(expanded_counts[("Benign", b)] for b in ANDROID_BUCKETS)
    total_xm = sum(expanded_counts[("Malicious", b)] for b in ANDROID_BUCKETS)

    cd_path = reports_dir / "class_distribution.csv"
    with open(cd_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["label", "existing_count", "expanded_count", "combined_count"],
        )
        writer.writeheader()
        writer.writerow(
            {
                "label": "Benign",
                "existing_count": total_eb,
                "expanded_count": total_xb,
                "combined_count": total_eb + total_xb,
            }
        )
        writer.writerow(
            {
                "label": "Malicious",
                "existing_count": total_em,
                "expanded_count": total_xm,
                "combined_count": total_em + total_xm,
            }
        )
        writer.writerow(
            {
                "label": "Quarantine/Unclassified",
                "existing_count": 0,
                "expanded_count": len(unclassified_rows),
                "combined_count": len(unclassified_rows),
            }
        )

    # 3. dataset_summary.csv
    summary = {
        "existing_total": len(existing_rows),
        "expanded_accepted_total": len(expanded_rows),
        "expanded_benign": total_xb,
        "expanded_malicious": total_xm,
        "quarantined_unclassified": len(unclassified_rows),
        "duplicates_skipped": len(dup_rows),
        "failed_downloads": len(failed_rows),
        "expanded_storage_mb": round(expanded_bytes / (1024 * 1024), 2),
    }
    ds_path = reports_dir / "dataset_summary.csv"
    with open(ds_path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["metric", "value"])
        writer.writeheader()
        for k, v in summary.items():
            writer.writerow({"metric": k, "value": v})

    # 4. dataset_report.txt
    lines = [
        "ANDROID MALWARE DATASET EXPANSION REPORT",
        "=" * 48,
        f"Existing dataset (untouched b/ + m/): {summary['existing_total']} APKs",
        f"Expanded accepted APKs:             {summary['expanded_accepted_total']} APKs",
        f"  - Benign (F-Droid):               {total_xb}",
        f"  - Malicious (MalwareBazaar):      {total_xm}",
        f"Quarantined / Unclassified:         {summary['quarantined_unclassified']}",
        f"Duplicates skipped:                 {summary['duplicates_skipped']}",
        f"Failed downloads:                   {summary['failed_downloads']}",
        f"Expanded storage consumed:          {summary['expanded_storage_mb']} MB",
        "",
        "Per-Android-Version Breakdown (Existing + Expanded):",
        "Bucket       | Ex.B | New.B | Tot.B | Short.B | Ex.M | New.M | Tot.M | Short.M",
        "-" * 78,
    ]
    for bucket in ANDROID_BUCKETS:
        eb = existing_counts[("Benign", bucket)]
        xb = expanded_counts[("Benign", bucket)]
        em = existing_counts[("Malicious", bucket)]
        xm = expanded_counts[("Malicious", bucket)]
        sb = max(0, target_per_cell - (eb + xb))
        sm = max(0, target_per_cell - (em + xm))
        lines.append(
            f"{bucket:12s} | {eb:4d} | {xb:5d} | {eb+xb:5d} | {sb:7d} | {em:4d} | {xm:5d} | {em+xm:5d} | {sm:7d}"
        )

    lines.extend(["", "Source Breakdown (Expanded Accepted):"])
    for src, cnt in sorted(source_counts.items()):
        lines.append(f"  - {src}: {cnt}")

    (reports_dir / "dataset_report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary

