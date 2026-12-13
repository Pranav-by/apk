"""Task 4B: APK inventory, streaming SHA-256 hashing, and duplicate audit."""

from __future__ import annotations

import csv
import hashlib
import os
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from src.config import BENIGN_DIR, HASH_CHUNK_SIZE, MALWARE_DIR, OUTPUTS_DIR, PROJECT_ROOT


def compute_streaming_sha256(file_path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute SHA-256 hex digest using streaming file reads."""
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def make_sample_id(relative_apk_path: str) -> str:
    """Deterministic record ID derived from normalized relative path (order-independent)."""
    norm = relative_apk_path.replace("\\", "/")
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()[:16]


def infer_android_version(apk_path: Path, class_root: Path) -> str:
    """Determine Android version from the first subfolder under class_root."""
    try:
        rel = apk_path.relative_to(class_root)
        if len(rel.parts) >= 2:
            return rel.parts[0]
    except ValueError:
        pass
    return "unknown"


def discover_apks(
    project_root: Path = PROJECT_ROOT,
    benign_dir: Path = BENIGN_DIR,
    malware_dir: Path = MALWARE_DIR,
) -> list[dict[str, Any]]:
    """Recursively discover APKs in benign and malware directories."""
    records: list[dict[str, Any]] = []
    sources = [(benign_dir, 0), (malware_dir, 1)]

    for class_dir, label in sources:
        if not class_dir.exists() or not class_dir.is_dir():
            continue
        apk_paths = sorted(
            p for p in class_dir.rglob("*") if p.is_file() and p.suffix.lower() == ".apk"
        )
        for apk_path in apk_paths:
            try:
                rel_path = os.path.relpath(apk_path, project_root).replace("\\", "/")
            except ValueError:
                rel_path = str(apk_path).replace("\\", "/")

            sample_id = make_sample_id(rel_path)
            android_version = infer_android_version(apk_path, class_dir)

            try:
                size_bytes = apk_path.stat().st_size
                sha256 = compute_streaming_sha256(apk_path)
                dup_group = sha256[:16]
                read_ok = True
                error = ""
            except OSError as exc:
                size_bytes = -1
                sha256 = ""
                dup_group = ""
                read_ok = False
                error = f"{type(exc).__name__}: {exc}"

            records.append({
                "sample_id": sample_id,
                "duplicate_group": dup_group,
                "sha256": sha256,
                "apk_filename": apk_path.name,
                "relative_apk_path": rel_path,
                "apk_size_bytes": size_bytes,
                "label": label,
                "android_version": android_version,
                "read_ok": read_ok,
                "error": error,
            })

    # Sort deterministically by relative_apk_path
    records.sort(key=lambda r: r["relative_apk_path"])
    return records


def audit_duplicates(records: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Detect intra-class duplicates, cross-class conflicts, and sample_id collisions."""
    by_sha: dict[str, list[dict[str, Any]]] = defaultdict(list)
    by_sample_id: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for rec in records:
        by_sample_id[rec["sample_id"]].append(rec)
        if rec["sha256"]:
            by_sha[rec["sha256"]].append(rec)

    sample_id_collisions = [
        sid for sid, grp in by_sample_id.items() if len(grp) > 1
    ]

    dup_rows: list[dict[str, Any]] = []
    counts = Counter()

    for sha, grp in sorted(by_sha.items()):
        if len(grp) < 2:
            continue
        labels = {r["label"] for r in grp}
        if labels == {0}:
            dup_type = "intra_benign"
        elif labels == {1}:
            dup_type = "intra_malware"
        else:
            dup_type = "cross_class_conflict"
        counts[dup_type] += 1

        for r in grp:
            dup_rows.append({
                "duplicate_group": r["duplicate_group"],
                "duplicate_type": dup_type,
                "group_size": len(grp),
                "sha256": sha,
                "sample_id": r["sample_id"],
                "label": r["label"],
                "android_version": r["android_version"],
                "relative_apk_path": r["relative_apk_path"],
                "apk_size_bytes": r["apk_size_bytes"],
            })

    summary = {
        "total_records": len(records),
        "benign_count": sum(1 for r in records if r["label"] == 0),
        "malware_count": sum(1 for r in records if r["label"] == 1),
        "unreadable_count": sum(1 for r in records if not r["read_ok"]),
        "empty_count": sum(1 for r in records if r["apk_size_bytes"] == 0),
        "unique_sha256_count": len(by_sha),
        "intra_benign_groups": counts["intra_benign"],
        "intra_malware_groups": counts["intra_malware"],
        "cross_class_conflict_groups": counts["cross_class_conflict"],
        "sample_id_collisions": len(sample_id_collisions),
    }
    return dup_rows, summary


def run_inventory(
    project_root: Path = PROJECT_ROOT,
    benign_dir: Path = BENIGN_DIR,
    malware_dir: Path = MALWARE_DIR,
    outputs_dir: Path = OUTPUTS_DIR,
) -> dict[str, Any]:
    """Run full inventory + duplicate audit and write CSV/TXT outputs."""
    outputs_dir.mkdir(parents=True, exist_ok=True)
    records = discover_apks(project_root, benign_dir, malware_dir)
    dup_rows, summary = audit_duplicates(records)

    inv_path = outputs_dir / "inventory.csv"
    inv_fields = [
        "sample_id",
        "duplicate_group",
        "sha256",
        "apk_filename",
        "relative_apk_path",
        "apk_size_bytes",
        "label",
        "android_version",
        "read_ok",
        "error",
    ]
    with open(inv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=inv_fields)
        writer.writeheader()
        writer.writerows(records)

    dup_path = outputs_dir / "duplicate_audit.csv"
    dup_fields = [
        "duplicate_group",
        "duplicate_type",
        "group_size",
        "sha256",
        "sample_id",
        "label",
        "android_version",
        "relative_apk_path",
        "apk_size_bytes",
    ]
    with open(dup_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=dup_fields)
        writer.writeheader()
        writer.writerows(dup_rows)

    by_ver_label = Counter((r["label"], r["android_version"]) for r in records)
    report_lines = [
        "APK Inventory & Duplicate Audit Report",
        "=" * 42,
        f"Total APKs discovered:        {summary['total_records']}",
        f"Benign (label=0):             {summary['benign_count']}",
        f"Malware (label=1):            {summary['malware_count']}",
        f"Unique SHA-256 hashes:        {summary['unique_sha256_count']}",
        f"Unreadable APKs:              {summary['unreadable_count']}",
        f"Empty (0-byte) APKs:          {summary['empty_count']}",
        f"Intra-benign duplicate grps:  {summary['intra_benign_groups']}",
        f"Intra-malware duplicate grps: {summary['intra_malware_groups']}",
        f"Cross-class conflict grps:    {summary['cross_class_conflict_groups']}",
        f"Sample ID collisions:         {summary['sample_id_collisions']}",
        "",
        "Breakdown by (label, android_version):",
    ]
    for (lbl, ver), cnt in sorted(by_ver_label.items()):
        cls_name = "benign" if lbl == 0 else "malware"
        report_lines.append(f"  {cls_name:7s} | {ver:10s} | {cnt}")

    report_path = outputs_dir / "inventory_report.txt"
    report_path.write_text("\n".join(report_lines) + "\n", encoding="utf-8")

    return summary


if __name__ == "__main__":
    res = run_inventory()
    for k, v in res.items():
        print(f"{k}: {v}")

