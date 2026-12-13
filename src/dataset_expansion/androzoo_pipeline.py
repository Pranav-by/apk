"""AndroZoo malicious APK collection pipeline (pilot and batched modes)."""

from __future__ import annotations

import argparse
import csv
import json
import os
import shutil
import signal
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from tqdm import tqdm

from .androzoo_client import AndroZooCandidate, AndroZooClient, load_candidates_csv
from .config import (
    ANDROZOO_DIR,
    ANDROZOO_MALICIOUS_DIR,
    ANDROZOO_METADATA_DIR,
    ANDROZOO_QUARANTINE_DIR,
    ANDROZOO_REPORTS_DIR,
    ANDROID_BUCKETS,
    METADATA_DIR,
    PipelineConfig,
    load_androzoo_api_key,
    redact_secret,
)
from .deduplicator import Deduplicator
from .manifest_parser import parse_apk_manifest
from .pipeline import CheckpointStore
from .security import check_disk_space, compute_sha256, validate_apk_archive

AZ_METADATA_FIELDS = [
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
    "vt_detection",
    "vt_scan_date",
    "dex_date",
    "markets",
    "download_date",
    "validation_status",
    "duplicate_status",
    "file_size_bytes",
]

AZ_QUARANTINE_FIELDS = [
    "timestamp_utc",
    "apk_filename",
    "sha256",
    "package_name",
    "version_name",
    "version_code",
    "minSdkVersion",
    "targetSdkVersion",
    "vt_detection",
    "dex_date",
    "quarantine_reason",
    "file_size_bytes",
]

AZ_DUPLICATE_FIELDS = [
    "timestamp_utc",
    "sha256",
    "package_name",
    "version_code",
    "duplicate_scope",
    "matched_location",
]

AZ_FAILED_FIELDS = [
    "timestamp_utc",
    "sha256",
    "reason",
]


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class AndroZooCsvStore:
    """Thread-safe CSV writer for AndroZoo metadata files."""

    def __init__(self, metadata_dir: Path = ANDROZOO_METADATA_DIR) -> None:
        self._dir = metadata_dir
        self._dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._schemas = {
            "androzoo_metadata.csv": AZ_METADATA_FIELDS,
            "androzoo_quarantined.csv": AZ_QUARANTINE_FIELDS,
            "androzoo_duplicates.csv": AZ_DUPLICATE_FIELDS,
            "androzoo_failed.csv": AZ_FAILED_FIELDS,
        }
        for fname, fields in self._schemas.items():
            path = self._dir / fname
            if not path.is_file() or path.stat().st_size == 0:
                with open(path, "w", newline="", encoding="utf-8") as handle:
                    csv.DictWriter(handle, fieldnames=fields).writeheader()

    def append_row(self, fname: str, row: Dict[str, object]) -> None:
        fields = self._schemas[fname]
        with self._lock:
            with open(self._dir / fname, "a", newline="", encoding="utf-8") as handle:
                csv.DictWriter(handle, fieldnames=fields, extrasaction="ignore").writerow(row)


def generate_androzoo_report(
    metadata_dir: Path = ANDROZOO_METADATA_DIR,
    reports_dir: Path = ANDROZOO_REPORTS_DIR,
) -> Dict[str, object]:
    """Write androzoo_report.txt summarizing accepted, quarantined, dup, and failed counts."""
    reports_dir.mkdir(parents=True, exist_ok=True)

    def _read(name: str) -> List[Dict[str, str]]:
        p = metadata_dir / name
        if not p.is_file():
            return []
        with open(p, "r", encoding="utf-8", newline="") as handle:
            return list(csv.DictReader(handle))

    acc = _read("androzoo_metadata.csv")
    quar = _read("androzoo_quarantined.csv")
    dups = _read("androzoo_duplicates.csv")
    fails = _read("androzoo_failed.csv")

    by_bucket = Counter(r.get("android_version_bucket", "") for r in acc)
    total_bytes = 0
    for r in acc + quar:
        try:
            total_bytes += int(r.get("file_size_bytes") or 0)
        except ValueError:
            pass

    summary = {
        "androzoo_accepted_malicious": len(acc),
        "androzoo_quarantined": len(quar),
        "androzoo_duplicates_skipped": len(dups),
        "androzoo_failed_downloads": len(fails),
        "androzoo_storage_mb": round(total_bytes / (1024 * 1024), 2),
        "by_bucket": {b: by_bucket.get(b, 0) for b in ANDROID_BUCKETS},
    }

    lines = [
        "ANDROZOO MALICIOUS APK COLLECTION REPORT",
        "=" * 46,
        f"Accepted Malicious APKs: {summary['androzoo_accepted_malicious']}",
        f"Quarantined APKs:        {summary['androzoo_quarantined']}",
        f"Duplicates skipped:      {summary['androzoo_duplicates_skipped']}",
        f"Failed downloads:        {summary['androzoo_failed_downloads']}",
        f"Storage consumed:        {summary['androzoo_storage_mb']} MB",
        "",
        "Per-Android-Version Breakdown:",
    ]
    for b in ANDROID_BUCKETS:
        lines.append(f"  - {b}: {by_bucket.get(b, 0)}")

    (reports_dir / "androzoo_report.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return summary


class AndroZooPipeline:
    """Downloads, validates, deduplicates, and organizes AndroZoo malicious APKs."""

    def __init__(self, config: Optional[PipelineConfig] = None) -> None:
        self.cfg = config or PipelineConfig()
        self.stop_event = threading.Event()
        self._api_key = load_androzoo_api_key()

        self.temp_dir = ANDROZOO_DIR / ".tmp_downloads"
        self.temp_dir.mkdir(parents=True, exist_ok=True)
        for bucket in ANDROID_BUCKETS:
            (ANDROZOO_MALICIOUS_DIR / bucket).mkdir(parents=True, exist_ok=True)
        ANDROZOO_QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)
        ANDROZOO_METADATA_DIR.mkdir(parents=True, exist_ok=True)
        ANDROZOO_REPORTS_DIR.mkdir(parents=True, exist_ok=True)

        self.csv_store = AndroZooCsvStore(ANDROZOO_METADATA_DIR)
        self.dedup = Deduplicator(METADATA_DIR)
        self.dedup.load()
        self.checkpoint = CheckpointStore(ANDROZOO_METADATA_DIR / "androzoo_checkpoint.json")
        self.client = AndroZooClient(self.cfg, api_key=self._api_key)

    def _count_accepted(self) -> int:
        p = ANDROZOO_METADATA_DIR / "androzoo_metadata.csv"
        if not p.is_file():
            return 0
        with open(p, "r", encoding="utf-8", newline="") as handle:
            return sum(1 for _ in csv.DictReader(handle))

    def _process_candidate(self, cand: AndroZooCandidate) -> str:
        if self.stop_event.is_set():
            return "stopped"
        if self.dedup.is_sha_known(cand.sha256) or self.checkpoint.is_attempted(cand.sha256):
            return "skipped_known"
        ok_space, free_gb = check_disk_space(ANDROZOO_DIR, self.cfg.min_free_disk_gb)
        if not ok_space:
            self.stop_event.set()
            return f"low_disk:{free_gb:.2f}GB"

        self.checkpoint.mark_attempted(cand.sha256)
        tmp_apk = self.temp_dir / f"az_{cand.sha256[:16]}.apk"
        try:
            self.client.download_apk(cand.sha256, tmp_apk)
        except Exception as exc:
            err = redact_secret(str(exc), self._api_key)
            self.csv_store.append_row(
                "androzoo_failed.csv",
                {"timestamp_utc": _utc_now_iso(), "sha256": cand.sha256, "reason": err},
            )
            tmp_apk.unlink(missing_ok=True)
            return "failed"

        try:
            actual_sha = compute_sha256(tmp_apk)
            file_size = tmp_apk.stat().st_size
            final_name = f"{actual_sha.upper()}.apk"

            ok_zip, zip_reason = validate_apk_archive(tmp_apk, self.cfg.max_uncompressed_bytes)
            if not ok_zip:
                dest_q = ANDROZOO_QUARANTINE_DIR / final_name
                shutil.move(str(tmp_apk), str(dest_q))
                self.csv_store.append_row(
                    "androzoo_quarantined.csv",
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "apk_filename": final_name,
                        "sha256": actual_sha,
                        "package_name": cand.pkg_name,
                        "version_name": "",
                        "version_code": cand.vercode,
                        "minSdkVersion": "",
                        "targetSdkVersion": "",
                        "vt_detection": cand.vt_detection,
                        "dex_date": cand.dex_date,
                        "quarantine_reason": f"invalid_apk_archive:{zip_reason}",
                        "file_size_bytes": file_size,
                    },
                )
                return "quarantined"

            manifest = parse_apk_manifest(tmp_apk)
            dup_res = self.dedup.check_and_register(
                sha256=actual_sha,
                location_label=final_name,
                package_name=manifest.package_name or cand.pkg_name,
                version_code=manifest.version_code or cand.vercode,
            )
            if dup_res.is_duplicate:
                tmp_apk.unlink(missing_ok=True)
                self.csv_store.append_row(
                    "androzoo_duplicates.csv",
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "sha256": actual_sha,
                        "package_name": manifest.package_name or cand.pkg_name,
                        "version_code": manifest.version_code or cand.vercode,
                        "duplicate_scope": dup_res.duplicate_scope,
                        "matched_location": dup_res.matched_location,
                    },
                )
                return "duplicate"

            if not manifest.is_supported_target_sdk:
                dest_q = ANDROZOO_QUARANTINE_DIR / final_name
                shutil.move(str(tmp_apk), str(dest_q))
                self.csv_store.append_row(
                    "androzoo_quarantined.csv",
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "apk_filename": final_name,
                        "sha256": actual_sha,
                        "package_name": manifest.package_name,
                        "version_name": manifest.version_name,
                        "version_code": manifest.version_code,
                        "minSdkVersion": manifest.min_sdk_version if manifest.min_sdk_version is not None else "",
                        "targetSdkVersion": manifest.target_sdk_version if manifest.target_sdk_version is not None else "",
                        "vt_detection": cand.vt_detection,
                        "dex_date": cand.dex_date,
                        "quarantine_reason": manifest.quarantine_reason,
                        "file_size_bytes": file_size,
                    },
                )
                return "quarantined"

            dest_apk = ANDROZOO_MALICIOUS_DIR / manifest.android_bucket / final_name
            shutil.move(str(tmp_apk), str(dest_apk))
            dup_status = "same_pkg_ver_seen" if dup_res.same_package_version_seen else "unique"
            self.csv_store.append_row(
                "androzoo_metadata.csv",
                {
                    "apk_filename": final_name,
                    "sha256": actual_sha,
                    "package_name": manifest.package_name,
                    "version_name": manifest.version_name,
                    "version_code": manifest.version_code,
                    "minSdkVersion": manifest.min_sdk_version if manifest.min_sdk_version is not None else "",
                    "targetSdkVersion": manifest.target_sdk_version if manifest.target_sdk_version is not None else "",
                    "android_release_detail": manifest.android_release_detail,
                    "android_version_bucket": manifest.android_bucket,
                    "label": "Malicious",
                    "original_source": "AndroZoo",
                    "vt_detection": cand.vt_detection,
                    "vt_scan_date": cand.vt_scan_date,
                    "dex_date": cand.dex_date,
                    "markets": cand.markets,
                    "download_date": _utc_now_iso(),
                    "validation_status": "valid_apk_and_sha256_verified",
                    "duplicate_status": dup_status,
                    "file_size_bytes": file_size,
                },
            )
            return "accepted"
        finally:
            tmp_apk.unlink(missing_ok=True)

    def run_collection(
        self,
        target_accepted: int,
        batch_size: int = 100,
        candidates_csv: Path = ANDROZOO_METADATA_DIR / "androzoo_candidates.csv",
    ) -> Dict[str, object]:
        """Collect up to target_accepted malicious APKs from candidates_csv in batches."""
        if not candidates_csv.is_file():
            raise FileNotFoundError(f"Candidates CSV not found: {candidates_csv}")
        all_cands = load_candidates_csv(candidates_csv)
        cursor = 0
        batch_num = 0
        accepted = self._count_accepted()

        while accepted < target_accepted and cursor < len(all_cands) and not self.stop_event.is_set():
            remaining = target_accepted - accepted
            take = min(batch_size, remaining)
            batch: List[AndroZooCandidate] = []
            while len(batch) < take and cursor < len(all_cands):
                c = all_cands[cursor]
                cursor += 1
                if not self.dedup.is_sha_known(c.sha256) and not self.checkpoint.is_attempted(c.sha256):
                    batch.append(c)
            if not batch:
                break

            batch_num += 1
            with ThreadPoolExecutor(max_workers=self.cfg.max_workers) as pool:
                futs = [pool.submit(self._process_candidate, c) for c in batch]
                for fut in tqdm(as_completed(futs), total=len(futs), desc=f"AZ-Batch-{batch_num}"):
                    _ = fut.result()
            self.checkpoint.save()
            summary = generate_androzoo_report(ANDROZOO_METADATA_DIR, ANDROZOO_REPORTS_DIR)
            accepted = self._count_accepted()
            print(
                f"[AZ Batch {batch_num}] Accepted: {accepted}/{target_accepted} | "
                f"Quarantined: {summary['androzoo_quarantined']} | "
                f"Dups: {summary['androzoo_duplicates_skipped']} | "
                f"Failed: {summary['androzoo_failed_downloads']} | "
                f"Buckets: {summary['by_bucket']}",
                flush=True,
            )

        return generate_androzoo_report(ANDROZOO_METADATA_DIR, ANDROZOO_REPORTS_DIR)


def main() -> None:
    parser = argparse.ArgumentParser(description="AndroZoo Malicious APK Collection Pipeline")
    parser.add_argument(
        "--mode",
        choices=["build-index", "pilot", "collect", "report-only"],
        required=True,
    )
    parser.add_argument("--target", type=int, default=30)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--per-year-cap", type=int, default=3000)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    if args.mode == "report-only":
        print(json.dumps(generate_androzoo_report(), indent=2))
        return

    cfg = PipelineConfig(max_workers=args.workers)
    pipe = AndroZooPipeline(cfg)

    def _handle_sig(_signum, _frame):
        pipe.stop_event.set()
        pipe.checkpoint.save()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    if args.mode == "build-index":
        out_csv, counts = pipe.client.build_filtered_candidate_csv(
            dedup=pipe.dedup,
            per_year_cap=args.per_year_cap,
        )
        print(json.dumps({"candidates_csv": str(out_csv), "year_counts": counts}, indent=2))
        return

    summary = pipe.run_collection(target_accepted=args.target, batch_size=args.batch_size)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

