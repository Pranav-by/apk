"""Orchestrator for Android malware dataset expansion (pilot and bulk modes)."""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import signal
import threading
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

from tqdm import tqdm

from .config import (
    ANDROID_BUCKETS,
    BENIGN_DIR,
    EXPANDED_DIR,
    MALICIOUS_DIR,
    METADATA_DIR,
    QUARANTINE_DIR,
    REPORTS_DIR,
    PipelineConfig,
    load_malwarebazaar_auth_key,
    redact_secret,
)
from .deduplicator import Deduplicator
from .fdroid_client import FDroidCandidate, FDroidClient
from .malwarebazaar_client import MalwareBazaarCandidate, MalwareBazaarClient
from .manifest_parser import parse_apk_manifest
from .reporting import CsvStore, generate_reports
from .security import check_disk_space, compute_sha256, sanitize_filename, validate_apk_archive


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class CheckpointStore:
    """Thread-safe JSON checkpoint of attempted candidate SHA256 hashes."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._attempted: Set[str] = set()
        self._load()

    def _load(self) -> None:
        if not self._path.is_file():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            self._attempted = {str(x).lower() for x in data.get("attempted_sha256", [])}
        except Exception:
            self._attempted = set()

    def is_attempted(self, sha256: str) -> bool:
        with self._lock:
            return sha256.lower() in self._attempted

    def mark_attempted(self, sha256: str) -> None:
        with self._lock:
            self._attempted.add(sha256.lower())

    def save(self) -> None:
        with self._lock:
            tmp = self._path.with_suffix(".json.tmp")
            tmp.write_text(
                json.dumps({"attempted_sha256": sorted(self._attempted)}, indent=2),
                encoding="utf-8",
            )
            os.replace(tmp, self._path)


class DatasetExpansionPipeline:
    """Coordinates F-Droid and MalwareBazaar collection, validation, and reporting."""

    def __init__(self, config: Optional[PipelineConfig] = None) -> None:
        self.cfg = config or PipelineConfig()
        self.stop_event = threading.Event()
        self._auth_key = load_malwarebazaar_auth_key()

        self.temp_dir = EXPANDED_DIR / ".tmp_downloads"
        self.temp_dir.mkdir(parents=True, exist_ok=True)
        for cls_dir in (BENIGN_DIR, MALICIOUS_DIR):
            for bucket in ANDROID_BUCKETS:
                (cls_dir / bucket).mkdir(parents=True, exist_ok=True)
        QUARANTINE_DIR.mkdir(parents=True, exist_ok=True)

        self.csv_store = CsvStore(METADATA_DIR)
        self.dedup = Deduplicator(METADATA_DIR)
        self.dedup.load()
        self.checkpoint = CheckpointStore(METADATA_DIR / "checkpoint.json")

        self.fdroid = FDroidClient(self.cfg, METADATA_DIR)
        self.mb = MalwareBazaarClient(self.cfg, auth_key=self._auth_key)

        self._log = self._setup_logger()

    def _setup_logger(self) -> logging.Logger:
        log = logging.getLogger("dataset_expansion")
        log.setLevel(logging.INFO)
        if not log.handlers:
            log_file = METADATA_DIR / "pipeline.log"
            fh = logging.FileHandler(log_file, encoding="utf-8")
            fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
            log.addHandler(fh)
        return log

    def compute_shortages(self) -> Dict[Tuple[str, str], int]:
        """Compute remaining shortage per (label, android_bucket) using existing + expanded counts."""
        import csv as _csv

        counts: Counter[Tuple[str, str]] = Counter()
        existing_csv = METADATA_DIR / "existing_dataset_hashes.csv"
        if existing_csv.is_file():
            with open(existing_csv, "r", encoding="utf-8", newline="") as handle:
                for row in _csv.DictReader(handle):
                    folder = row.get("folder", "")
                    bucket = (
                        "Android_12"
                        if folder in ("Android12", "Android12L")
                        else folder.replace("Android", "Android_")
                    )
                    counts[(row.get("class", ""), bucket)] += 1

        meta_csv = METADATA_DIR / "apk_metadata.csv"
        if meta_csv.is_file():
            with open(meta_csv, "r", encoding="utf-8", newline="") as handle:
                for row in _csv.DictReader(handle):
                    counts[(row.get("label", ""), row.get("android_version_bucket", ""))] += 1

        shortages: Dict[Tuple[str, str], int] = {}
        for label in ("Benign", "Malicious"):
            for bucket in ANDROID_BUCKETS:
                shortages[(label, bucket)] = max(
                    0, self.cfg.target_per_bucket_class - counts[(label, bucket)]
                )
        return shortages

    def select_fdroid_candidates(
        self,
        all_candidates: List[FDroidCandidate],
        shortages: Dict[Tuple[str, str], int],
        limit: int,
    ) -> List[FDroidCandidate]:
        """Select F-Droid candidates prioritizing underrepresented Android buckets."""
        by_bucket: Dict[str, List[FDroidCandidate]] = {b: [] for b in ANDROID_BUCKETS}
        seen_pkg_in_batch: Set[str] = set()

        for cand in all_candidates:
            if self.dedup.is_sha_known(cand.expected_sha256):
                continue
            if self.checkpoint.is_attempted(cand.expected_sha256):
                continue
            # Prefer distinct packages in a batch for diversity
            if cand.package_name in seen_pkg_in_batch:
                continue
            if cand.predicted_bucket in by_bucket:
                by_bucket[cand.predicted_bucket].append(cand)
                seen_pkg_in_batch.add(cand.package_name)

        # Order buckets by descending shortage
        ordered_buckets = sorted(
            ANDROID_BUCKETS,
            key=lambda b: shortages.get(("Benign", b), 0),
            reverse=True,
        )

        selected: List[FDroidCandidate] = []
        # Round-robin across buckets weighted by shortage so all target versions are represented
        idx = {b: 0 for b in ordered_buckets}
        while len(selected) < limit:
            progressed = False
            for b in ordered_buckets:
                if len(selected) >= limit:
                    break
                if idx[b] < len(by_bucket[b]):
                    selected.append(by_bucket[b][idx[b]])
                    idx[b] += 1
                    progressed = True
            if not progressed:
                break
        return selected

    def _process_fdroid_candidate(self, cand: FDroidCandidate) -> str:
        if self.stop_event.is_set():
            return "stopped"
        ok_space, free_gb = check_disk_space(EXPANDED_DIR, self.cfg.min_free_disk_gb)
        if not ok_space:
            self.stop_event.set()
            return f"low_disk:{free_gb:.2f}GB"

        self.checkpoint.mark_attempted(cand.expected_sha256)
        tmp_apk = self.temp_dir / f"fdroid_{cand.expected_sha256[:16]}.apk"
        try:
            self.fdroid.download_apk(cand, tmp_apk)
        except Exception as exc:
            err = redact_secret(str(exc), self._auth_key)
            self.csv_store.append_row(
                "failed_downloads.csv",
                {
                    "timestamp_utc": _utc_now_iso(),
                    "source": "F-Droid",
                    "candidate_id": f"{cand.package_name}:{cand.version_code}",
                    "sha256": cand.expected_sha256,
                    "reason": err,
                },
            )
            self.csv_store.append_row(
                "download_log.csv",
                {
                    "timestamp_utc": _utc_now_iso(),
                    "source": "F-Droid",
                    "candidate_id": f"{cand.package_name}:{cand.version_code}",
                    "sha256": cand.expected_sha256,
                    "outcome": "failed",
                    "detail": err,
                },
            )
            tmp_apk.unlink(missing_ok=True)
            return "failed"

        return self._finalize_apk(
            tmp_apk=tmp_apk,
            expected_sha=cand.expected_sha256,
            candidate_label="Benign",
            source="F-Droid",
            source_identifier=cand.download_url,
            malware_tags="",
            malware_signature="",
            submission_date="",
            candidate_id=f"{cand.package_name}:{cand.version_code}",
        )

    def _process_mb_candidate(self, cand: MalwareBazaarCandidate) -> str:
        if self.stop_event.is_set():
            return "stopped"
        if self.dedup.is_sha_known(cand.sha256_hash) or self.checkpoint.is_attempted(cand.sha256_hash):
            return "skipped_known"
        ok_space, free_gb = check_disk_space(EXPANDED_DIR, self.cfg.min_free_disk_gb)
        if not ok_space:
            self.stop_event.set()
            return f"low_disk:{free_gb:.2f}GB"

        self.checkpoint.mark_attempted(cand.sha256_hash)
        tmp_apk = self.temp_dir / f"mb_{cand.sha256_hash[:16]}.apk"
        try:
            self.mb.download_sample(cand.sha256_hash, tmp_apk, self.temp_dir)
        except Exception as exc:
            err = redact_secret(str(exc), self._auth_key)
            self.csv_store.append_row(
                "failed_downloads.csv",
                {
                    "timestamp_utc": _utc_now_iso(),
                    "source": "MalwareBazaar",
                    "candidate_id": cand.file_name,
                    "sha256": cand.sha256_hash,
                    "reason": err,
                },
            )
            self.csv_store.append_row(
                "download_log.csv",
                {
                    "timestamp_utc": _utc_now_iso(),
                    "source": "MalwareBazaar",
                    "candidate_id": cand.file_name,
                    "sha256": cand.sha256_hash,
                    "outcome": "failed",
                    "detail": err,
                },
            )
            tmp_apk.unlink(missing_ok=True)
            return "failed"

        return self._finalize_apk(
            tmp_apk=tmp_apk,
            expected_sha=cand.sha256_hash,
            candidate_label="Malicious",
            source="MalwareBazaar",
            source_identifier=f"sha256:{cand.sha256_hash}",
            malware_tags=cand.tags,
            malware_signature=cand.signature,
            submission_date=cand.first_seen,
            candidate_id=cand.file_name,
        )

    def _finalize_apk(
        self,
        tmp_apk: Path,
        expected_sha: str,
        candidate_label: str,
        source: str,
        source_identifier: str,
        malware_tags: str,
        malware_signature: str,
        submission_date: str,
        candidate_id: str,
    ) -> str:
        try:
            actual_sha = compute_sha256(tmp_apk)
            file_size = tmp_apk.stat().st_size

            ok_zip, zip_reason = validate_apk_archive(tmp_apk, self.cfg.max_uncompressed_bytes)
            if not ok_zip:
                dest_q = QUARANTINE_DIR / f"{actual_sha}.apk"
                shutil.move(str(tmp_apk), str(dest_q))
                self.csv_store.append_row(
                    "unclassified_samples.csv",
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "apk_filename": dest_q.name,
                        "sha256": actual_sha,
                        "package_name": "",
                        "version_name": "",
                        "version_code": "",
                        "minSdkVersion": "",
                        "targetSdkVersion": "",
                        "source": source,
                        "source_identifier": source_identifier,
                        "candidate_label": candidate_label,
                        "quarantine_reason": f"invalid_apk_archive:{zip_reason}",
                        "file_size_bytes": file_size,
                    },
                )
                return "quarantined"

            manifest = parse_apk_manifest(tmp_apk)
            final_name = f"{actual_sha.upper()}.apk"

            dup_res = self.dedup.check_and_register(
                sha256=actual_sha,
                location_label=final_name,
                package_name=manifest.package_name,
                version_code=manifest.version_code,
            )
            if dup_res.is_duplicate:
                tmp_apk.unlink(missing_ok=True)
                self.csv_store.append_row(
                    "duplicate_report.csv",
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "source": source,
                        "candidate_id": candidate_id,
                        "sha256": actual_sha,
                        "package_name": manifest.package_name,
                        "version_code": manifest.version_code,
                        "duplicate_scope": dup_res.duplicate_scope,
                        "matched_location": dup_res.matched_location,
                    },
                )
                self.csv_store.append_row(
                    "download_log.csv",
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "source": source,
                        "candidate_id": candidate_id,
                        "sha256": actual_sha,
                        "outcome": "duplicate",
                        "detail": dup_res.duplicate_scope,
                    },
                )
                return "duplicate"

            if not manifest.is_supported_target_sdk:
                dest_q = QUARANTINE_DIR / final_name
                shutil.move(str(tmp_apk), str(dest_q))
                self.csv_store.append_row(
                    "unclassified_samples.csv",
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "apk_filename": dest_q.name,
                        "sha256": actual_sha,
                        "package_name": manifest.package_name,
                        "version_name": manifest.version_name,
                        "version_code": manifest.version_code,
                        "minSdkVersion": manifest.min_sdk_version if manifest.min_sdk_version is not None else "",
                        "targetSdkVersion": manifest.target_sdk_version if manifest.target_sdk_version is not None else "",
                        "source": source,
                        "source_identifier": source_identifier,
                        "candidate_label": candidate_label,
                        "quarantine_reason": manifest.quarantine_reason,
                        "file_size_bytes": file_size,
                    },
                )
                self.csv_store.append_row(
                    "download_log.csv",
                    {
                        "timestamp_utc": _utc_now_iso(),
                        "source": source,
                        "candidate_id": candidate_id,
                        "sha256": actual_sha,
                        "outcome": "quarantined",
                        "detail": manifest.quarantine_reason,
                    },
                )
                return "quarantined"

            target_root = BENIGN_DIR if candidate_label == "Benign" else MALICIOUS_DIR
            dest_apk = target_root / manifest.android_bucket / final_name
            shutil.move(str(tmp_apk), str(dest_apk))

            dup_status = "same_pkg_ver_seen" if dup_res.same_package_version_seen else "unique"
            self.csv_store.append_row(
                "apk_metadata.csv",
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
                    "label": candidate_label,
                    "original_source": source,
                    "source_identifier": source_identifier,
                    "malware_tags": malware_tags,
                    "malware_signature": malware_signature,
                    "submission_date": submission_date,
                    "download_date": _utc_now_iso(),
                    "validation_status": "valid_apk_and_sha256_verified",
                    "duplicate_status": dup_status,
                    "file_size_bytes": file_size,
                },
            )
            self.csv_store.append_row(
                "download_log.csv",
                {
                    "timestamp_utc": _utc_now_iso(),
                    "source": source,
                    "candidate_id": candidate_id,
                    "sha256": actual_sha,
                    "outcome": "accepted",
                    "detail": f"{candidate_label}/{manifest.android_bucket}",
                },
            )
            return "accepted"
        finally:
            tmp_apk.unlink(missing_ok=True)

    def run(self, benign_limit: int, malicious_limit: int, mb_query_limit: int = 200) -> Dict[str, object]:
        """Run collection up to benign_limit and malicious_limit candidates."""
        shortages = self.compute_shortages()

        # 1. F-Droid benign collection
        if benign_limit > 0 and not self.stop_event.is_set():
            index_path = self.fdroid.fetch_and_verify_index()
            all_fdroid = self.fdroid.list_candidates(index_path)
            selected_fdroid = self.select_fdroid_candidates(all_fdroid, shortages, benign_limit)
            self._log.info("Selected %d F-Droid candidates (target=%d)", len(selected_fdroid), benign_limit)

            with ThreadPoolExecutor(max_workers=self.cfg.max_workers) as pool:
                futures = [pool.submit(self._process_fdroid_candidate, c) for c in selected_fdroid]
                for fut in tqdm(as_completed(futures), total=len(futures), desc="F-Droid"):
                    _ = fut.result()
            self.checkpoint.save()

        # 2. MalwareBazaar malicious collection
        if malicious_limit > 0 and not self.stop_event.is_set():
            filtered_mb = self._gather_prioritized_mb_candidates(
                target_count=malicious_limit,
                mb_query_limit=mb_query_limit,
            )
            self._log.info("Selected %d MalwareBazaar candidates (target=%d)", len(filtered_mb), malicious_limit)

            with ThreadPoolExecutor(max_workers=min(2, self.cfg.max_workers)) as pool:
                futures = [pool.submit(self._process_mb_candidate, c) for c in filtered_mb]
                for fut in tqdm(as_completed(futures), total=len(futures), desc="MalwareBazaar"):
                    _ = fut.result()
            self.checkpoint.save()

        return generate_reports(METADATA_DIR, REPORTS_DIR, self.cfg.target_per_bucket_class)

    def _gather_prioritized_mb_candidates(
        self,
        target_count: int,
        mb_query_limit: int,
    ) -> List[MalwareBazaarCandidate]:
        """Gather unseen MalwareBazaar APK candidates prioritizing Android 16 & Android 12."""
        seen_shas: Set[str] = set()
        # Split into 2025-2026 (Android 16-likely) and 2022-2024 (Android 12-likely) pools
        a16_pool: List[MalwareBazaarCandidate] = []
        a12_pool: List[MalwareBazaarCandidate] = []
        other_pool: List[MalwareBazaarCandidate] = []

        def _add_candidates(cands: List[MalwareBazaarCandidate]) -> None:
            for c in cands:
                sha = c.sha256_hash.lower()
                if sha in seen_shas:
                    continue
                if self.dedup.is_sha_known(sha) or self.checkpoint.is_attempted(sha):
                    continue
                seen_shas.add(sha)
                year = c.first_seen[:4] if c.first_seen else ""
                if year in ("2025", "2026"):
                    a16_pool.append(c)
                elif year in ("2022", "2023", "2024"):
                    a12_pool.append(c)
                else:
                    other_pool.append(c)

        # Query targeted tags and signatures prioritizing Android 12 (2022-2024) + Android 13-16
        priority_tags = [
            "apk",
            "Android",
            "AndroidBanker",
            "SpyNote",
            "BadPack",
            "Mamont",
            "Joker",
            "Octo",
            "Cerberus",
            "Hook",
            "Coper",
            "Hydra",
            "Ermac",
            "TeaBot",
            "FluBot",
            "SharkBot",
            "Xenomorph",
            "Vultur",
            "GodFather",
            "PixPirate",
            "Sova",
            "Medusa",
            "BRATA",
            "Triada",
            "Anubis",
            "dropper",
            "banker",
            "stealer",
            "SMS",
            "veltrix",
            "ShadowSVM1",
            "op-2026-020",
            "GoldDigger",
            "Chameleon",
            "FakeCalls",
            "BianLian",
            "BrasDex",
            "MoqHao",
            "foxremote",
            "brazil",
            "pix",
        ]
        priority_sigs = [
            "SpyNote",
            "AndroidBanker",
            "Hydra",
            "Cerberus",
            "Anubis",
            "Octo",
            "Joker",
            "Triada",
            "Mamont",
            "Coper",
            "TeaBot",
            "FluBot",
            "Ermac",
            "SharkBot",
            "Vultur",
            "GodFather",
            "AhMyth",
            "BRATA",
            "Medusa",
            "Sova",
        ]
        if not hasattr(self, "_mb_tag_pool"):
            self._mb_tag_pool: List[MalwareBazaarCandidate] = []
            self._mb_query_plan: List[Tuple[str, str]] = [("recent", "")] + [
                ("tag", t) for t in priority_tags
            ] + [("sig", s) for s in priority_sigs]
            self._mb_query_cursor = 0

        # Lazily query MalwareBazaar tags/signatures until we have enough unseen candidates
        while self._mb_query_cursor < len(self._mb_query_plan):
            _add_candidates(self._mb_tag_pool)
            if len(a12_pool) + len(a16_pool) + len(other_pool) >= target_count * 2:
                break
            qtype, qval = self._mb_query_plan[self._mb_query_cursor]
            self._mb_query_cursor += 1
            try:
                if qtype == "recent":
                    self._mb_tag_pool.extend(self.mb.query_apk_samples(limit=1000))
                elif qtype == "tag":
                    self._mb_tag_pool.extend(self.mb.query_by_tag(qval, limit=250))
                elif qtype == "sig":
                    self._mb_tag_pool.extend(self.mb.query_by_signature(qval, limit=250))
            except Exception as exc:
                self._log.warning("MB %s query failed for %s: %s", qtype, qval, exc)

        _add_candidates(self._mb_tag_pool)

        # Interleave 2022-2024 (Android 12 priority) and 2025-2026 (Android 13-16), then other
        selected: List[MalwareBazaarCandidate] = []
        i12 = 0
        i16 = 0
        while len(selected) < target_count and (i12 < len(a12_pool) or i16 < len(a16_pool)):
            if i12 < len(a12_pool):
                selected.append(a12_pool[i12])
                i12 += 1
            if len(selected) < target_count and i16 < len(a16_pool):
                selected.append(a16_pool[i16])
                i16 += 1
        for c in other_pool:
            if len(selected) >= target_count:
                break
            selected.append(c)
        return selected

    def _count_expanded_accepted(self) -> Tuple[int, int]:
        """Return (accepted_malicious, accepted_benign) currently in apk_metadata.csv."""
        import csv as _csv

        mal = 0
        ben = 0
        meta_csv = METADATA_DIR / "apk_metadata.csv"
        if meta_csv.is_file():
            with open(meta_csv, "r", encoding="utf-8", newline="") as handle:
                for row in _csv.DictReader(handle):
                    lbl = row.get("label", "")
                    if lbl == "Malicious":
                        mal += 1
                    elif lbl == "Benign":
                        ben += 1
        return mal, ben

    def run_stage6_plan(
        self,
        target_malicious: int = 500,
        target_benign: int = 500,
        batch_size: int = 100,
    ) -> Dict[str, object]:
        """Collect target_malicious first, then target_benign, in batches of batch_size."""
        # Phase 1: Malicious (MalwareBazaar)
        mal_accepted, ben_accepted = self._count_expanded_accepted()
        batch_num = 0
        while mal_accepted < target_malicious and not self.stop_event.is_set():
            remaining = target_malicious - mal_accepted
            cand_limit = min(batch_size, remaining)
            candidates = self._gather_prioritized_mb_candidates(
                target_count=cand_limit,
                mb_query_limit=1000,
            )
            if not candidates:
                print(
                    f"[Malicious] No more unseen MalwareBazaar candidates available at {mal_accepted}/{target_malicious}.",
                    flush=True,
                )
                break

            batch_num += 1
            with ThreadPoolExecutor(max_workers=min(2, self.cfg.max_workers)) as pool:
                futures = [pool.submit(self._process_mb_candidate, c) for c in candidates]
                for fut in tqdm(as_completed(futures), total=len(futures), desc=f"MB-Batch-{batch_num}"):
                    _ = fut.result()
            self.checkpoint.save()
            summary = generate_reports(METADATA_DIR, REPORTS_DIR, self.cfg.target_per_bucket_class)
            mal_accepted, ben_accepted = self._count_expanded_accepted()
            print(
                f"[MB Batch {batch_num}] Malicious accepted: {mal_accepted}/{target_malicious} | "
                f"Quarantined: {summary['quarantined_unclassified']} | "
                f"Duplicates: {summary['duplicates_skipped']} | "
                f"Failed: {summary['failed_downloads']}",
                flush=True,
            )

        # Phase 2: Benign (F-Droid)
        if ben_accepted < target_benign and not self.stop_event.is_set():
            index_path = self.fdroid.fetch_and_verify_index()
            all_fdroid = self.fdroid.list_candidates(index_path)
            fd_batch_num = 0
            while ben_accepted < target_benign and not self.stop_event.is_set():
                remaining = target_benign - ben_accepted
                cand_limit = min(batch_size, remaining)
                shortages = self.compute_shortages()
                selected = self.select_fdroid_candidates(all_fdroid, shortages, cand_limit)
                if not selected:
                    print(
                        f"[Benign] No more unseen F-Droid candidates available at {ben_accepted}/{target_benign}.",
                        flush=True,
                    )
                    break

                fd_batch_num += 1
                with ThreadPoolExecutor(max_workers=self.cfg.max_workers) as pool:
                    futures = [pool.submit(self._process_fdroid_candidate, c) for c in selected]
                    for fut in tqdm(as_completed(futures), total=len(futures), desc=f"FD-Batch-{fd_batch_num}"):
                        _ = fut.result()
                self.checkpoint.save()
                summary = generate_reports(METADATA_DIR, REPORTS_DIR, self.cfg.target_per_bucket_class)
                mal_accepted, ben_accepted = self._count_expanded_accepted()
                print(
                    f"[FD Batch {fd_batch_num}] Benign accepted: {ben_accepted}/{target_benign} | "
                    f"Quarantined: {summary['quarantined_unclassified']} | "
                    f"Duplicates: {summary['duplicates_skipped']} | "
                    f"Failed: {summary['failed_downloads']}",
                    flush=True,
                )

        return generate_reports(METADATA_DIR, REPORTS_DIR, self.cfg.target_per_bucket_class)


    def run_mb_full_export(
        self,
        export_zip_path: Optional[Path] = None,
        target_malicious: int = 2500,
        batch_size: int = 100,
    ) -> Dict[str, object]:
        """Collect malicious APKs from a local MalwareBazaar full.csv.zip export."""
        import zipfile as _zipfile

        zip_path = export_zip_path or (METADATA_DIR / "mb_full_export.csv.zip")
        if not zip_path.is_file() or not _zipfile.is_zipfile(zip_path):
            raise FileNotFoundError(
                f"Valid MalwareBazaar full export ZIP not found at {zip_path}"
            )

        a12_cands: List[MalwareBazaarCandidate] = []
        a16_cands: List[MalwareBazaarCandidate] = []
        other_cands: List[MalwareBazaarCandidate] = []

        with _zipfile.ZipFile(zip_path, "r") as zf:
            csv_name = zf.namelist()[0]
            with zf.open(csv_name) as raw_f:
                for raw_line in raw_f:
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = [p.strip().strip('"') for p in line.split('", "')]
                    if len(parts) < 9:
                        continue
                    first_seen, sha, _, _, reporter, fname, ftype, mime, sig = parts[:9]
                    if ftype.lower() != "apk":
                        continue
                    sha_norm = sha.lower()
                    if self.dedup.is_sha_known(sha_norm) or self.checkpoint.is_attempted(sha_norm):
                        continue
                    cand = MalwareBazaarCandidate(
                        sha256_hash=sha_norm,
                        file_name=fname,
                        first_seen=first_seen,
                        last_seen=first_seen,
                        file_size=0,
                        signature="" if sig == "n/a" else sig,
                        tags="apk",
                        reporter=reporter,
                        file_type_mime=mime,
                    )
                    yr = first_seen[:4]
                    if yr in ("2022", "2023", "2024"):
                        a12_cands.append(cand)
                    elif yr in ("2025", "2026"):
                        a16_cands.append(cand)
                    else:
                        other_cands.append(cand)

        # Interleave Android 12-era (2022-2024) and Android 13-16-era (2025-2026)
        ordered: List[MalwareBazaarCandidate] = []
        i12 = i16 = 0
        while i12 < len(a12_cands) or i16 < len(a16_cands):
            if i12 < len(a12_cands):
                ordered.append(a12_cands[i12])
                i12 += 1
            if i16 < len(a16_cands):
                ordered.append(a16_cands[i16])
                i16 += 1
        ordered.extend(other_cands)

        mal_accepted, _ = self._count_expanded_accepted()
        cursor = 0
        batch_num = 0
        while mal_accepted < target_malicious and cursor < len(ordered) and not self.stop_event.is_set():
            remaining = target_malicious - mal_accepted
            take = min(batch_size, remaining)
            batch = ordered[cursor : cursor + take]
            cursor += take
            batch_num += 1

            with ThreadPoolExecutor(max_workers=min(2, self.cfg.max_workers)) as pool:
                futures = [pool.submit(self._process_mb_candidate, c) for c in batch]
                for fut in tqdm(as_completed(futures), total=len(futures), desc=f"MB-Export-{batch_num}"):
                    _ = fut.result()
            self.checkpoint.save()
            summary = generate_reports(METADATA_DIR, REPORTS_DIR, self.cfg.target_per_bucket_class)
            mal_accepted, _ = self._count_expanded_accepted()
            print(
                f"[MB Export Batch {batch_num}] Malicious accepted: {mal_accepted}/{target_malicious} | "
                f"Quarantined: {summary['quarantined_unclassified']} | "
                f"Duplicates: {summary['duplicates_skipped']} | "
                f"Failed: {summary['failed_downloads']}",
                flush=True,
            )

        return generate_reports(METADATA_DIR, REPORTS_DIR, self.cfg.target_per_bucket_class)


def main() -> None:
    parser = argparse.ArgumentParser(description="Android Malware Dataset Expansion Pipeline")
    parser.add_argument(
        "--mode",
        choices=["pilot", "bulk", "stage6", "mb-full-export", "report-only"],
        required=True,
    )
    parser.add_argument("--benign-limit", type=int, default=20)
    parser.add_argument("--malicious-limit", type=int, default=20)
    parser.add_argument("--target-malicious", type=int, default=500)
    parser.add_argument("--target-benign", type=int, default=500)
    parser.add_argument("--batch-size", type=int, default=100)
    parser.add_argument("--mb-query-limit", type=int, default=200)
    parser.add_argument("--workers", type=int, default=4)
    args = parser.parse_args()

    if args.mode == "report-only":
        summary = generate_reports(METADATA_DIR, REPORTS_DIR)
        print(json.dumps(summary, indent=2))
        return

    cfg = PipelineConfig(max_workers=args.workers)
    pipeline = DatasetExpansionPipeline(cfg)

    def _handle_sig(_signum, _frame):
        pipeline.stop_event.set()
        pipeline.checkpoint.save()

    signal.signal(signal.SIGINT, _handle_sig)
    signal.signal(signal.SIGTERM, _handle_sig)

    if args.mode == "stage6":
        summary = pipeline.run_stage6_plan(
            target_malicious=args.target_malicious,
            target_benign=args.target_benign,
            batch_size=args.batch_size,
        )
    elif args.mode == "mb-full-export":
        summary = pipeline.run_mb_full_export(
            target_malicious=args.target_malicious,
            batch_size=args.batch_size,
        )
    else:
        summary = pipeline.run(
            benign_limit=args.benign_limit,
            malicious_limit=args.malicious_limit,
            mb_query_limit=args.mb_query_limit,
        )
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()

