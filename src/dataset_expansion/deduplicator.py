"""SHA256 and package+version deduplication across existing and expanded datasets."""

from __future__ import annotations

import csv
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Set, Tuple

from .config import (
    ANDROZOO_MALICIOUS_DIR,
    ANDROZOO_METADATA_DIR,
    ANDROZOO_QUARANTINE_DIR,
    BENIGN_DIR,
    EXISTING_BENIGN_DIR,
    EXISTING_MALICIOUS_DIR,
    MALICIOUS_DIR,
    METADATA_DIR,
    QUARANTINE_DIR,
)
from .security import compute_sha256


@dataclass(frozen=True)
class DuplicateCheckResult:
    """Outcome of checking a candidate APK against known hashes and versions."""

    is_duplicate: bool
    duplicate_scope: str  # "", "existing_b", "existing_m", "expanded_dataset"
    matched_location: str
    same_package_version_seen: bool = False


class Deduplicator:
    """Thread-safe duplicate detector across existing (b/, m/) and expanded datasets."""

    def __init__(self, metadata_dir: Path = METADATA_DIR) -> None:
        self._lock = threading.Lock()
        self._metadata_dir = metadata_dir
        # sha256 -> (scope, location)
        self._known_hashes: Dict[str, Tuple[str, str]] = {}
        # (package_name, version_code) -> sha256
        self._known_pkg_versions: Dict[Tuple[str, str], str] = {}

    def load(self) -> None:
        """Load read-only existing dataset hashes and expanded dataset metadata."""
        with self._lock:
            self._known_hashes.clear()
            self._known_pkg_versions.clear()

            existing_csv = self._metadata_dir / "existing_dataset_hashes.csv"
            if existing_csv.is_file():
                with open(existing_csv, "r", encoding="utf-8", newline="") as handle:
                    for row in csv.DictReader(handle):
                        sha = (row.get("sha256") or "").strip().lower()
                        cls_name = (row.get("class") or "").strip()
                        rel_path = (row.get("rel_path") or "").strip()
                        if sha:
                            scope = "existing_b" if cls_name == "Benign" else "existing_m"
                            self._known_hashes[sha] = (scope, rel_path)
            else:
                self._scan_existing_readonly()

            # Load previously accepted/quarantined expanded samples (MalwareBazaar, F-Droid, AndroZoo)
            indexed_filenames: Set[str] = set()
            csv_sources = [
                (self._metadata_dir / "apk_metadata.csv", "expanded_dataset"),
                (self._metadata_dir / "unclassified_samples.csv", "expanded_dataset"),
                (ANDROZOO_METADATA_DIR / "androzoo_metadata.csv", "androzoo_dataset"),
                (ANDROZOO_METADATA_DIR / "androzoo_quarantined.csv", "androzoo_dataset"),
            ]
            for csv_path, scope_name in csv_sources:
                if not csv_path.is_file():
                    continue
                with open(csv_path, "r", encoding="utf-8", newline="") as handle:
                    for row in csv.DictReader(handle):
                        sha = (row.get("sha256") or "").strip().lower()
                        fname = (row.get("apk_filename") or "").strip()
                        pkg = (row.get("package_name") or "").strip()
                        vcode = (row.get("version_code") or "").strip()
                        if fname:
                            indexed_filenames.add(fname)
                        if sha:
                            self._known_hashes[sha] = (scope_name, fname or csv_path.name)
                        if pkg and vcode:
                            self._known_pkg_versions[(pkg, vcode)] = sha

            # Fallback: only hash .apk files not already indexed in CSVs
            for root_dir in (
                BENIGN_DIR,
                MALICIOUS_DIR,
                QUARANTINE_DIR,
                ANDROZOO_MALICIOUS_DIR,
                ANDROZOO_QUARANTINE_DIR,
            ):
                if not root_dir.is_dir():
                    continue
                for apk_file in root_dir.rglob("*.apk"):
                    if apk_file.name in indexed_filenames:
                        continue
                    sha = compute_sha256(apk_file)
                    if sha not in self._known_hashes:
                        self._known_hashes[sha] = ("expanded_dataset", str(apk_file.name))

    def _scan_existing_readonly(self) -> None:
        for base_dir, scope in (
            (EXISTING_BENIGN_DIR, "existing_b"),
            (EXISTING_MALICIOUS_DIR, "existing_m"),
        ):
            if not base_dir.is_dir():
                continue
            for file_path in base_dir.rglob("*.apk"):
                if file_path.is_file():
                    sha = compute_sha256(file_path)
                    self._known_hashes[sha] = (scope, str(file_path))

    def is_sha_known(self, sha256: str) -> bool:
        with self._lock:
            return sha256.lower() in self._known_hashes

    def check_and_register(
        self,
        sha256: str,
        location_label: str,
        package_name: str = "",
        version_code: str = "",
    ) -> DuplicateCheckResult:
        """Check if sha256 is already known; if not, register it atomically."""
        sha_norm = sha256.strip().lower()
        pkg_norm = package_name.strip()
        vcode_norm = version_code.strip()

        with self._lock:
            if sha_norm in self._known_hashes:
                scope, matched = self._known_hashes[sha_norm]
                return DuplicateCheckResult(
                    is_duplicate=True,
                    duplicate_scope=scope,
                    matched_location=matched,
                    same_package_version_seen=(
                        bool(pkg_norm and vcode_norm and (pkg_norm, vcode_norm) in self._known_pkg_versions)
                    ),
                )

            same_pv = bool(
                pkg_norm and vcode_norm and (pkg_norm, vcode_norm) in self._known_pkg_versions
            )
            self._known_hashes[sha_norm] = ("expanded_dataset", location_label)
            if pkg_norm and vcode_norm:
                self._known_pkg_versions[(pkg_norm, vcode_norm)] = sha_norm

            return DuplicateCheckResult(
                is_duplicate=False,
                duplicate_scope="",
                matched_location="",
                same_package_version_seen=same_pv,
            )

    @property
    def known_count(self) -> int:
        with self._lock:
            return len(self._known_hashes)

