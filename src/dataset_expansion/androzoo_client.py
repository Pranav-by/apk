"""AndroZoo candidate index builder and authenticated APK downloader."""

from __future__ import annotations

import csv
import os
import subprocess
import time
import zlib
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import requests

from .config import (
    ANDROZOO_DOWNLOAD_URL,
    ANDROZOO_LIST_URL,
    ANDROZOO_METADATA_DIR,
    PipelineConfig,
    load_androzoo_api_key,
    redact_secret,
)
from .deduplicator import Deduplicator
from .security import compute_sha256

CANDIDATE_FIELDS = [
    "sha256",
    "dex_date",
    "apk_size",
    "pkg_name",
    "vercode",
    "vt_detection",
    "vt_scan_date",
    "markets",
]

TARGET_YEARS = ("2021", "2022", "2023", "2024", "2025", "2026")


@dataclass(frozen=True)
class AndroZooCandidate:
    """Metadata record for a malicious APK candidate from AndroZoo latest.csv.gz."""

    sha256: str
    dex_date: str
    apk_size: int
    pkg_name: str
    vercode: str
    vt_detection: int
    vt_scan_date: str
    markets: str


def tiered_min_vt(dex_year: str) -> int:
    """Tiered VT detection threshold: >=10 for 2021-2023, >=5 for 2024-2026."""
    if dex_year in ("2024", "2025", "2026"):
        return 5
    return 10


def filter_androzoo_row(
    row: List[str],
    max_apk_size_bytes: int,
    min_vt_override: Optional[int] = None,
) -> Optional[AndroZooCandidate]:
    """Validate and convert a parsed latest.csv row into an AndroZooCandidate."""
    if len(row) < 11:
        return None
    sha256 = row[0].strip().lower()
    dex_date = row[3].strip()
    vt_scan_date = row[8].strip()
    if len(sha256) != 64:
        return None
    dex_year = dex_date[:4] if len(dex_date) >= 4 else ""
    scan_year = vt_scan_date[:4] if len(vt_scan_date) >= 4 else ""
    # Gradle/R8 reproducible builds often set dex_date to 1980/1981; fall back to vt_scan_date
    if dex_year in TARGET_YEARS:
        year = dex_year
    elif scan_year in TARGET_YEARS and dex_year in ("1980", "1981", ""):
        year = scan_year
    else:
        return None
    try:
        apk_size = int(row[4].strip())
        vt_detection = int(row[7].strip())
    except ValueError:
        return None
    if apk_size <= 0 or apk_size > max_apk_size_bytes:
        return None
    min_vt = min_vt_override if min_vt_override is not None else tiered_min_vt(year)
    if vt_detection < min_vt:
        return None
    return AndroZooCandidate(
        sha256=sha256,
        dex_date=dex_date,
        apk_size=apk_size,
        pkg_name=row[5].strip(),
        vercode=row[6].strip(),
        vt_detection=vt_detection,
        vt_scan_date=vt_scan_date,
        markets=row[10].strip(),
    )


def interleave_by_year(by_year: Dict[str, List[AndroZooCandidate]]) -> List[AndroZooCandidate]:
    """Interleave candidates across target years (newest/Android 12-16 balanced)."""
    ordered: List[AndroZooCandidate] = []
    years = [y for y in TARGET_YEARS if by_year.get(y)]
    idx = {y: 0 for y in years}
    while True:
        progressed = False
        for y in years:
            if idx[y] < len(by_year[y]):
                ordered.append(by_year[y][idx[y]])
                idx[y] += 1
                progressed = True
        if not progressed:
            break
    return ordered


class AndroZooClient:
    """Client for streaming AndroZoo's catalog and downloading verified APKs."""

    def __init__(self, config: PipelineConfig, api_key: Optional[str] = None) -> None:
        self._cfg = config
        self._api_key = api_key or load_androzoo_api_key()
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "AndroidMalwareResearchPipeline/1.0"})

    def build_filtered_candidate_csv(
        self,
        dedup: Deduplicator,
        out_csv: Path = ANDROZOO_METADATA_DIR / "androzoo_candidates.csv",
        per_year_cap: int = 3000,
        min_vt_override: Optional[int] = None,
    ) -> Tuple[Path, Dict[str, int]]:
        """Stream latest.csv.gz, filter to malicious 2021-2026 APKs, and save CSV."""
        out_csv.parent.mkdir(parents=True, exist_ok=True)
        by_year: Dict[str, List[AndroZooCandidate]] = defaultdict(list)
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        leftover = b""
        seen_header = False
        rows_scanned = 0

        with self._session.get(ANDROZOO_LIST_URL, stream=True, timeout=(30, 300)) as resp:
            resp.raise_for_status()
            for raw_chunk in resp.iter_content(chunk_size=1024 * 512):
                if not raw_chunk:
                    continue
                data = leftover + decompressor.decompress(raw_chunk)
                lines = data.split(b"\n")
                leftover = lines.pop()
                for raw_line in lines:
                    if not seen_header:
                        seen_header = True
                        continue
                    rows_scanned += 1
                    line = raw_line.decode("utf-8", errors="replace").strip()
                    if not line:
                        continue
                    parts = line.split(",")
                    cand = filter_androzoo_row(parts, self._cfg.max_apk_size_bytes, min_vt_override)
                    if cand is None:
                        continue
                    yr = cand.dex_date[:4]
                    if len(by_year[yr]) >= per_year_cap:
                        continue
                    if dedup.is_sha_known(cand.sha256):
                        continue
                    by_year[yr].append(cand)

                if rows_scanned % 1_000_000 == 0 and rows_scanned > 0:
                    counts_str = {y: len(by_year[y]) for y in TARGET_YEARS}
                    print(f"  scanned {rows_scanned:,} rows -> {counts_str}", flush=True)

                if all(len(by_year[y]) >= per_year_cap for y in TARGET_YEARS):
                    break

        ordered = interleave_by_year(by_year)
        tmp_csv = out_csv.with_suffix(".csv.tmp")
        with open(tmp_csv, "w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=CANDIDATE_FIELDS)
            writer.writeheader()
            for c in ordered:
                writer.writerow(
                    {
                        "sha256": c.sha256,
                        "dex_date": c.dex_date,
                        "apk_size": c.apk_size,
                        "pkg_name": c.pkg_name,
                        "vercode": c.vercode,
                        "vt_detection": c.vt_detection,
                        "vt_scan_date": c.vt_scan_date,
                        "markets": c.markets,
                    }
                )
        os.replace(tmp_csv, out_csv)
        year_counts = {y: len(by_year[y]) for y in TARGET_YEARS}
        return out_csv, year_counts

    def download_apk(self, sha256: str, dest_apk_path: Path) -> None:
        """Download a single APK from AndroZoo over IPv6 HTTP/1.1, verify SHA256."""
        sha_norm = sha256.strip().lower()
        part_path = dest_apk_path.with_suffix(".apk.part")
        last_err = ""
        url = f"{ANDROZOO_DOWNLOAD_URL}?apikey={self._api_key}&sha256={sha_norm}"

        for attempt in range(self._cfg.max_retries + 1):
            try:
                res = subprocess.run(
                    [
                        "curl",
                        "-6",
                        "--http1.1",
                        "-f",
                        "-sS",
                        "-L",
                        "--max-time",
                        str(self._cfg.download_timeout_sec),
                        "-o",
                        str(part_path),
                        url,
                    ],
                    capture_output=True,
                    text=True,
                )
                if res.returncode != 0:
                    last_err = f"curl exit {res.returncode}: {res.stderr.strip()}"
                    raise RuntimeError(last_err)

                actual_sha = compute_sha256(part_path)
                if actual_sha != sha_norm:
                    part_path.unlink(missing_ok=True)
                    raise ValueError(
                        f"AndroZoo SHA256 mismatch: expected {sha_norm}, got {actual_sha}"
                    )
                os.replace(part_path, dest_apk_path)
                return
            except Exception as exc:
                last_err = str(exc)
                part_path.unlink(missing_ok=True)
                if attempt < self._cfg.max_retries:
                    time.sleep(self._cfg.backoff_base_sec * (2**attempt))

        msg = redact_secret(last_err, self._api_key)
        raise RuntimeError(f"AndroZoo download failed for {sha_norm}: {msg}")


def load_candidates_csv(csv_path: Path) -> List[AndroZooCandidate]:
    """Load filtered AndroZoo candidates from CSV."""
    candidates: List[AndroZooCandidate] = []
    with open(csv_path, "r", encoding="utf-8", newline="") as handle:
        for row in csv.DictReader(handle):
            candidates.append(
                AndroZooCandidate(
                    sha256=(row.get("sha256") or "").strip().lower(),
                    dex_date=(row.get("dex_date") or "").strip(),
                    apk_size=int(row.get("apk_size") or 0),
                    pkg_name=(row.get("pkg_name") or "").strip(),
                    vercode=(row.get("vercode") or "").strip(),
                    vt_detection=int(row.get("vt_detection") or 0),
                    vt_scan_date=(row.get("vt_scan_date") or "").strip(),
                    markets=(row.get("markets") or "").strip(),
                )
            )
    return candidates

