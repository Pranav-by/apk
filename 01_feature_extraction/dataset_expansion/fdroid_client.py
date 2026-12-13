"""Official F-Droid repository client with index checksum verification."""

from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

import requests

from .config import FDROID_INDEX_V2_URL, FDROID_REPO_BASE, METADATA_DIR, PipelineConfig, TARGET_API_MAPPING
from .security import compute_sha256


@dataclass(frozen=True)
class FDroidCandidate:
    """Metadata for a downloadable F-Droid APK from official index-v2.json."""

    package_name: str
    version_name: str
    version_code: str
    expected_sha256: str
    size_bytes: int
    repo_rel_path: str
    download_url: str
    index_min_sdk: Optional[int]
    index_target_sdk: Optional[int]
    predicted_bucket: str
    signer_sha256: str
    added_ms: Optional[int]


class RateLimiter:
    """Thread-safe minimum-interval rate limiter."""

    def __init__(self, min_interval_sec: float) -> None:
        self._min_interval = max(0.0, min_interval_sec)
        self._lock = threading.Lock()
        self._last_ts = 0.0

    def wait(self) -> None:
        if self._min_interval <= 0:
            return
        with self._lock:
            now = time.monotonic()
            elapsed = now - self._last_ts
            if elapsed < self._min_interval:
                time.sleep(self._min_interval - elapsed)
            self._last_ts = time.monotonic()


class FDroidClient:
    """Client for retrieving verified metadata and APKs from f-droid.org."""

    def __init__(self, config: PipelineConfig, cache_dir: Path = METADATA_DIR) -> None:
        self._cfg = config
        self._cache_dir = cache_dir
        self._limiter = RateLimiter(config.fdroid_min_interval_sec)
        self._session = requests.Session()
        self._session.headers.update({"User-Agent": "AndroidMalwareResearchPipeline/1.0"})

    def fetch_and_verify_index(self, force_refresh: bool = False) -> Path:
        """Download entry.json and index-v2.json, verifying index SHA256."""
        self._cache_dir.mkdir(parents=True, exist_ok=True)
        index_path = self._cache_dir / "fdroid_index-v2.json"
        entry_cache = self._cache_dir / "fdroid_entry.json"

        self._limiter.wait()
        entry_resp = self._session.get(
            f"{FDROID_REPO_BASE}/entry.json",
            timeout=self._cfg.request_timeout_sec,
        )
        entry_resp.raise_for_status()
        entry_data = entry_resp.json()
        entry_cache.write_text(json.dumps(entry_data, indent=2), encoding="utf-8")

        expected_sha = entry_data["index"]["sha256"].lower()
        index_rel = entry_data["index"]["name"]
        index_url = f"{FDROID_REPO_BASE}{index_rel}" if index_rel.startswith("/") else FDROID_INDEX_V2_URL

        if not force_refresh and index_path.is_file():
            if compute_sha256(index_path) == expected_sha:
                return index_path

        tmp_path = index_path.with_suffix(".json.part")
        self._download_with_retry(index_url, tmp_path)
        actual_sha = compute_sha256(tmp_path)
        if actual_sha != expected_sha:
            tmp_path.unlink(missing_ok=True)
            raise RuntimeError(
                f"F-Droid index-v2.json SHA256 mismatch: expected {expected_sha}, got {actual_sha}"
            )
        os.replace(tmp_path, index_path)
        return index_path

    def list_candidates(self, index_path: Path) -> List[FDroidCandidate]:
        """Parse index-v2.json into candidate APK records."""
        with open(index_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)

        packages = data.get("packages") or {}
        candidates: List[FDroidCandidate] = []

        for pkg_name, pkg_obj in packages.items():
            versions = pkg_obj.get("versions") or {}
            for _ver_id, ver_obj in versions.items():
                file_info = ver_obj.get("file") or {}
                rel_name = (file_info.get("name") or "").strip()
                sha256 = (file_info.get("sha256") or "").strip().lower()
                size_bytes = int(file_info.get("size") or 0)
                if not rel_name or not sha256:
                    continue
                if size_bytes > self._cfg.max_apk_size_bytes:
                    continue

                manifest = ver_obj.get("manifest") or {}
                uses_sdk = manifest.get("usesSdk") or {}
                min_sdk = _to_int(uses_sdk.get("minSdkVersion"))
                target_sdk = _to_int(uses_sdk.get("targetSdkVersion"))
                if target_sdk not in TARGET_API_MAPPING:
                    continue
                bucket, _ = TARGET_API_MAPPING[target_sdk]

                signer_info = manifest.get("signer") or {}
                signers = signer_info.get("sha256") or []
                signer_sha = ",".join(str(s) for s in signers) if isinstance(signers, list) else str(signers)

                url = f"{FDROID_REPO_BASE}{rel_name}" if rel_name.startswith("/") else f"{FDROID_REPO_BASE}/{rel_name}"
                candidates.append(
                    FDroidCandidate(
                        package_name=pkg_name,
                        version_name=str(manifest.get("versionName") or ""),
                        version_code=str(manifest.get("versionCode") or ""),
                        expected_sha256=sha256,
                        size_bytes=size_bytes,
                        repo_rel_path=rel_name,
                        download_url=url,
                        index_min_sdk=min_sdk,
                        index_target_sdk=target_sdk,
                        predicted_bucket=bucket,
                        signer_sha256=signer_sha,
                        added_ms=ver_obj.get("added"),
                    )
                )

        # Sort newest first so recent API-level builds appear early
        candidates.sort(key=lambda c: c.added_ms or 0, reverse=True)
        return candidates

    def download_apk(self, candidate: FDroidCandidate, dest_path: Path) -> None:
        """Download an APK with resume support and verify its SHA256 against the index."""
        part_path = dest_path.with_suffix(".apk.part")
        self._download_with_retry(candidate.download_url, part_path, resume=True)
        actual_sha = compute_sha256(part_path)
        if actual_sha != candidate.expected_sha256:
            part_path.unlink(missing_ok=True)
            raise ValueError(
                f"F-Droid APK checksum mismatch for {candidate.package_name}: "
                f"expected {candidate.expected_sha256}, got {actual_sha}"
            )
        os.replace(part_path, dest_path)

    def _download_with_retry(self, url: str, dest_path: Path, resume: bool = False) -> None:
        last_exc: Optional[Exception] = None
        for attempt in range(self._cfg.max_retries + 1):
            try:
                self._limiter.wait()
                headers: Dict[str, str] = {}
                existing_bytes = 0
                if resume and dest_path.is_file():
                    existing_bytes = dest_path.stat().st_size
                    if existing_bytes > 0:
                        headers["Range"] = f"bytes={existing_bytes}-"

                with self._session.get(
                    url,
                    headers=headers,
                    stream=True,
                    timeout=self._cfg.download_timeout_sec,
                ) as resp:
                    if resp.status_code == 416 and existing_bytes > 0:
                        return
                    if resp.status_code in (429, 500, 502, 503, 504):
                        raise requests.HTTPError(f"HTTP {resp.status_code}", response=resp)
                    resp.raise_for_status()

                    mode = "ab" if (resume and resp.status_code == 206 and existing_bytes > 0) else "wb"
                    with open(dest_path, mode) as out:
                        for chunk in resp.iter_content(chunk_size=1024 * 256):
                            if chunk:
                                out.write(chunk)
                return
            except Exception as exc:
                last_exc = exc
                if attempt < self._cfg.max_retries:
                    delay = self._cfg.backoff_base_sec * (2**attempt)
                    time.sleep(delay)
        raise RuntimeError(f"Download failed after retries for {url}: {last_exc}")


def _to_int(val: object) -> Optional[int]:
    if val is None:
        return None
    try:
        return int(str(val).strip())
    except ValueError:
        return None

