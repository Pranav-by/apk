"""Configuration and secret management for the dataset expansion pipeline."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Tuple

PROJECT_ROOT = Path("/media/pranav/HP P900/apks")
EXISTING_BENIGN_DIR = PROJECT_ROOT / "b"
EXISTING_MALICIOUS_DIR = PROJECT_ROOT / "m"
EXPANDED_DIR = PROJECT_ROOT / "APK_Expanded_Dataset"

BENIGN_DIR = EXPANDED_DIR / "Benign"
MALICIOUS_DIR = EXPANDED_DIR / "Malicious"
QUARANTINE_DIR = EXPANDED_DIR / "Quarantine"
METADATA_DIR = EXPANDED_DIR / "Metadata"
REPORTS_DIR = EXPANDED_DIR / "Reports"

ANDROZOO_DIR = EXPANDED_DIR / "Androozoo"
ANDROZOO_MALICIOUS_DIR = ANDROZOO_DIR / "malicious"
ANDROZOO_QUARANTINE_DIR = ANDROZOO_DIR / "Quarantine"
ANDROZOO_METADATA_DIR = ANDROZOO_DIR / "Metadata"
ANDROZOO_REPORTS_DIR = ANDROZOO_DIR / "Reports"

ANDROZOO_LIST_URL = "https://androzoo.uni.lu/static/lists/latest.csv.gz"
ANDROZOO_DOWNLOAD_URL = "https://androzoo.uni.lu/api/download"

ENV_FILE = PROJECT_ROOT / ".env"

ANDROID_BUCKETS = (
    "Android_12",
    "Android_13",
    "Android_14",
    "Android_15",
    "Android_16",
)

# Maps targetSdkVersion integer -> (folder_bucket, human_label)
TARGET_API_MAPPING: Dict[int, Tuple[str, str]] = {
    31: ("Android_12", "Android 12 (API 31)"),
    32: ("Android_12", "Android 12L (API 32)"),
    33: ("Android_13", "Android 13 (API 33)"),
    34: ("Android_14", "Android 14 (API 34)"),
    35: ("Android_15", "Android 15 (API 35)"),
    36: ("Android_16", "Android 16 (API 36)"),
}

FDROID_REPO_BASE = "https://f-droid.org/repo"
FDROID_INDEX_V2_URL = f"{FDROID_REPO_BASE}/index-v2.json"
MALWAREBAZAAR_API_URL = "https://mb-api.abuse.ch/api/v1/"


@dataclass(frozen=True)
class PipelineConfig:
    """Runtime settings for downloading, validating, and organizing APKs."""

    max_workers: int = 4
    fdroid_min_interval_sec: float = 0.25
    mb_min_interval_sec: float = 1.0
    request_timeout_sec: int = 60
    download_timeout_sec: int = 300
    max_retries: int = 4
    backoff_base_sec: float = 2.0
    min_free_disk_gb: float = 20.0
    max_apk_size_bytes: int = 500 * 1024 * 1024
    max_uncompressed_bytes: int = 1500 * 1024 * 1024
    target_per_bucket_class: int = 1000
    target_buckets: Tuple[str, ...] = field(default_factory=lambda: ANDROID_BUCKETS)


def load_malwarebazaar_auth_key(env_path: Path = ENV_FILE) -> str:
    """Load MALWAREBAZAAR_AUTH_KEY from environment or .env without exposing it."""
    env_val = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "").strip()
    if env_val:
        return env_val

    if not env_path.is_file():
        raise RuntimeError(f".env file not found at {env_path}")

    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        if key.strip() == "MALWAREBAZAAR_AUTH_KEY":
            cleaned = val.strip().strip('"').strip("'")
            if cleaned:
                return cleaned
            raise RuntimeError("MALWAREBAZAAR_AUTH_KEY is empty in .env")

    raise RuntimeError("MALWAREBAZAAR_AUTH_KEY is missing from .env")


def load_androzoo_api_key(env_path: Path = ENV_FILE) -> str:
    """Load ANDROZOO_API_KEY from environment or .env without exposing it."""
    env_val = os.environ.get("ANDROZOO_API_KEY", "").strip()
    if env_val:
        return env_val

    if not env_path.is_file():
        raise RuntimeError(f".env file not found at {env_path}")

    for raw_line in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, val = line.split("=", 1)
        if key.strip() == "ANDROZOO_API_KEY":
            cleaned = val.strip().strip('"').strip("'")
            if cleaned:
                return cleaned
            raise RuntimeError("ANDROZOO_API_KEY is empty in .env")

    raise RuntimeError("ANDROZOO_API_KEY is missing from .env")


def redact_secret(text: str, secret: str) -> str:
    """Replace any accidental occurrence of a secret in text."""
    if not secret:
        return text
    return text.replace(secret, "[REDACTED]")

