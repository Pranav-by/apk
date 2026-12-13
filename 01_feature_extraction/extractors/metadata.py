"""Extractor 1: APK metadata and SHA-256 (reuses inventory record when available)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from src.config import PROJECT_ROOT
from src.inventory import compute_streaming_sha256, infer_android_version, make_sample_id


def extract_metadata(
    apk_path: Path,
    inventory_record: dict[str, Any] | None = None,
    label: int | None = None,
    android_version: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any], bool, str]:
    """Return metadata fields, reusing inventory_record to avoid re-hashing."""
    if inventory_record is not None:
        feats = {
            "sample_id": inventory_record["sample_id"],
            "duplicate_group": inventory_record.get("duplicate_group", ""),
            "apk_filename": inventory_record["apk_filename"],
            "relative_apk_path": inventory_record["relative_apk_path"],
            "sha256": inventory_record["sha256"],
            "apk_size_bytes": inventory_record["apk_size_bytes"],
            "label": inventory_record["label"],
            "android_version": inventory_record["android_version"],
        }
        return feats, {}, True, ""

    try:
        rel_path = os.path.relpath(apk_path, PROJECT_ROOT).replace("\\", "/")
        sha256 = compute_streaming_sha256(apk_path)
        size_bytes = apk_path.stat().st_size
        inferred_ver = android_version or infer_android_version(apk_path, apk_path.parent.parent)
        feats = {
            "sample_id": make_sample_id(rel_path),
            "duplicate_group": sha256[:16],
            "apk_filename": apk_path.name,
            "relative_apk_path": rel_path,
            "sha256": sha256,
            "apk_size_bytes": size_bytes,
            "label": -1 if label is None else label,
            "android_version": inferred_ver,
        }
        return feats, {}, True, ""
    except OSError as exc:
        return {}, {}, False, f"{type(exc).__name__}: {exc}"

