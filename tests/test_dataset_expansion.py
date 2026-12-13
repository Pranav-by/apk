"""Unit tests for the Android malware dataset expansion pipeline."""

from __future__ import annotations

import csv
import zipfile
from pathlib import Path

from src.dataset_expansion.config import redact_secret
from src.dataset_expansion.deduplicator import Deduplicator
from src.dataset_expansion.manifest_parser import classify_target_sdk
from src.dataset_expansion.security import (
    compute_sha256,
    is_safe_archive_member,
    validate_apk_archive,
)


def test_target_sdk_classification() -> None:
    assert classify_target_sdk(31)[:3] == ("Android_12", "Android 12 (API 31)", True)
    assert classify_target_sdk(32)[:3] == ("Android_12", "Android 12L (API 32)", True)
    assert classify_target_sdk(33)[:3] == ("Android_13", "Android 13 (API 33)", True)
    assert classify_target_sdk(34)[:3] == ("Android_14", "Android 14 (API 34)", True)
    assert classify_target_sdk(35)[:3] == ("Android_15", "Android 15 (API 35)", True)
    assert classify_target_sdk(36)[:3] == ("Android_16", "Android 16 (API 36)", True)

    bucket_low, _, ok_low, reason_low = classify_target_sdk(30)
    assert bucket_low == "Quarantine"
    assert not ok_low
    assert "30" in reason_low

    bucket_none, _, ok_none, _ = classify_target_sdk(None)
    assert bucket_none == "Quarantine"
    assert not ok_none


def test_zip_path_traversal_and_validation(tmp_path: Path) -> None:
    assert is_safe_archive_member("AndroidManifest.xml")
    assert is_safe_archive_member("res/layout/main.xml")
    assert not is_safe_archive_member("../evil.sh")
    assert not is_safe_archive_member("/etc/passwd")
    assert not is_safe_archive_member("foo\\bar.dex")
    assert not is_safe_archive_member("C:evil.exe")
    # Obfuscated APK resource paths allowed only when allow_obfuscated_slashes=True
    assert is_safe_archive_member("/AndroidManifest.xml///.png", allow_obfuscated_slashes=True)
    assert not is_safe_archive_member("/../../outside.txt", allow_obfuscated_slashes=True)

    valid_apk = tmp_path / "valid.apk"
    with zipfile.ZipFile(valid_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"dummy-manifest")
        zf.writestr("classes.dex", b"dex")
    ok, reason = validate_apk_archive(valid_apk)
    assert ok and reason == "ok"

    no_manifest_apk = tmp_path / "no_manifest.apk"
    with zipfile.ZipFile(no_manifest_apk, "w") as zf:
        zf.writestr("classes.dex", b"dex")
    ok2, reason2 = validate_apk_archive(no_manifest_apk)
    assert not ok2 and reason2 == "missing_AndroidManifest.xml"

    traversal_apk = tmp_path / "traversal.apk"
    with zipfile.ZipFile(traversal_apk, "w") as zf:
        zf.writestr("AndroidManifest.xml", b"dummy")
        zf.writestr("../../outside.txt", b"bad")
    ok3, reason3 = validate_apk_archive(traversal_apk)
    assert not ok3 and reason3.startswith("unsafe_zip_member")


def test_deduplicator_against_existing_csv(tmp_path: Path) -> None:
    meta_dir = tmp_path / "Metadata"
    meta_dir.mkdir()
    existing_csv = meta_dir / "existing_dataset_hashes.csv"
    with open(existing_csv, "w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=["class", "folder", "filename", "rel_path", "size_bytes", "sha256"],
        )
        writer.writeheader()
        writer.writerow(
            {
                "class": "Benign",
                "folder": "Android14",
                "filename": "app1.apk",
                "rel_path": "b/Android14/app1.apk",
                "size_bytes": 100,
                "sha256": "a" * 64,
            }
        )

    dedup = Deduplicator(metadata_dir=meta_dir)
    dedup.load()

    res_existing = dedup.check_and_register("a" * 64, "new.apk", "com.example", "1")
    assert res_existing.is_duplicate
    assert res_existing.duplicate_scope == "existing_b"

    res_new = dedup.check_and_register("b" * 64, "app2_v1.apk", "com.example", "1")
    assert not res_new.is_duplicate

    # Different version of same package with different hash is allowed
    res_new_ver = dedup.check_and_register("c" * 64, "app2_v2.apk", "com.example", "2")
    assert not res_new_ver.is_duplicate

    # Same hash again is caught as expanded_dataset duplicate
    res_dup_new = dedup.check_and_register("b" * 64, "app2_v1_copy.apk", "com.example", "1")
    assert res_dup_new.is_duplicate
    assert res_dup_new.duplicate_scope == "expanded_dataset"


def test_redact_secret_and_sha256(tmp_path: Path) -> None:
    assert redact_secret("error with key=SECRET123", "SECRET123") == "error with key=[REDACTED]"
    sample = tmp_path / "f.bin"
    sample.write_bytes(b"abc")
    assert len(compute_sha256(sample)) == 64

