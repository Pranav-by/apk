"""Security and integrity utilities for handling untrusted APK archives."""

from __future__ import annotations

import hashlib
import os
import posixpath
import re
import shutil
import zipfile
from pathlib import Path, PurePosixPath
from typing import Tuple

import pyzipper


def compute_sha256(file_path: Path, chunk_size: int = 1024 * 1024) -> str:
    """Compute lowercase hex SHA256 digest of a file in read-only mode."""
    digest = hashlib.sha256()
    with open(file_path, "rb") as handle:
        while chunk := handle.read(chunk_size):
            digest.update(chunk)
    return digest.hexdigest()


def check_disk_space(target_dir: Path, min_free_gb: float) -> Tuple[bool, float]:
    """Return (has_enough_space, free_gb) for the filesystem hosting target_dir."""
    usage = shutil.disk_usage(target_dir)
    free_gb = usage.free / (1024**3)
    return free_gb >= min_free_gb, free_gb


def is_safe_archive_member(member_name: str, allow_obfuscated_slashes: bool = False) -> bool:
    """Reject path traversal (..), drive letters, and null bytes.

    When allow_obfuscated_slashes is True (for in-memory-only APK inspection where
    inner entries are never extracted to disk), leading '/' or '\\' used by APK
    resource-name obfuscators is permitted while '..' traversal remains blocked.
    """
    if not member_name or "\x00" in member_name:
        return False
    if re.match(r"^[A-Za-z]:", member_name):
        return False
    if not allow_obfuscated_slashes:
        if "\\" in member_name or member_name.startswith("/"):
            return False
    parts = member_name.replace("\\", "/").split("/")
    if ".." in parts:
        return False
    normalized = posixpath.normpath(member_name.replace("\\", "/").lstrip("/"))
    if normalized.startswith("../") or normalized == "..":
        return False
    return True


def validate_apk_archive(
    apk_path: Path,
    max_uncompressed_bytes: int = 1500 * 1024 * 1024,
) -> Tuple[bool, str]:
    """Statically validate an APK as a safe ZIP archive containing AndroidManifest.xml."""
    if not apk_path.is_file():
        return False, "file_missing"
    if apk_path.stat().st_size < 22:
        return False, "file_too_small"

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:
            infos = zf.infolist()
            if not infos:
                return False, "empty_zip_archive"

            total_uncompressed = 0
            has_manifest = False
            for info in infos:
                if not is_safe_archive_member(info.filename, allow_obfuscated_slashes=True):
                    return False, f"unsafe_zip_member:{info.filename[:80]}"
                total_uncompressed += max(0, info.file_size)
                if total_uncompressed > max_uncompressed_bytes:
                    return False, "uncompressed_size_exceeds_limit"
                if info.filename == "AndroidManifest.xml":
                    has_manifest = True

            if not has_manifest:
                return False, "missing_AndroidManifest.xml"
    except zipfile.BadZipFile:
        return False, "invalid_zip_archive"
    except Exception as exc:
        return False, f"zip_validation_error:{type(exc).__name__}"

    return True, "ok"


def safe_extract_single_file_from_zip(
    zip_path: Path,
    dest_path: Path,
    password: bytes = b"infected",
    max_uncompressed_bytes: int = 500 * 1024 * 1024,
) -> Tuple[bool, str]:
    """Safely extract the single payload file from a MalwareBazaar-style ZIP archive."""
    try:
        with pyzipper.AESZipFile(zip_path, "r") as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            if len(members) != 1:
                return False, f"unexpected_zip_member_count:{len(members)}"
            member = members[0]
            if not is_safe_archive_member(member.filename):
                return False, f"unsafe_zip_member:{member.filename[:80]}"
            if member.file_size > max_uncompressed_bytes:
                return False, "payload_exceeds_max_size"

            tmp_dest = dest_path.with_suffix(".extracting")
            with zf.open(member, "r", pwd=password) as src, open(tmp_dest, "wb") as dst:
                total = 0
                while chunk := src.read(1024 * 1024):
                    total += len(chunk)
                    if total > max_uncompressed_bytes:
                        tmp_dest.unlink(missing_ok=True)
                        return False, "extracted_stream_exceeds_max_size"
                    dst.write(chunk)
            os.replace(tmp_dest, dest_path)
            return True, "ok"
    except RuntimeError as exc:
        return False, f"zip_decrypt_error:{exc}"
    except zipfile.BadZipFile:
        return False, "invalid_outer_zip"
    except Exception as exc:
        return False, f"extract_error:{type(exc).__name__}"


def sanitize_filename(name: str, max_len: int = 120) -> str:
    """Create a filesystem-safe basename."""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", name).strip("._")
    if not cleaned:
        cleaned = "sample"
    return cleaned[:max_len]

