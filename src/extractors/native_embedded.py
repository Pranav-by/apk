"""Extractor 7: Native .so libraries and embedded DEX/JAR/APK files."""

from __future__ import annotations

import math
import re
import zipfile
from pathlib import Path
from typing import Any

_ROOT_DEX_RE = re.compile(r"^classes\d*\.dex$")
_NATIVE_SO_RE = re.compile(r"^lib/([^/]+)/([^/]+\.so)$")


def extract_native_and_embedded(
    apk_path: Path,
    zip_names: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], bool, str]:
    """Extract native library counts/ABIs and embedded DEX/JAR/APK counts."""
    empty_feats: dict[str, Any] = {
        "num_native_libs": math.nan,
        "num_embedded_dex": math.nan,
        "num_embedded_jar_apk": math.nan,
        "num_total_zip_files": math.nan,
    }
    try:
        if zip_names is None:
            with zipfile.ZipFile(apk_path, "r") as zf:
                names = zf.namelist()
        else:
            names = zip_names

        abis: set[str] = set()
        native_libs: list[str] = []
        embedded_dex = 0
        embedded_jar_apk = 0
        total_entries = 0

        for name in names:
            if name.endswith("/"):
                continue
            total_entries += 1
            low = name.lower()

            m = _NATIVE_SO_RE.match(name)
            if m:
                abis.add(m.group(1))
                native_libs.append(name)

            if low.endswith(".dex") and not _ROOT_DEX_RE.match(name):
                embedded_dex += 1
            if (low.startswith("assets/") or low.startswith("res/")) and (
                low.endswith(".jar") or low.endswith(".apk")
            ):
                embedded_jar_apk += 1

        feats = {
            "num_native_libs": len(native_libs),
            "num_embedded_dex": embedded_dex,
            "num_embedded_jar_apk": embedded_jar_apk,
            "num_total_zip_files": total_entries,
        }
        raw = {
            "native_abis": sorted(abis),
            "raw_native_libs": sorted(native_libs),
        }
        return feats, raw, True, ""
    except (zipfile.BadZipFile, OSError) as exc:
        return empty_feats, {}, False, f"{type(exc).__name__}: {exc}"

