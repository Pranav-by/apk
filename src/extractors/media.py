"""Extractor 3: Static media and resource counts with disjoint archive-path rules.

Conventions (non-overlapping):
- num_icons: files under `res/mipmap*` with image or adaptive-icon `.xml` extensions.
- num_pictures: raster image files (`.png`, `.jpg`, `.jpeg`, `.webp`, `.gif`, `.bmp`,
  including `.9.png`) NOT under `res/mipmap*` (excludes vector `.xml` drawables).
- num_videos: files with video extensions (`.mp4`, `.3gp`, `.mkv`, `.webm`, `.avi`, `.mov`).
- num_audio_files: files with audio extensions (`.mp3`, `.wav`, `.ogg`, `.aac`, `.m4a`, `.flac`).
- num_assets_files: files under `assets/` (counted independently as an archive directory metric).
"""

from __future__ import annotations

import math
import zipfile
from pathlib import Path
from typing import Any

from src.config import (
    AUDIO_EXTENSIONS,
    ICON_DIR_PREFIXES,
    IMAGE_EXTENSIONS,
    VIDEO_EXTENSIONS,
)


def extract_media_features(
    apk_path: Path,
    zip_names: list[str] | None = None,
) -> tuple[dict[str, Any], dict[str, Any], bool, str]:
    """Extract media and asset counts from APK ZIP entries."""
    empty_feats: dict[str, Any] = {
        "num_icons": math.nan,
        "num_pictures": math.nan,
        "num_videos": math.nan,
        "num_audio_files": math.nan,
        "num_assets_files": math.nan,
    }
    try:
        if zip_names is None:
            with zipfile.ZipFile(apk_path, "r") as zf:
                names = zf.namelist()
        else:
            names = zip_names

        icons = 0
        pictures = 0
        videos = 0
        audios = 0
        assets = 0

        for name in names:
            if name.endswith("/"):
                continue
            low = name.lower()
            if low.startswith("assets/"):
                assets += 1

            is_mipmap = any(low.startswith(pref) for pref in ICON_DIR_PREFIXES)
            if is_mipmap and (low.endswith(IMAGE_EXTENSIONS) or low.endswith(".xml")):
                icons += 1
            elif low.endswith(IMAGE_EXTENSIONS):
                pictures += 1
            elif low.endswith(VIDEO_EXTENSIONS):
                videos += 1
            elif low.endswith(AUDIO_EXTENSIONS):
                audios += 1

        feats = {
            "num_icons": icons,
            "num_pictures": pictures,
            "num_videos": videos,
            "num_audio_files": audios,
            "num_assets_files": assets,
        }
        return feats, {}, True, ""
    except (zipfile.BadZipFile, OSError) as exc:
        return empty_feats, {}, False, f"{type(exc).__name__}: {exc}"

