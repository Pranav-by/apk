"""Static AndroidManifest.xml parser using Androguard."""

from __future__ import annotations

import struct
import zipfile
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional

from androguard.core.apk import APK
from loguru import logger

from .config import TARGET_API_MAPPING

logger.disable("androguard")


@dataclass(frozen=True)
class ManifestMetadata:
    """Extracted static manifest fields and Android version bucket assignment."""

    package_name: str
    version_name: str
    version_code: str
    min_sdk_version: Optional[int]
    target_sdk_version: Optional[int]
    android_bucket: str
    android_release_detail: str
    is_supported_target_sdk: bool
    quarantine_reason: str = ""


def _parse_int_sdk(raw_value: object) -> Optional[int]:
    if raw_value is None:
        return None
    text = str(raw_value).strip()
    if not text:
        return None
    try:
        return int(text)
    except ValueError:
        return None


def classify_target_sdk(target_sdk: Optional[int]) -> tuple[str, str, bool, str]:
    """Map targetSdkVersion to (bucket, release_detail, is_supported, quarantine_reason)."""
    if target_sdk is None:
        return ("Quarantine", "Unknown", False, "target_sdk_missing_or_non_numeric")
    if target_sdk in TARGET_API_MAPPING:
        bucket, detail = TARGET_API_MAPPING[target_sdk]
        return (bucket, detail, True, "")
    return (
        "Quarantine",
        f"API {target_sdk}",
        False,
        f"target_sdk_out_of_range:{target_sdk}",
    )


def _parse_res_xml_fallback(raw: bytes) -> Dict[str, object]:
    """Resilient binary AXML chunk-walker for manifests with decoy chunks/tampering."""
    out: Dict[str, object] = {}
    if len(raw) < 8 or struct.unpack_from("<H", raw, 0)[0] != 0x0003:
        return out

    pos = struct.unpack_from("<H", raw, 2)[0]
    strings: List[str] = []
    res_ids: List[int] = []

    while pos + 8 <= len(raw):
        ctype, hdr_sz, chunk_sz = struct.unpack_from("<HHI", raw, pos)
        if chunk_sz < 8 or pos + chunk_sz > len(raw):
            break

        if ctype == 0x0001 and pos + 28 <= pos + chunk_sz:  # RES_STRING_POOL_TYPE
            scnt, _, flags, str_start, _ = struct.unpack_from("<IIIII", raw, pos + 8)
            is_utf8 = bool(flags & (1 << 8))
            if pos + hdr_sz + scnt * 4 <= pos + chunk_sz:
                offsets = struct.unpack_from(f"<{scnt}I", raw, pos + hdr_sz)
                base = pos + str_start
                for off in offsets:
                    p = base + off
                    if p >= pos + chunk_sz:
                        strings.append("")
                        continue
                    try:
                        if is_utf8:
                            u16_len = raw[p]
                            p += 1
                            if u16_len & 0x80:
                                p += 1
                            u8_len = raw[p]
                            p += 1
                            if u8_len & 0x80:
                                u8_len = ((u8_len & 0x7F) << 8) | raw[p]
                                p += 1
                            strings.append(raw[p : p + u8_len].decode("utf-8", errors="replace"))
                        else:
                            u16_len = struct.unpack_from("<H", raw, p)[0]
                            p += 2
                            if u16_len & 0x8000:
                                u16_len = ((u16_len & 0x7FFF) << 16) | struct.unpack_from("<H", raw, p)[0]
                                p += 2
                            strings.append(raw[p : p + u16_len * 2].decode("utf-16le", errors="replace"))
                    except Exception:
                        strings.append("")
        elif ctype == 0x0180 and hdr_sz <= chunk_sz:  # RES_XML_RESOURCE_MAP_TYPE
            cnt = (chunk_sz - hdr_sz) // 4
            res_ids = list(struct.unpack_from(f"<{cnt}I", raw, pos + hdr_sz))
        elif ctype == 0x0102 and pos + hdr_sz + 14 <= pos + chunk_sz:  # RES_XML_START_ELEMENT_TYPE
            name_idx = struct.unpack_from("<i", raw, pos + hdr_sz + 4)[0]
            tag = strings[name_idx] if 0 <= name_idx < len(strings) else ""
            if tag in ("manifest", "uses-sdk"):
                attr_start, attr_size, attr_cnt = struct.unpack_from("<HHH", raw, pos + hdr_sz + 8)
                attr_base = pos + hdr_sz + attr_start
                for i in range(attr_cnt):
                    ap = attr_base + i * attr_size
                    if ap + 20 > pos + chunk_sz or attr_size < 20:
                        break
                    _ns_i, nm_i, _raw_i, _val_sz, _, val_type, val_data = struct.unpack_from(
                        "<iiiHBBi", raw, ap
                    )
                    aname = strings[nm_i] if 0 <= nm_i < len(strings) else ""
                    rid = res_ids[nm_i] if 0 <= nm_i < len(res_ids) else 0
                    if tag == "manifest":
                        if aname == "package" and val_type == 0x03 and 0 <= val_data < len(strings):
                            out["package"] = strings[val_data]
                        elif rid == 0x0101021B:
                            out["versionCode"] = str(val_data)
                        elif rid == 0x0101021C and val_type == 0x03 and 0 <= val_data < len(strings):
                            out["versionName"] = strings[val_data]
                    elif tag == "uses-sdk":
                        if rid == 0x0101020C:
                            out["minSdkVersion"] = val_data
                        elif rid == 0x01010270:
                            out["targetSdkVersion"] = val_data

        pos += chunk_sz

    return out


def parse_apk_manifest(apk_path: Path) -> ManifestMetadata:
    """Statically parse AndroidManifest.xml from an APK file."""
    package_name = ""
    version_name = ""
    version_code = ""
    min_sdk: Optional[int] = None
    target_sdk: Optional[int] = None

    try:
        apk = APK(str(apk_path))
        package_name = (apk.get_package() or "").strip()
        version_name = (apk.get_androidversion_name() or "").strip()
        version_code_raw = apk.get_androidversion_code()
        version_code = str(version_code_raw).strip() if version_code_raw is not None else ""
        min_sdk = _parse_int_sdk(apk.get_min_sdk_version())
        target_sdk = _parse_int_sdk(apk.get_target_sdk_version())
    except Exception as exc:
        if target_sdk is None and package_name == "":
            pass
        else:
            return ManifestMetadata(
                package_name="",
                version_name="",
                version_code="",
                min_sdk_version=None,
                target_sdk_version=None,
                android_bucket="Quarantine",
                android_release_detail="ParseError",
                is_supported_target_sdk=False,
                quarantine_reason=f"manifest_parse_error:{type(exc).__name__}",
            )

    if target_sdk is None or not package_name:
        try:
            with zipfile.ZipFile(apk_path, "r") as zf:
                if "AndroidManifest.xml" in zf.namelist():
                    fb = _parse_res_xml_fallback(zf.read("AndroidManifest.xml"))
                    if not package_name and fb.get("package"):
                        package_name = str(fb["package"]).strip()
                    if not version_name and fb.get("versionName"):
                        version_name = str(fb["versionName"]).strip()
                    if not version_code and fb.get("versionCode"):
                        version_code = str(fb["versionCode"]).strip()
                    if min_sdk is None and fb.get("minSdkVersion") is not None:
                        min_sdk = _parse_int_sdk(fb["minSdkVersion"])
                    if target_sdk is None and fb.get("targetSdkVersion") is not None:
                        target_sdk = _parse_int_sdk(fb["targetSdkVersion"])
        except Exception:
            pass

    bucket, detail, supported, reason = classify_target_sdk(target_sdk)
    if not package_name and supported:
        bucket = "Quarantine"
        supported = False
        reason = "missing_package_name"

    return ManifestMetadata(
        package_name=package_name,
        version_name=version_name,
        version_code=version_code,
        min_sdk_version=min_sdk,
        target_sdk_version=target_sdk,
        android_bucket=bucket,
        android_release_detail=detail,
        is_supported_target_sdk=supported,
        quarantine_reason=reason,
    )

