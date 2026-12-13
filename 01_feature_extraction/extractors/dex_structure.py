"""Task 4C: Safe, lightweight binary DEX parser for structural counts and table extraction."""

from __future__ import annotations

import math
import re
import struct
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEX_HEADER_SIZE = 112
MAX_SINGLE_DEX_BYTES = 256 * 1024 * 1024  # 256 MB safety cap per DEX entry
_DEX_NAME_RE = re.compile(r"^classes(\d*)\.dex$")
_DEX_VERSION_RE = re.compile(rb"^[0-9]{3}\x00$")


class DexParseError(ValueError):
    """Raised when a DEX buffer is truncated, malformed, or out of bounds."""


@dataclass
class DexTables:
    """Lightweight parsed DEX metadata and tables for downstream extractors."""
    version: str
    file_size: int
    strings: list[str] = field(default_factory=list)
    types: list[str] = field(default_factory=list)
    defined_class_type_idxs: set[int] = field(default_factory=set)
    method_ids: list[tuple[int, str]] = field(default_factory=list)  # (class_idx, method_name)
    num_classes: int = 0
    num_defined_methods: int = 0
    num_method_ids: int = 0
    num_strings: int = 0
    short_class_count: int = 0


def read_uleb128(buf: bytes, off: int, limit: int | None = None) -> tuple[int, int]:
    """Safely decode an unsigned LEB128 integer (max 5 bytes)."""
    end = len(buf) if limit is None else min(limit, len(buf))
    val = 0
    shift = 0
    for _ in range(5):
        if off >= end:
            raise DexParseError(f"Truncated ULEB128 at offset {off}")
        b = buf[off]
        off += 1
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, off
        shift += 7
    raise DexParseError(f"Overlong ULEB128 at offset {off}")


def _decode_mutf8_string(buf: bytes, string_data_off: int) -> str:
    """Decode a DEX string_data_item (ULEB128 utf16_size + null-terminated MUTF-8)."""
    if string_data_off < DEX_HEADER_SIZE or string_data_off >= len(buf):
        raise DexParseError(f"Invalid string_data_off={string_data_off}")
    _, p = read_uleb128(buf, string_data_off)
    nul = buf.find(b"\x00", p)
    if nul == -1:
        raise DexParseError(f"Unterminated string at offset {p}")
    return buf[p:nul].decode("utf-8", errors="replace")


def _check_section(name: str, count: int, off: int, item_size: int, file_size: int) -> None:
    if count == 0:
        return
    if off < DEX_HEADER_SIZE or off >= file_size:
        raise DexParseError(f"{name} offset {off} out of bounds (file_size={file_size})")
    end = off + count * item_size
    if end > file_size:
        raise DexParseError(f"{name} section [{off}, {end}) exceeds file_size={file_size}")


def parse_dex_bytes(buf: bytes, extract_tables: bool = True) -> DexTables:
    """Safely parse a single DEX buffer and validate header & section bounds."""
    n = len(buf)
    if n < DEX_HEADER_SIZE:
        raise DexParseError(f"Buffer too small for DEX header: {n} bytes")
    if n > MAX_SINGLE_DEX_BYTES:
        raise DexParseError(f"DEX exceeds safety size limit: {n} bytes")

    if buf[:4] != b"dex\n":
        raise DexParseError(f"Invalid DEX magic: {buf[:4]!r}")
    if not _DEX_VERSION_RE.match(buf[4:8]):
        raise DexParseError(f"Invalid DEX version bytes: {buf[4:8]!r}")
    version = buf[4:7].decode("ascii")

    file_size, header_size, endian_tag = struct.unpack_from("<III", buf, 32)
    if header_size != DEX_HEADER_SIZE:
        raise DexParseError(f"Invalid header_size={header_size}, expected {DEX_HEADER_SIZE}")
    if endian_tag != 0x12345678:
        raise DexParseError(f"Unsupported endian_tag=0x{endian_tag:08x}")
    if file_size < DEX_HEADER_SIZE or file_size > n:
        raise DexParseError(f"Invalid DEX file_size={file_size} vs buffer len={n}")

    string_ids_size, string_ids_off = struct.unpack_from("<II", buf, 56)
    type_ids_size, type_ids_off = struct.unpack_from("<II", buf, 64)
    method_ids_size, method_ids_off = struct.unpack_from("<II", buf, 88)
    class_defs_size, class_defs_off = struct.unpack_from("<II", buf, 96)

    _check_section("string_ids", string_ids_size, string_ids_off, 4, file_size)
    _check_section("type_ids", type_ids_size, type_ids_off, 4, file_size)
    _check_section("method_ids", method_ids_size, method_ids_off, 8, file_size)
    _check_section("class_defs", class_defs_size, class_defs_off, 32, file_size)

    tables = DexTables(
        version=version,
        file_size=file_size,
        num_classes=class_defs_size,
        num_method_ids=method_ids_size,
        num_strings=string_ids_size,
    )

    if extract_tables:
        strings: list[str] = []
        for i in range(string_ids_size):
            str_off = struct.unpack_from("<I", buf, string_ids_off + i * 4)[0]
            strings.append(_decode_mutf8_string(buf, str_off))
        tables.strings = strings

        types: list[str] = []
        for i in range(type_ids_size):
            desc_idx = struct.unpack_from("<I", buf, type_ids_off + i * 4)[0]
            if desc_idx >= string_ids_size:
                raise DexParseError(f"type_id[{i}] descriptor_idx={desc_idx} >= {string_ids_size}")
            types.append(strings[desc_idx])
        tables.types = types

        method_ids: list[tuple[int, str]] = []
        for i in range(method_ids_size):
            class_idx, _proto_idx, name_idx = struct.unpack_from("<HHI", buf, method_ids_off + i * 8)
            if class_idx >= type_ids_size or name_idx >= string_ids_size:
                raise DexParseError(f"method_id[{i}] out of bounds")
            method_ids.append((class_idx, strings[name_idx]))
        tables.method_ids = method_ids

    defined_methods = 0
    short_classes = 0
    defined_class_idxs: set[int] = set()

    for i in range(class_defs_size):
        base = class_defs_off + i * 32
        class_idx = struct.unpack_from("<I", buf, base)[0]
        class_data_off = struct.unpack_from("<I", buf, base + 24)[0]
        if class_idx >= type_ids_size:
            raise DexParseError(f"class_def[{i}] class_idx={class_idx} >= {type_ids_size}")
        defined_class_idxs.add(class_idx)

        if extract_tables:
            desc = tables.types[class_idx]
            simple = desc.rsplit("/", 1)[-1].rstrip(";")
            if 0 < len(simple) <= 2:
                short_classes += 1

        if class_data_off != 0:
            if class_data_off < DEX_HEADER_SIZE or class_data_off >= file_size:
                raise DexParseError(f"Invalid class_data_off={class_data_off}")
            p = class_data_off
            _, p = read_uleb128(buf, p, file_size)  # static_fields_size
            _, p = read_uleb128(buf, p, file_size)  # instance_fields_size
            direct_sz, p = read_uleb128(buf, p, file_size)
            virtual_sz, p = read_uleb128(buf, p, file_size)
            defined_methods += direct_sz + virtual_sz

    tables.defined_class_type_idxs = defined_class_idxs
    tables.num_defined_methods = defined_methods
    tables.short_class_count = short_classes
    return tables


def extract_dex_structure(
    apk_path: Path,
    apk_size_bytes: int | None = None,
    extract_tables: bool = True,
) -> tuple[dict[str, Any], list[DexTables], bool, str]:
    """Extract DEX structural features from an APK archive safely."""
    empty_feats: dict[str, Any] = {
        "num_dex_files": math.nan,
        "total_dex_size_bytes": math.nan,
        "dex_to_apk_size_ratio": math.nan,
        "num_classes": math.nan,
        "num_defined_methods": math.nan,
        "num_method_ids": math.nan,
        "num_strings": math.nan,
        "avg_methods_per_class": math.nan,
        "pct_short_class_names": math.nan,
    }
    parsed_tables: list[DexTables] = []

    try:
        apk_sz = apk_size_bytes if apk_size_bytes is not None else apk_path.stat().st_size
        with zipfile.ZipFile(apk_path, "r") as zf:
            dex_infos = sorted(
                (info for info in zf.infolist() if _DEX_NAME_RE.match(info.filename)),
                key=lambda info: info.filename,
            )
            if not dex_infos:
                feats = {
                    "num_dex_files": 0,
                    "total_dex_size_bytes": 0,
                    "dex_to_apk_size_ratio": 0.0 if apk_sz > 0 else math.nan,
                    "num_classes": 0,
                    "num_defined_methods": 0,
                    "num_method_ids": 0,
                    "num_strings": 0,
                    "avg_methods_per_class": math.nan,
                    "pct_short_class_names": math.nan,
                }
                return feats, [], True, ""

            total_dex_bytes = 0
            total_classes = 0
            total_defined_methods = 0
            total_method_ids = 0
            total_strings = 0
            total_short_classes = 0

            for info in dex_infos:
                if info.file_size > MAX_SINGLE_DEX_BYTES:
                    raise DexParseError(f"{info.filename} exceeds max size ({info.file_size} bytes)")
                buf = zf.read(info.filename)
                tbl = parse_dex_bytes(buf, extract_tables=extract_tables)
                parsed_tables.append(tbl)
                total_dex_bytes += tbl.file_size
                total_classes += tbl.num_classes
                total_defined_methods += tbl.num_defined_methods
                total_method_ids += tbl.num_method_ids
                total_strings += tbl.num_strings
                total_short_classes += tbl.short_class_count

            feats = {
                "num_dex_files": len(parsed_tables),
                "total_dex_size_bytes": total_dex_bytes,
                "dex_to_apk_size_ratio": round(total_dex_bytes / apk_sz, 6) if apk_sz > 0 else math.nan,
                "num_classes": total_classes,
                "num_defined_methods": total_defined_methods,
                "num_method_ids": total_method_ids,
                "num_strings": total_strings,
                "avg_methods_per_class": round(total_defined_methods / total_classes, 4) if total_classes > 0 else math.nan,
                "pct_short_class_names": round(total_short_classes / total_classes, 6) if (extract_tables and total_classes > 0) else math.nan,
            }
            return feats, parsed_tables, True, ""
    except (DexParseError, zipfile.BadZipFile, OSError, struct.error, KeyError) as exc:
        return empty_feats, [], False, f"{type(exc).__name__}: {exc}"

