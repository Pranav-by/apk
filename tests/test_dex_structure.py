"""Unit tests for src/extractors/dex_structure.py (Task 4C)."""

import math
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from src.extractors.dex_structure import (
    DEX_HEADER_SIZE,
    DexParseError,
    extract_dex_structure,
    parse_dex_bytes,
)


def _encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def build_synthetic_dex(
    strings: list[str],
    types: list[str],
    method_ids: list[tuple[int, int, int]],
    class_defs: list[tuple[int, tuple[int, int] | None]],
) -> bytes:
    """Build a minimal valid DEX 035 binary buffer for unit tests."""
    # Layout: header (112) | string_ids | type_ids | method_ids | class_defs | data
    string_ids_off = DEX_HEADER_SIZE
    type_ids_off = string_ids_off + len(strings) * 4
    method_ids_off = type_ids_off + len(types) * 4
    class_defs_off = method_ids_off + len(method_ids) * 8
    data_off = class_defs_off + len(class_defs) * 32

    data = bytearray()
    string_offs: list[int] = []
    for s in strings:
        string_offs.append(data_off + len(data))
        raw = s.encode("utf-8")
        data.extend(_encode_uleb128(len(s)))
        data.extend(raw)
        data.append(0)

    class_data_offs: list[int] = []
    for _cidx, counts in class_defs:
        if counts is None:
            class_data_offs.append(0)
        else:
            class_data_offs.append(data_off + len(data))
            direct_cnt, virtual_cnt = counts
            data.extend(_encode_uleb128(0))  # static_fields_size
            data.extend(_encode_uleb128(0))  # instance_fields_size
            data.extend(_encode_uleb128(direct_cnt))
            data.extend(_encode_uleb128(virtual_cnt))

    file_size = data_off + len(data)
    buf = bytearray(data_off)
    buf[0:8] = b"dex\n035\x00"
    struct.pack_into("<III", buf, 32, file_size, DEX_HEADER_SIZE, 0x12345678)
    struct.pack_into("<II", buf, 56, len(strings), string_ids_off if strings else 0)
    struct.pack_into("<II", buf, 64, len(types), type_ids_off if types else 0)
    struct.pack_into("<II", buf, 88, len(method_ids), method_ids_off if method_ids else 0)
    struct.pack_into("<II", buf, 96, len(class_defs), class_defs_off if class_defs else 0)

    for i, off in enumerate(string_offs):
        struct.pack_into("<I", buf, string_ids_off + i * 4, off)
    for i, sidx in enumerate(range(len(types))):
        struct.pack_into("<I", buf, type_ids_off + i * 4, sidx)
    for i, (cidx, pidx, nidx) in enumerate(method_ids):
        struct.pack_into("<HHI", buf, method_ids_off + i * 8, cidx, pidx, nidx)
    for i, ((cidx, _counts), cdoff) in enumerate(zip(class_defs, class_data_offs)):
        struct.pack_into("<I", buf, class_defs_off + i * 32, cidx)
        struct.pack_into("<I", buf, class_defs_off + i * 32 + 24, cdoff)

    buf.extend(data)
    return bytes(buf)


class TestDexStructure(unittest.TestCase):
    def test_synthetic_dex_defined_vs_referenced_methods(self) -> None:
        # 2 classes: 1 app class (1 direct + 2 virtual = 3 defined methods),
        # plus 2 external method_ids => 5 total method_ids vs 3 defined methods.
        strings = ["Lcom/example/A;", "Ljava/lang/Object;", "foo", "bar", "baz"]
        types = ["Lcom/example/A;", "Ljava/lang/Object;"]
        method_ids = [
            (0, 0, 2),
            (0, 0, 3),
            (0, 0, 4),
            (1, 0, 2),  # external
            (1, 0, 3),  # external
        ]
        class_defs = [(0, (1, 2))]
        dex_buf = build_synthetic_dex(strings, types, method_ids, class_defs)
        tbl = parse_dex_bytes(dex_buf)
        self.assertEqual(tbl.version, "035")
        self.assertEqual(tbl.num_classes, 1)
        self.assertEqual(tbl.num_defined_methods, 3)
        self.assertEqual(tbl.num_method_ids, 5)
        self.assertEqual(tbl.num_strings, 5)

    def test_multidex_and_no_dex_apk(self) -> None:
        dex1 = build_synthetic_dex(["La;", "m1"], ["La;"], [(0, 0, 1)], [(0, (1, 0))])
        dex2 = build_synthetic_dex(["Lb;", "m2", "m3"], ["Lb;"], [(0, 0, 1), (0, 0, 2)], [(0, (1, 1))])
        with tempfile.TemporaryDirectory() as tmp:
            apk_multi = Path(tmp) / "multi.apk"
            with zipfile.ZipFile(apk_multi, "w") as zf:
                zf.writestr("classes.dex", dex1)
                zf.writestr("classes2.dex", dex2)
            feats, tbls, ok, err = extract_dex_structure(apk_multi)
            self.assertTrue(ok, err)
            self.assertEqual(len(tbls), 2)
            self.assertEqual(feats["num_dex_files"], 2)
            self.assertEqual(feats["num_classes"], 2)
            self.assertEqual(feats["num_defined_methods"], 3)
            self.assertEqual(feats["num_method_ids"], 3)
            self.assertEqual(feats["num_strings"], 5)

            apk_empty = Path(tmp) / "nodex.apk"
            with zipfile.ZipFile(apk_empty, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"dummy")
            feats2, tbls2, ok2, _ = extract_dex_structure(apk_empty)
            self.assertTrue(ok2)
            self.assertEqual(feats2["num_dex_files"], 0)
            self.assertEqual(tbls2, [])

    def test_malformed_and_truncated_dex_fail_safely(self) -> None:
        for bad in [b"", b"dex\n035\x00short", b"BAD\n035\x00" + b"\x00" * 120]:
            with self.assertRaises(DexParseError):
                parse_dex_bytes(bad)

        with tempfile.TemporaryDirectory() as tmp:
            bad_apk = Path(tmp) / "bad.apk"
            with zipfile.ZipFile(bad_apk, "w") as zf:
                zf.writestr("classes.dex", b"dex\n035\x00" + b"\x00" * 120)
            feats, _, ok, err = extract_dex_structure(bad_apk)
            self.assertFalse(ok)
            self.assertTrue(len(err) > 0)
            self.assertTrue(math.isnan(feats["num_classes"]))


if __name__ == "__main__":
    unittest.main()

