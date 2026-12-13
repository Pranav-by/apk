"""Unit tests for src/inventory.py (Task 4B)."""

import csv
import hashlib
import os
import tempfile
import unittest
from pathlib import Path

from src.inventory import (
    audit_duplicates,
    compute_streaming_sha256,
    discover_apks,
    make_sample_id,
    run_inventory,
)


class TestInventory(unittest.TestCase):
    def test_streaming_sha256_matches_hashlib(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "sample.apk"
            payload = os.urandom(1024 * 128 + 13)
            p.write_bytes(payload)
            expected = hashlib.sha256(payload).hexdigest()
            actual = compute_streaming_sha256(p, chunk_size=4096)
            self.assertEqual(actual, expected)

    def test_stable_sample_ids_across_runs(self) -> None:
        id1 = make_sample_id("b/Android12/app.apk")
        id2 = make_sample_id("b\\Android12\\app.apk")
        id3 = make_sample_id("m/Android12/app.apk")
        self.assertEqual(id1, id2)
        self.assertNotEqual(id1, id3)

    def test_duplicates_cross_class_and_empty_handling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            b12 = root / "b" / "Android12"
            b13 = root / "b" / "Android13"
            m12 = root / "m" / "Android12"
            m14 = root / "m" / "Android14"
            out = root / "outputs"
            for d in (b12, b13, m12, m14):
                d.mkdir(parents=True)

            # Intra-benign duplicate
            (b12 / "a.apk").write_bytes(b"BENIGN_DUP")
            (b13 / "a_copy.apk").write_bytes(b"BENIGN_DUP")
            # Intra-malware duplicate
            (m12 / "x.apk").write_bytes(b"MAL_DUP")
            (m14 / "x_copy.apk").write_bytes(b"MAL_DUP")
            # Cross-class duplicate
            (b12 / "shared.apk").write_bytes(b"CROSS_CLASS")
            (m12 / "shared_m.apk").write_bytes(b"CROSS_CLASS")
            # Empty file + non-apk ignored
            (b12 / "empty.apk").write_bytes(b"")
            (b12 / "notes.txt").write_text("ignore me", encoding="utf-8")

            summary = run_inventory(root, root / "b", root / "m", out)
            self.assertEqual(summary["total_records"], 7)
            self.assertEqual(summary["benign_count"], 4)
            self.assertEqual(summary["malware_count"], 3)
            self.assertEqual(summary["empty_count"], 1)
            self.assertEqual(summary["intra_benign_groups"], 1)
            self.assertEqual(summary["intra_malware_groups"], 1)
            self.assertEqual(summary["cross_class_conflict_groups"], 1)
            self.assertEqual(summary["sample_id_collisions"], 0)

            with open(out / "inventory.csv", newline="", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 7)
            versions = {r["apk_filename"]: (r["label"], r["android_version"], r["apk_size_bytes"]) for r in rows}
            self.assertEqual(versions["a_copy.apk"], ("0", "Android13", "10"))
            self.assertEqual(versions["x_copy.apk"], ("1", "Android14", "7"))
            self.assertEqual(versions["empty.apk"], ("0", "Android12", "0"))

    def test_missing_directories_do_not_crash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            records = discover_apks(root, root / "missing_b", root / "missing_m")
            self.assertEqual(records, [])
            dups, summary = audit_duplicates(records)
            self.assertEqual(dups, [])
            self.assertEqual(summary["total_records"], 0)


if __name__ == "__main__":
    unittest.main()

