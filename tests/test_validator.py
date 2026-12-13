"""Tests for src/validator.py and src/ml_builder.py."""

import csv
import tempfile
import unittest
from pathlib import Path

from src.ml_builder import build_ml_base_features
from src.validator import validate_outputs


class TestValidatorAndMlBuilder(unittest.TestCase):
    def test_validator_and_ml_exclusion(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            inv = t / "inventory.csv"
            mas = t / "android_static_features.csv"
            raw = t / "android_static_raw_features.csv"
            rep = t / "validation_report.csv"
            ml = t / "android_static_ml_features.csv"

            with open(inv, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["sample_id", "duplicate_group", "sha256", "apk_filename", "relative_apk_path", "apk_size_bytes", "label", "android_version", "read_ok", "error"])
                w.writerow(["id1", "g1", "a" * 64, "a.apk", "b/Android12/a.apk", 100, 0, "Android12", True, ""])
                w.writerow(["id2", "g2", "b" * 64, "b.apk", "m/Android12/b.apk", 200, 1, "Android12", True, ""])

            with open(mas, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow([
                    "sample_id", "duplicate_group", "sha256", "apk_filename", "relative_apk_path",
                    "apk_size_bytes", "label", "android_version", "extraction_status",
                    "manifest_parse_ok", "dex_parse_ok", "cert_parse_ok", "package_name",
                    "min_sdk_version", "target_sdk_version", "num_permissions", "num_classes",
                ])
                w.writerow(["id1", "g1", "a" * 64, "a.apk", "b/Android12/a.apk", 100, 0, "Android12", "ok", True, True, True, "com.a", 21, 31, 5, 100])
                w.writerow(["id2", "g2", "b" * 64, "b.apk", "m/Android12/b.apk", 200, 1, "Android12", "partial", False, True, True, "", "", "", "", 50])

            with open(raw, "w", newline="", encoding="utf-8") as f:
                w = csv.writer(f)
                w.writerow(["sample_id", "sha256", "label", "raw_permissions"])
                w.writerow(["id1", "a" * 64, 0, '["INTERNET"]'])
                w.writerow(["id2", "b" * 64, 1, "[]"])

            ok, checks = validate_outputs(inv, mas, raw, rep)
            self.assertTrue(ok, checks)

            ml_df = build_ml_base_features(mas, ml)
            for forbidden in ("sample_id", "sha256", "apk_filename", "relative_apk_path", "package_name", "android_version", "min_sdk_version"):
                self.assertNotIn(forbidden, ml_df.columns)
            self.assertIn("num_permissions", ml_df.columns)
            self.assertIn("label", ml_df.columns)


if __name__ == "__main__":
    unittest.main()

