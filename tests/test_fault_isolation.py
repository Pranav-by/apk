"""Tests for independent module failure isolation and NaN-vs-0 missingness."""

import math
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from src.aggregator import extract_single_apk
from tests.test_dex_structure import build_synthetic_dex


class TestFaultIsolation(unittest.TestCase):
    def test_certificate_failure_does_not_block_dex_or_media(self) -> None:
        dex_buf = build_synthetic_dex(["La;", "m1"], ["La;"], [(0, 0, 1)], [(0, (1, 0))])
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "sample.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("classes.dex", dex_buf)
                zf.writestr("res/mipmap-hdpi/ic.png", b"img")

            inv_rec = {
                "sample_id": "abc123",
                "duplicate_group": "def456",
                "sha256": "0" * 64,
                "apk_filename": "sample.apk",
                "relative_apk_path": "b/Android12/sample.apk",
                "apk_size_bytes": apk.stat().st_size,
                "label": 0,
                "android_version": "Android12",
            }
            with (
                patch("androguard.core.apk.APK", return_value=object()),
                patch(
                    "src.aggregator.extract_certificate_features",
                    return_value=({"cert_status": "parse_failed", "num_certificates": math.nan}, {}, False, "CertBoom"),
                ),
                patch(
                    "src.aggregator.extract_manifest_features",
                    return_value=({"package_name": "com.ok", "num_permissions": 3}, {}, True, ""),
                ),
            ):
                master, raw, errs = extract_single_apk(apk, inventory_record=inv_rec)

            self.assertEqual(master["extraction_status"], "partial")
            self.assertFalse(master["cert_parse_ok"])
            self.assertTrue(master["dex_parse_ok"])
            self.assertTrue(master["media_parse_ok"])
            self.assertEqual(master["num_classes"], 1)
            self.assertEqual(master["num_icons"], 1)
            self.assertTrue(math.isnan(master["num_certificates"]))
            self.assertEqual(len(errs), 1)
            self.assertEqual(errs[0]["module"], "certificate")


if __name__ == "__main__":
    unittest.main()

