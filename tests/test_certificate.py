"""Unit and integration tests for src/extractors/certificate.py."""

import math
import unittest
from pathlib import Path
from types import SimpleNamespace

from src.extractors.certificate import extract_certificate_features

SAMPLE_BENIGN_APK = Path(
    "/media/pranav/HP P900/apks/b/Android12/00A0A73DA010CEDEC0AF39CF34665BF003B9BA4DD55C599836D1EA0E42AA75C6.apk"
)


class TestCertificateExtractor(unittest.TestCase):
    def test_unsigned_apk_is_not_parse_failure(self) -> None:
        fake_unsigned = SimpleNamespace(
            is_signed=lambda: False,
            is_signed_v1=lambda: False,
            is_signed_v2=lambda: False,
            is_signed_v3=lambda: False,
            get_certificates=lambda: [],
        )
        feats, raw, ok, err = extract_certificate_features(fake_unsigned)
        self.assertTrue(ok, err)
        self.assertEqual(feats["cert_status"], "unsigned")
        self.assertFalse(feats["is_signed"])
        self.assertEqual(feats["num_certificates"], 0)
        self.assertTrue(math.isnan(feats["cert_validity_days"]))
        self.assertIsNone(raw["raw_cert_sha256"])

    def test_certificate_parse_failure_sets_parse_failed(self) -> None:
        def _boom():
            raise RuntimeError("corrupt signature block")

        fake_broken = SimpleNamespace(
            is_signed=_boom,
            is_signed_v1=lambda: False,
            is_signed_v2=lambda: False,
            is_signed_v3=lambda: False,
            get_certificates=lambda: [],
        )
        feats, _, ok, err = extract_certificate_features(fake_broken)
        self.assertFalse(ok)
        self.assertEqual(feats["cert_status"], "parse_failed")
        self.assertTrue(math.isnan(feats["num_certificates"]))
        self.assertIn("RuntimeError", err)

    def test_real_signed_apk_certificate(self) -> None:
        if not SAMPLE_BENIGN_APK.exists():
            self.skipTest("Sample APK not available")
        from androguard.core.apk import APK

        a = APK(str(SAMPLE_BENIGN_APK))
        feats, raw, ok, err = extract_certificate_features(a)
        self.assertTrue(ok, err)
        self.assertEqual(feats["cert_status"], "signed")
        self.assertTrue(feats["is_signed"])
        self.assertGreaterEqual(feats["num_certificates"], 1)
        self.assertTrue(bool(raw["raw_cert_sha256"]))


if __name__ == "__main__":
    unittest.main()

