"""Unit and integration tests for src/extractors/manifest.py."""

import math
import unittest
from pathlib import Path
from types import SimpleNamespace
from lxml import etree

from src.extractors.manifest import extract_manifest_features

SAMPLE_BENIGN_APK = Path(
    "/media/pranav/HP P900/apks/b/Android12/00A0A73DA010CEDEC0AF39CF34665BF003B9BA4DD55C599836D1EA0E42AA75C6.apk"
)


class TestManifestExtractor(unittest.TestCase):
    def test_synthetic_manifest_permissions_sdk23_and_explicit_flags(self) -> None:
        xml_str = """
        <manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.test.app">
          <uses-permission android:name="android.permission.INTERNET"/>
          <uses-permission-sdk-23 android:name="android.permission.CAMERA"/>
          <uses-feature android:name="android.hardware.camera"/>
          <application android:debuggable="true" android:allowBackup="false">
            <activity android:name=".MainActivity" android:exported="true">
              <intent-filter>
                <action android:name="android.intent.action.MAIN"/>
                <category android:name="android.intent.category.LAUNCHER"/>
              </intent-filter>
            </activity>
            <service android:name=".BgService" android:exported="false" android:permission="com.test.PERM"/>
            <meta-data android:name="api_key" android:value="123"/>
          </application>
        </manifest>
        """
        xml = etree.fromstring(xml_str.encode("utf-8"))
        fake_apk = SimpleNamespace(
            get_android_manifest_xml=lambda: xml,
            get_package=lambda: "com.test.app",
            get_activities=lambda: [".MainActivity"],
            get_services=lambda: [".BgService"],
            get_receivers=lambda: [],
            get_providers=lambda: [],
            get_permissions=lambda: ["android.permission.INTERNET"],
            get_declared_permissions=lambda: [],
            get_features=lambda: ["android.hardware.camera"],
            get_min_sdk_version=lambda: "21",
            get_target_sdk_version=lambda: "33",
            get_androidversion_code=lambda: "10",
            get_androidversion_name=lambda: "1.0.0",
        )
        feats, raw, ok, err = extract_manifest_features(fake_apk)
        self.assertTrue(ok, err)
        self.assertEqual(feats["package_name"], "com.test.app")
        self.assertEqual(feats["num_permissions"], 2)  # INTERNET + sdk-23 CAMERA
        self.assertEqual(feats["num_dangerous_permissions"], 1)
        self.assertEqual(feats["num_exported_activities_explicit"], 1)
        self.assertEqual(feats["num_exported_services_explicit"], 0)
        self.assertEqual(feats["num_component_permissions"], 1)
        self.assertTrue(feats["is_debuggable"])
        self.assertFalse(feats["allow_backup_explicit"])
        self.assertTrue(math.isnan(feats["uses_cleartext_traffic_explicit"]))
        self.assertIn("android.permission.CAMERA", raw["raw_permissions"])

    def test_real_sample_apk_manifest(self) -> None:
        if not SAMPLE_BENIGN_APK.exists():
            self.skipTest("Sample APK not available")
        from androguard.core.apk import APK

        a = APK(str(SAMPLE_BENIGN_APK))
        feats, raw, ok, err = extract_manifest_features(a)
        self.assertTrue(ok, err)
        self.assertEqual(feats["package_name"], "com.truckstop.mobile")
        self.assertGreater(feats["num_activities"], 0)
        self.assertGreater(feats["num_permissions"], 0)


if __name__ == "__main__":
    unittest.main()

