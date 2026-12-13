"""Unit tests for src/extractors/media.py and src/extractors/native_embedded.py."""

import tempfile
import unittest
import zipfile
from pathlib import Path

from src.extractors.media import extract_media_features
from src.extractors.native_embedded import extract_native_and_embedded


class TestMediaAndNative(unittest.TestCase):
    def test_disjoint_media_counting_and_native_embedded(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            apk = Path(tmp) / "test.apk"
            with zipfile.ZipFile(apk, "w") as zf:
                zf.writestr("res/mipmap-hdpi/ic_launcher.png", b"icon")
                zf.writestr("res/mipmap-anydpi-v26/ic_launcher.xml", b"<adaptive-icon/>")
                zf.writestr("res/drawable-xhdpi/bg.9.png", b"ninepatch")
                zf.writestr("res/drawable/vector.xml", b"<vector/>")  # not counted as raster picture
                zf.writestr("assets/intro.mp4", b"video")
                zf.writestr("res/raw/alert.mp3", b"audio")
                zf.writestr("lib/arm64-v8a/libnative.so", b"elf")
                zf.writestr("lib/armeabi-v7a/libnative.so", b"elf")
                zf.writestr("assets/payload.dex", b"dex")
                zf.writestr("assets/plugin.apk", b"apk")
                zf.writestr("classes.dex", b"rootdex")

            m_feats, _, m_ok, m_err = extract_media_features(apk)
            self.assertTrue(m_ok, m_err)
            self.assertEqual(m_feats["num_icons"], 2)
            self.assertEqual(m_feats["num_pictures"], 1)  # only bg.9.png
            self.assertEqual(m_feats["num_videos"], 1)
            self.assertEqual(m_feats["num_audio_files"], 1)
            self.assertEqual(m_feats["num_assets_files"], 3)

            n_feats, n_raw, n_ok, n_err = extract_native_and_embedded(apk)
            self.assertTrue(n_ok, n_err)
            self.assertEqual(n_feats["num_native_libs"], 2)
            self.assertEqual(n_feats["num_embedded_dex"], 1)
            self.assertEqual(n_feats["num_embedded_jar_apk"], 1)
            self.assertEqual(n_feats["num_total_zip_files"], 11)
            self.assertEqual(n_raw["native_abis"], ["arm64-v8a", "armeabi-v7a"])


if __name__ == "__main__":
    unittest.main()

