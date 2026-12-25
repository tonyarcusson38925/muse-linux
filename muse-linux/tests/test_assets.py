import tempfile
import unittest
from pathlib import Path

from muse_linux.assets import extract_from_extracted_dir


class TestAssets(unittest.TestCase):
    def test_extract_from_extracted_windows_dir(self):
        win_dir = Path(__file__).resolve().parents[2] / "extracted" / "windows"
        if not win_dir.is_dir():
            self.skipTest("extracted/windows not present")
        with tempfile.TemporaryDirectory() as tmp:
            bundle = extract_from_extracted_dir(win_dir, Path(tmp))
            self.assertTrue(bundle.is_valid)
            self.assertTrue(bundle.metaconfig_json.is_file())
            self.assertIn("clientParameters", bundle.load_metaconfig())
            zh = bundle.load_i18n("zh_CN")
            self.assertIsInstance(zh, dict)
            self.assertNotIn("zh_CN", zh)
            self.assertGreater(len(zh), 5000)
            self.assertTrue(bundle.has_web_i18n)
            self.assertTrue(any(bundle.fonts_dir.glob("*.ttf")))

    def test_extract_from_extracted_macos_dir(self):
        mac_dir = Path(__file__).resolve().parents[2] / "extracted" / "macos"
        if not mac_dir.is_dir():
            self.skipTest("extracted/macos not present")
        with tempfile.TemporaryDirectory() as tmp:
            bundle = extract_from_extracted_dir(mac_dir, Path(tmp))
            self.assertTrue(bundle.is_valid)
            self.assertIn("clientParameters", bundle.load_metaconfig())


if __name__ == "__main__":
    unittest.main()
