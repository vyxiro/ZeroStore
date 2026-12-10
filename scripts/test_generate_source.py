import json
import plistlib
import tempfile
import unittest
import zipfile
from pathlib import Path

from generate_source import update_source_manifest


class GenerateSourceTests(unittest.TestCase):
    def test_updates_source_manifest_with_sha256_and_size(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ipa_path = tmp_path / "ZeroStore.ipa"
            info_plist = plistlib.dumps(
                {
                    "CFBundleDisplayName": "ZeroStore",
                    "CFBundleIdentifier": "dev.zerostore.app",
                    "CFBundleShortVersionString": "1.0.1",
                    "CFBundleVersion": "2",
                    "MinimumOSVersion": "16.0",
                }
            )
            with zipfile.ZipFile(ipa_path, "w") as zf:
                zf.writestr("Payload/ZeroStore.app/Info.plist", info_plist)

            repo_root = Path(__file__).resolve().parents[1]
            out_path = tmp_path / "source.json"
            entry = update_source_manifest(
                repo_root / "config" / "source.json",
                ipa_path,
                "https://example.com/ZeroStore.ipa",
                "Test build",
                out_path,
            )

            self.assertEqual(entry["version"], "1.0.1")
            self.assertEqual(entry["size"], ipa_path.stat().st_size)
            self.assertEqual(len(entry["sha256"]), 64)

            written = json.loads(out_path.read_text(encoding="utf-8"))
            self.assertEqual(written["apps"][0]["versions"][0]["version"], "1.0.1")


if __name__ == "__main__":
    unittest.main()
