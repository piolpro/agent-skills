import subprocess
import sys
import unittest
from pathlib import Path


class ReleaseVersionTests(unittest.TestCase):
    def test_invalid_prerelease_and_malformed_overrides_are_rejected(self):
        repo = Path(__file__).resolve().parents[1]
        script = repo / "skills/release-changelog/scripts/release_notes.py"
        for version in ("vv1.0.0", "1.2.3-rc.01", "abc", ""):
            with self.subTest(version=version):
                run = subprocess.run([sys.executable, str(script), "--repo", str(repo),
                                      "--version", version], capture_output=True, text=True)
                self.assertEqual(run.returncode, 2)
                self.assertIn("--version", run.stderr)
        valid = subprocess.run([sys.executable, str(script), "--repo", str(repo),
                                "--version", "v1.2.3-rc.1+build.01", "--json"],
                               capture_output=True, text=True)
        self.assertEqual(valid.returncode, 0, valid.stderr)
