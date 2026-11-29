"""Cross-skill CLI smoke tests."""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class CliSmokeTests(unittest.TestCase):
    def test_every_bundled_script_exposes_a_zero_exit_help_cli(self) -> None:
        scripts = sorted((REPO_ROOT / "skills").glob("*/scripts/*.py"))
        self.assertEqual(len(scripts), 8)
        for script in scripts:
            with self.subTest(script=script):
                proc = subprocess.run(
                    [sys.executable, str(script), "--help"],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, msg=proc.stderr)
                self.assertIn("usage:", proc.stdout.lower())


if __name__ == "__main__":
    unittest.main()
