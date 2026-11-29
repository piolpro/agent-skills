"""Tests for skills/test-gap-finder/scripts/find_test_gaps.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "test-gap-finder" / "scripts" / "find_test_gaps.py"


class FindTestGapsTests(unittest.TestCase):
    def test_polyglot_gap_detection_rust_inline_tests_and_smells(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "src").mkdir()
            (root / "tests").mkdir()

            # Tested Python file
            (root / "src" / "math_ops.py").write_text(
                "def add(a, b):\n    return a + b\n", encoding="utf-8"
            )
            # Untested complex Python file
            (root / "src" / "billing.py").write_text(
                "def compute_tax(amount, region, exempt=False):\n"
                "    if exempt or amount <= 0:\n"
                "        return 0\n"
                "    if region == 'EU':\n"
                "        return amount * 0.2\n"
                "    elif region == 'US':\n"
                "        return amount * 0.08\n"
                "    return amount * 0.1\n",
                encoding="utf-8",
            )
            # Python test with a good test + skipped test + assertion-free test
            (root / "tests" / "test_math_ops.py").write_text(
                "import pytest\n"
                "from src.math_ops import add\n\n"
                "def test_add():\n"
                "    assert add(1, 2) == 3\n\n"
                "@pytest.mark.skip(reason='flaky')\n"
                "def test_skipped():\n"
                "    assert True\n\n"
                "def test_no_assert():\n"
                "    add(1, 2)\n",
                encoding="utf-8",
            )

            # Rust file WITH inline #[cfg(test)] should be counted as tested!
            (root / "src" / "parser.rs").write_text(
                "pub fn parse(x: &str) -> bool { !x.is_empty() }\n"
                "#[cfg(test)]\nmod tests {\n    #[test]\n    fn it_works() { assert!(super::parse(\"a\")); }\n}\n",
                encoding="utf-8",
            )

            # TypeScript test with .only smell
            (root / "src" / "ui.test.ts").write_text(
                "it.only('focused test', () => { expect(1).toBe(1); });\n",
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--path", str(root), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(proc.stdout)

            untested_paths = [u["path"] for u in data["untested_top"]]
            self.assertEqual(untested_paths, ["src/billing.py"])
            self.assertGreater(data["untested_top"][0]["branches"], 2)

            tested_paths = {t["path"] for t in data["tested_modules"]}
            self.assertIn("src/math_ops.py", tested_paths)
            self.assertIn("src/parser.rs", tested_paths)

            smell_ids = {s["rule_id"] for s in data["test_smells"]}
            self.assertIn("TEST_FOCUSED_ONLY", smell_ids)
            self.assertIn("TEST_SKIPPED", smell_ids)
            self.assertIn("TEST_NO_ASSERTION", smell_ids)

    def test_repo_self_scan_all_skill_scripts_have_tests_and_zero_smells(self) -> None:
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--path", str(REPO_ROOT), "--json"],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["summary"]["untested_modules"], 0, msg=data["untested_top"])
        self.assertEqual(data["summary"]["test_smells_found"], 0, msg=data["test_smells"])

    def test_runtime_skip_after_assertion_still_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "tests").mkdir()
            (root / "tests" / "test_runtime_skip.py").write_text(
                "import pytest\n\n"
                "def test_partial():\n"
                "    assert 1 == 1\n"
                "    pytest.skip('incomplete')\n",
                encoding="utf-8",
            )
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--path", str(root), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertIn("TEST_SKIPPED", {s["rule_id"] for s in data["test_smells"]})


if __name__ == "__main__":
    unittest.main()
