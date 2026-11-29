"""Tests for skills/git-bisect-debug/scripts/bug_context.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "git-bisect-debug" / "scripts" / "bug_context.py"


def _git(repo: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")
    return proc.stdout.strip()


class BugContextTests(unittest.TestCase):
    def test_bisect_plan_hotspots_and_dirty_tree_warning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Test")
            _git(repo, "config", "user.email", "test@example.com")

            (repo / "src").mkdir()
            for i in range(1, 6):
                (repo / "src" / "core.py").write_text(f"VAL = {i}\n", encoding="utf-8")
                if i == 3:
                    (repo / "package.json").write_text('{"name":"demo","version":"1.0.0"}\n', encoding="utf-8")
                _git(repo, "add", ".")
                _git(repo, "commit", "-m", f"commit {i}")
                if i == 1:
                    _git(repo, "tag", "v1.0.0")

            # Clean check first
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo), "--good", "v1.0.0", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(proc.stdout)
            self.assertTrue(data["readiness"]["bisect_ready"])
            self.assertEqual(data["bisect_plan"]["commits_in_range"], 4)
            self.assertEqual(data["bisect_plan"]["estimated_bisect_steps"], 2)
            self.assertTrue(data["bisect_plan"]["good_is_ancestor_of_bad"])
            self.assertEqual(data["hotspots"][0]["path"], "src/core.py")
            self.assertTrue(any(c["touches_deps_or_ci"] for c in data["recent_commits"]))

            # Dirty working tree should set bisect_ready=False
            (repo / "src" / "core.py").write_text("VAL = 999\n", encoding="utf-8")
            proc_dirty = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo), "--path", "src/core.py", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_dirty.returncode, 0)
            dirty_data = json.loads(proc_dirty.stdout)
            self.assertFalse(dirty_data["readiness"]["bisect_ready"])
            self.assertEqual(dirty_data["readiness"]["dirty_file_count"], 1)

    def test_empty_repo_and_invalid_ref_errors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo)],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("no commits", proc.stderr.lower())


if __name__ == "__main__":
    unittest.main()
