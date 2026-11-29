"""Tests for skills/release-changelog/scripts/release_notes.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "release-changelog" / "scripts" / "release_notes.py"


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")


class ReleaseNotesTests(unittest.TestCase):
    def test_semver_sorting_pre_1_0_breaking_and_manifest_drift(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Release Bot")
            _git(repo, "config", "user.email", "bot@example.com")

            (repo / "package.json").write_text('{"name":"demo","version":"0.9.0"}\n', encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat: initial")
            _git(repo, "tag", "v0.9.0")

            # Add v0.10.0 to ensure numeric SemVer sort picks v0.10.0 over v0.9.0
            (repo / "app.txt").write_text("v10\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "fix: minor patch")
            _git(repo, "tag", "v0.10.0")

            # Breaking commit on 0.10.0 should bump minor -> 0.11.0 (unless --graduate-v1)
            (repo / "app.txt").write_text("breaking\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat(api)!: rename response payload (#42)")

            (repo / "app.txt").write_text("fixed\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "fix(parser): handle empty body (#43)")

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo), "--date", "2026-11-29", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, msg=proc.stderr)
            data = json.loads(proc.stdout)
            self.assertEqual(data["previous_tag"], "v0.10.0")
            self.assertEqual(data["target_version"], "0.11.0")
            self.assertEqual(data["target_tag"], "v0.11.0")
            self.assertEqual(data["recommended_bump"], "minor")
            self.assertEqual(data["breaking_count"], 1)
            self.assertEqual(data["commit_count"], 2)
            # package.json is still 0.9.0 while latest tag is v0.10.0 -> drift warning!
            self.assertTrue(any("package.json" in w for w in data["drift_warnings"]))
            self.assertIn("### Breaking Changes", data["changelog_markdown"])
            self.assertIn("### Fixed", data["changelog_markdown"])

            # With --graduate-v1, breaking change on 0.x.y bumps to 1.0.0
            proc_v1 = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo), "--graduate-v1", "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_v1.returncode, 0)
            data_v1 = json.loads(proc_v1.stdout)
            self.assertEqual(data_v1["target_version"], "1.0.0")
            self.assertEqual(data_v1["recommended_bump"], "major")

    def test_post_1_0_breaking_footer_bumps_major(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Release Bot")
            _git(repo, "config", "user.email", "bot@example.com")

            (repo / "VERSION").write_text("1.2.3\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "chore: release 1.2.3")
            _git(repo, "tag", "1.2.3")  # no 'v' prefix -> preserved!

            (repo / "lib.py").write_text("x = 2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "refactor: drop legacy flag\n\nBREAKING CHANGE: --old-flag removed")

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0)
            data = json.loads(proc.stdout)
            self.assertEqual(data["target_tag"], "2.0.0")
            self.assertEqual(data["drift_warnings"], [])
            self.assertIn("--old-flag removed", data["changelog_markdown"])

    def test_prerelease_numeric_sorting_and_untagged_repo(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _git(repo, "init", "-b", "main")
            _git(repo, "config", "user.name", "Release Bot")
            _git(repo, "config", "user.email", "bot@example.com")

            (repo / "a.txt").write_text("1\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "feat: first feature")

            # Untagged repo -> recommends v0.1.0
            proc_untagged = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_untagged.returncode, 0)
            self.assertEqual(json.loads(proc_untagged.stdout)["target_tag"], "v0.1.0")

            _git(repo, "tag", "v1.0.0-rc.2")
            (repo / "a.txt").write_text("2\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "fix: rc polish")
            _git(repo, "tag", "v1.0.0-rc.10")

            (repo / "a.txt").write_text("3\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "fix: final rc fix")

            proc_rc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo), "--json"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc_rc.returncode, 0)
            data_rc = json.loads(proc_rc.stdout)
            # Numeric prerelease sort picks rc.10 over rc.2, and graduates to 1.0.0
            self.assertEqual(data_rc["previous_tag"], "v1.0.0-rc.10")
            self.assertEqual(data_rc["target_tag"], "v1.0.0")
            self.assertEqual(data_rc["recommended_bump"], "prerelease-graduate")


if __name__ == "__main__":
    unittest.main()
