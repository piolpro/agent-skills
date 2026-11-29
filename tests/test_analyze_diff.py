"""Tests for skills/pr-review-triage/scripts/analyze_diff.py."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "pr-review-triage" / "scripts" / "analyze_diff.py"


def _git(repo: Path, *args: str) -> None:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise AssertionError(f"git {' '.join(args)} failed: {proc.stderr}")


def _init_git_repo(repo: Path) -> None:
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")


class AnalyzeDiffTests(unittest.TestCase):
    def test_branch_diff_detects_risk_zones_red_flags_untested_and_removed_symbols(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            _init_git_repo(repo)
            (repo / "src" / "auth").mkdir(parents=True)
            (repo / "src" / "auth" / "tokens.py").write_text(
                "def verify_token(tok: str) -> bool:\n    return bool(tok)\n\n"
                "def legacy_revoke(tok: str) -> None:\n    pass\n",
                encoding="utf-8",
            )
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "initial")

            _git(repo, "checkout", "-b", "feat/risky")
            fake_aws = "AKIA" + "IOSFODNN7EXAMPLE"
            (repo / "src" / "auth" / "tokens.py").write_text(
                "import subprocess\n\n"
                f"KEY = '{fake_aws}'\n\n"
                "def verify_token(tok: str) -> bool:\n"
                "    try:\n"
                "        subprocess.run(tok, shell=True)\n"
                "    except:\n"
                "        pass\n"
                "    return True  # type: ignore\n",
                encoding="utf-8",
            )
            (repo / "migrations").mkdir()
            (repo / "migrations" / "001_users.sql").write_text("ALTER TABLE users ADD COLUMN role TEXT;\n", encoding="utf-8")
            _git(repo, "add", ".")
            _git(repo, "commit", "-m", "risky auth change")

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", str(repo), "--base", "main", "--json", "--fail-on-high"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)

            zones = data["summary"]["risk_zone_counts"]
            self.assertIn("auth-security", zones)
            self.assertIn("database-migrations", zones)
            self.assertIn("src/auth/tokens.py", data["untested_modified_sources"])

            rule_ids = {f["rule_id"] for f in data["red_flags"]}
            self.assertIn("HARDCODED_AWS_KEY", rule_ids)
            self.assertIn("UNSAFE_SHELL_EXEC", rule_ids)
            self.assertIn("LINT_OR_TYPE_SUPPRESSION", rule_ids)

            # Ensure raw secret is redacted in snippet output
            for fl in data["red_flags"]:
                self.assertNotIn(fake_aws, fl["snippet"])

            removed = {s["symbol"] for s in data["removed_public_symbols"]}
            self.assertIn("legacy_revoke", removed)
            self.assertNotIn("verify_token", removed)

    def test_diff_stdin_mode_and_placeholder_secret_ignored(self) -> None:
        sample_diff = (
            "diff --git a/src/app.ts b/src/app.ts\n"
            "index 1111111..2222222 100644\n"
            "--- a/src/app.ts\n"
            "+++ b/src/app.ts\n"
            "@@ -1,2 +1,4 @@\n"
            " export function greet(name: string) {\n"
            "+  const api_key = 'example_placeholder_value';\n"
            "+  // TODO: localize greeting\n"
            "   return name;\n"
            " }\n"
            "diff --git a/tests/app.test.ts b/tests/app.test.ts\n"
            "new file mode 100644\n"
            "--- /dev/null\n"
            "+++ b/tests/app.test.ts\n"
            "@@ -0,0 +1,3 @@\n"
            "+test('greet', () => {\n"
            "+  console.log('ok');\n"
            "+});\n"
        )
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--diff-file", "-", "--json", "--fail-on-high"],
            input=sample_diff,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["summary"]["high_severity_flags"], 0)
        self.assertEqual(data["untested_modified_sources"], [])
        self.assertEqual([f["rule_id"] for f in data["red_flags"]], ["TODO_INTRODUCED"])

    def test_non_git_directory_exits_2(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--repo", tmp],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 2)
            self.assertIn("Not a git repository", proc.stderr)

    def test_quoted_spaces_path_and_binary_file(self) -> None:
        diff = (
            'diff --git "a/src/my auth/login.py" "b/src/my auth/login.py"\n'
            "new file mode 100644\n"
            "--- /dev/null\n"
            '+++ "b/src/my auth/login.py"\n'
            "@@ -0,0 +1,2 @@\n"
            "+def login():\n"
            "+    return eval('1+1')\n"
            "diff --git a/assets/logo.png b/assets/logo.png\n"
            "new file mode 100644\n"
            "Binary files /dev/null and b/assets/logo.png differ\n"
        )
        proc = subprocess.run(
            [sys.executable, str(SCRIPT_PATH), "--diff-file", "-", "--json"],
            input=diff,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stderr)
        data = json.loads(proc.stdout)
        self.assertEqual(data["summary"]["files_changed"], 2)
        self.assertEqual(data["summary"]["binary_files"], 1)
        paths = {f["path"] for f in data["files"]}
        self.assertIn("src/my auth/login.py", paths)
        self.assertIn("UNSAFE_EVAL", {fl["rule_id"] for fl in data["red_flags"]})


if __name__ == "__main__":
    unittest.main()
