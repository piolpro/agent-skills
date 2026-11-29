"""Tests for skills/dependency-audit/scripts/scan_deps.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "dependency-audit" / "scripts" / "scan_deps.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("scan_deps", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["scan_deps"] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()


class ScanDepsTests(unittest.TestCase):
    def test_polyglot_risks_detected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)

            # JS with floating range, unpinned git, http url, duplicate dep, postinstall, lockfile drift
            (root / "package.json").write_text(
                json.dumps(
                    {
                        "name": "demo",
                        "dependencies": {
                            "lodash": "latest",
                            "my-git": "git+https://github.com/org/repo.git#main",
                            "insecure": "http://example.com/pkg.tgz",
                            "shared": "^1.0.0",
                            "drift-pkg": "^2.0.0",
                        },
                        "devDependencies": {
                            "shared": "^1.0.0",
                        },
                        "scripts": {
                            "postinstall": "node install.js",
                        },
                    }
                ),
                encoding="utf-8",
            )
            (root / "package-lock.json").write_text(
                json.dumps(
                    {
                        "lockfileVersion": 3,
                        "packages": {
                            "": {"dependencies": {"lodash": "latest", "shared": "^1.0.0"}},
                            "node_modules/foo": {"hasInstallScript": True},
                        },
                    }
                ),
                encoding="utf-8",
            )

            # Python requirements.txt with unpinned dep & http index
            (root / "requirements.txt").write_text(
                "--extra-index-url http://insecure.local/simple\n"
                "requests\n"
                "git+https://github.com/example/lib.git@main\n",
                encoding="utf-8",
            )

            # Go module with local replace and missing go.sum
            (root / "go.mod").write_text(
                "module example.com/app\n\n"
                "go 1.23\n\n"
                "require (\n"
                "    github.com/pkg/errors v0.9.1\n"
                ")\n\n"
                "replace github.com/pkg/errors => ../local-errors\n",
                encoding="utf-8",
            )

            # Rust binary crate with wildcard version & unpinned git & missing Cargo.lock
            (root / "src").mkdir()
            (root / "src" / "main.rs").write_text("fn main() {}\n", encoding="utf-8")
            (root / "Cargo.toml").write_text(
                '[package]\nname = "demo"\nversion = "0.1.0"\n\n'
                "[dependencies]\n"
                'serde = "*"\n'
                'custom = { git = "https://github.com/example/custom.git" }\n',
                encoding="utf-8",
            )

            proc = subprocess.run(
                [sys.executable, str(SCRIPT_PATH), "--path", str(root), "--json", "--fail-on", "high"],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["manifests_scanned"], 4)
            codes = {f["rule_id"] for f in data["findings"]}
            for expected in ("DEP001", "DEP002", "DEP003", "DEP004", "DEP006", "DEP007", "DEP008", "DEP009", "DEP010"):
                self.assertIn(expected, codes)

    def test_monorepo_inherits_root_lockfile_without_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "pnpm-lock.yaml").write_text("lockfileVersion: '9.0'\n", encoding="utf-8")
            pkg_a = root / "packages" / "web"
            pkg_a.mkdir(parents=True)
            (pkg_a / "package.json").write_text(
                json.dumps({"name": "@repo/web", "dependencies": {"react": "^19.0.0"}}),
                encoding="utf-8",
            )
            report = MOD.scan_directory(root, max_depth=4)
            self.assertEqual(report["findings"], [])

    def test_toml_fallback_parser_handles_multiline_arrays(self) -> None:
        sample = (
            '[project]\nname = "demo"\ndependencies = [\n'
            '  "httpx>=0.27,<1.0",\n'
            '  "pydantic",\n'
            "]\n"
        )
        parsed = MOD._parse_toml_fallback(sample)
        self.assertEqual(parsed["project"]["dependencies"], ["httpx>=0.27,<1.0", "pydantic"])


if __name__ == "__main__":
    unittest.main()
