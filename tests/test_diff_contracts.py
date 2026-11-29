"""Tests for skills/api-contract-diff/scripts/diff_contracts.py."""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT_PATH = REPO_ROOT / "skills" / "api-contract-diff" / "scripts" / "diff_contracts.py"


def _load_module():
    spec = importlib.util.spec_from_file_location("diff_contracts", SCRIPT_PATH)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules["diff_contracts"] = mod
    spec.loader.exec_module(mod)
    return mod


MOD = _load_module()

OLD_OPENAPI_YAML = """\
openapi: 3.0.3
info:
  title: Demo API
  version: 1.0.0
paths:
  /users:
    post:
      parameters:
        - name: trace_id
          in: header
          required: false
          schema:
            type: string
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/CreateUser'
      responses:
        '201':
          description: Created
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/User'
  /legacy:
    get:
      responses:
        '200':
          description: OK
components:
  schemas:
    CreateUser:
      type: object
      required:
        - email
      properties:
        email:
          type: string
          maxLength: 120
        role:
          type: string
          enum: [admin, member]
    User:
      type: object
      required:
        - id
        - email
      properties:
        id:
          type: string
        email:
          type: string
        status:
          type: string
          enum: [active, paused]
        parent:
          $ref: '#/components/schemas/User'
"""

NEW_OPENAPI_YAML = """\
openapi: 3.0.3
info:
  title: Demo API
  version: 2.0.0
paths:
  /users:
    post:
      parameters:
        - name: trace_id
          in: header
          required: true
          schema:
            type: string
      requestBody:
        required: true
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/CreateUser'
      responses:
        '201':
          description: Created
          content:
            application/json:
              schema:
                $ref: '#/components/schemas/User'
  /health:
    get:
      responses:
        '200':
          description: OK
components:
  schemas:
    CreateUser:
      type: object
      required:
        - email
        - org_id
      properties:
        email:
          type: string
          maxLength: 60
        org_id:
          type: string
        role:
          type: string
          enum: [member]
        nickname:
          type: string
    User:
      type: object
      required:
        - id
      properties:
        id:
          type: string
          nullable: true
        email:
          type: string
        status:
          type: string
          enum: [active, paused, suspended]
        created_at:
          type: string
        parent:
          $ref: '#/components/schemas/User'
"""


class DiffContractsTests(unittest.TestCase):
    def test_openapi_yaml_breaking_changes_and_fallback_parser_parity(self) -> None:
        # Verify BOTH PyYAML (if installed) and zero-dep fallback produce identical breaking findings
        for force_fallback in (False, True):
            old_doc = MOD.load_spec_text(OLD_OPENAPI_YAML, "old.yaml", force_fallback_yaml=force_fallback)
            new_doc = MOD.load_spec_text(NEW_OPENAPI_YAML, "new.yaml", force_fallback_yaml=force_fallback)
            report = MOD.compare_contracts(old_doc, new_doc, kind="auto")

            self.assertEqual(report["kind"], "openapi")
            self.assertFalse(report["summary"]["compatible"])

            breaking_codes = {c["code"] for c in report["changes"] if c["severity"] == "breaking"}
            warning_codes = {c["code"] for c in report["changes"] if c["severity"] == "warning"}
            non_breaking_codes = {c["code"] for c in report["changes"] if c["severity"] == "non-breaking"}

            # Breaking changes across path, param, request, and response (including cyclic $ref!)
            self.assertIn("API_PATH_REMOVED", breaking_codes)
            self.assertIn("API_PARAM_MADE_REQUIRED", breaking_codes)
            self.assertIn("SCHEMA_REQUIRED_PROP_ADDED", breaking_codes)
            self.assertIn("SCHEMA_CONSTRAINT_TIGHTENED", breaking_codes)
            self.assertIn("SCHEMA_ENUM_REMOVED", breaking_codes)
            self.assertIn("SCHEMA_PROP_MADE_OPTIONAL", breaking_codes)
            self.assertIn("SCHEMA_NULLABLE_ADDED", breaking_codes)

            # New response enum value -> warning
            self.assertIn("SCHEMA_ENUM_ADDED", warning_codes)

            # New path & optional props -> non-breaking
            self.assertIn("API_PATH_ADDED", non_breaking_codes)
            self.assertIn("SCHEMA_PROP_ADDED", non_breaking_codes)

    def test_openapi_30_to_31_nullable_equivalence(self) -> None:
        old_s = {"type": "object", "properties": {"bio": {"type": "string", "nullable": True}}}
        new_s = {"type": "object", "properties": {"bio": {"type": ["string", "null"]}}}
        report = MOD.compare_contracts(old_s, new_s, kind="jsonschema", direction="output")
        self.assertTrue(report["summary"]["compatible"])
        self.assertEqual(report["changes"], [])

    def test_cli_fail_on_breaking_and_git_base_mode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            for args in (
                ["init", "-b", "main"],
                ["config", "user.name", "Test"],
                ["config", "user.email", "test@example.com"],
            ):
                subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True)

            spec_file = repo / "schema.json"
            spec_file.write_text(
                json.dumps({"type": "object", "properties": {"id": {"type": "string"}}, "required": ["id"]}),
                encoding="utf-8",
            )
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-m", "v1"], check=True, capture_output=True)

            # Remove property in output mode -> breaking
            spec_file.write_text(json.dumps({"type": "object", "properties": {}}), encoding="utf-8")

            proc = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT_PATH),
                    "--repo",
                    str(repo),
                    "--base",
                    "main",
                    "--file",
                    "schema.json",
                    "--kind",
                    "jsonschema",
                    "--direction",
                    "output",
                    "--fail-on-breaking",
                    "--json",
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 1)
            data = json.loads(proc.stdout)
            self.assertEqual(data["summary"]["breaking"], 1)
            self.assertEqual(data["changes"][0]["code"], "SCHEMA_PROP_REMOVED")


if __name__ == "__main__":
    unittest.main()
