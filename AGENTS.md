# AGENTS.md

Instructions for AI coding agents working in this repository.

## Repository Invariants

1. **Strict `agentskills.io` conformance:** Every skill under `skills/<skill-name>/` must pass:
   ```bash
   python3 skills/skill-authoring/scripts/validate_skill.py --all --strict skills
   ```
   - Frontmatter may contain only `name`, `description`, `license`, `compatibility`, `metadata`, and `allowed-tools`.
   - `name` must match its parent directory name (lowercase alphanumeric + single hyphens).
   - Every value inside `metadata:` must be a quoted string.
   - Keep `SKILL.md` concise (well under 500 lines) and push detailed checklists to `references/`.
2. **Self-contained skills:** Users install single skills via `npx skills add piolpro/agent-skills --skill <name>`. Never import modules or link to files outside a skill's own directory.
3. **Zero external runtime dependencies:** Scripts under `skills/*/scripts/*.py` must run on Python 3.9+ standard library alone (optional packages like `PyYAML` may be used only behind an `ImportError` fallback that is tested explicitly).
4. **Hardened CI:** Any change to `.github/workflows/` must pass:
   ```bash
   python3 skills/github-actions-audit/scripts/audit_workflows.py --path .github/workflows --fail-on low
   ```
5. **Tests required:** Every skill script must have comprehensive unit/integration tests under `tests/test_<script_name>.py` runnable with both `python3 -m unittest discover -s tests -v` and `pytest`.
