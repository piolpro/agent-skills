# Contributing to `agent-skills`

Contributions of new engineering skills, bug fixes, and test cases are welcome.

## Design Standards

Every skill in `skills/<skill-name>/` should follow these principles:

- **Single focused workflow:** Solve one recurring engineering problem cleanly rather than bundling unrelated instructions.
- **Evidence-first:** Offload counting, parsing, diffing, or static analysis to a deterministic script under `scripts/` using only the Python 3.9+ standard library.
- **Self-contained:** Never reference files or import code outside `skills/<skill-name>/` so single-skill installs (`npx skills add ... --skill <name>`) always work.
- **Progressive disclosure:** Keep `SKILL.md` concise (< 200 lines ideal, < 500 lines hard limit) and place deep domain rubrics in `references/`.
- **Strict spec compliance:** Only use official `agentskills.io` frontmatter fields (`name`, `description`, `license`, `compatibility`, `metadata`, `allowed-tools`).

## Local Verification Before Opening a PR

Run all three checks and confirm zero failures:

```bash
python3 skills/skill-authoring/scripts/validate_skill.py --all --strict skills
python3 skills/github-actions-audit/scripts/audit_workflows.py --path .github/workflows --fail-on low
python3 -m unittest discover -s tests -v
```
