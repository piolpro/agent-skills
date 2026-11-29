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

Run the complete verification suite and confirm zero failures:

```bash
make check
```

This performs strict skill validation, GitHub Actions auditing, Python compilation, script CLI smoke tests, and the full stdlib test suite. If `make` is unavailable, run the equivalent individual commands from the README.

## Security-Sensitive Changes

Changes to `skill-authoring`'s validator, any credential/shell pattern, or workflow permissions require regression tests that demonstrate both the malicious input and the safe input. Do not add secrets, real tokens, live endpoints, or executable payloads to fixtures.
