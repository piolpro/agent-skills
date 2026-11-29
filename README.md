# Agent Skills (`piolpro/agent-skills`)

[![CI](https://github.com/piolpro/agent-skills/actions/workflows/ci.yml/badge.svg)](https://github.com/piolpro/agent-skills/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.9%2B-blue.svg)](pyproject.toml)

Evidence-first AI Agent Skills (`SKILL.md`) built to the open [agentskills.io](https://agentskills.io/specification) specification — designed for **Claude Code, Codex, Cursor, GitHub Copilot, Gemini CLI, Windsurf, OpenCode, and Antigravity**.

Instead of bloated prose prompts that make models guess, every skill in this repository combines:

1. **Compact, high-signal instructions** (`45–65` lines per `SKILL.md`) with explicit workflows, gotchas, and structured output templates.
2. **Progressive disclosure** via focused `references/*.md` playbooks loaded only when needed.
3. **Self-contained, zero-dependency Python 3.9+ scripts** in `scripts/*.py` that compute deterministic JSON/Markdown facts (exact line numbers, AST metrics, git merge-base diffs, SemVer calculations, schema variance, SHA pinning) before the agent reasons or recommends changes.

## Quick Install

Install all skills or pick individual ones using the open [skills CLI](https://github.com/vercel-labs/skills):

```bash
# List all available skills
npx skills add piolpro/agent-skills --list

# Install all skills
npx skills add piolpro/agent-skills

# Install a single skill (every skill is 100% self-contained)
npx skills add piolpro/agent-skills --skill pr-review-triage
npx skills add piolpro/agent-skills --skill github-actions-audit
```

### Manual Installation

Copy any directory under `skills/<skill-name>/` into your agent's skills directory (for example `.agents/skills/`, `.claude/skills/`, or `.cursor/skills/`). Because each skill's scripts rely solely on the Python 3.9+ standard library and never import outside the skill folder, single-skill copies work immediately with zero `pip install` or `npm install`.

## Skill Catalog

| Skill | Purpose | Bundled Deterministic Script |
| --- | --- | --- |
| [`pr-review-triage`](skills/pr-review-triage/SKILL.md) | Risk-prioritized code reviews (P0–P3), untested-change leads, removed public symbols, added-line static red flags | [`analyze_diff.py`](skills/pr-review-triage/scripts/analyze_diff.py) |
| [`git-bisect-debug`](skills/git-bisect-debug/SKILL.md) | Systematic root-cause debugging, repo bisect readiness, churn hotspots, and `git bisect run` oracle workflows | [`bug_context.py`](skills/git-bisect-debug/scripts/bug_context.py) |
| [`dependency-audit`](skills/dependency-audit/SKILL.md) | Polyglot (JS/TS, Python, Go, Rust) dependency hygiene, lockfile drift, floating ranges, VCS URLs, install scripts | [`scan_deps.py`](skills/dependency-audit/scripts/scan_deps.py) |
| [`release-changelog`](skills/release-changelog/SKILL.md) | SemVer 2.0 bump computation (including `0.x.y`), multi-manifest version drift detection, Keep-a-Changelog drafts | [`release_notes.py`](skills/release-changelog/scripts/release_notes.py) |
| [`test-gap-finder`](skills/test-gap-finder/SKILL.md) | Complexity-ranked untested source modules (Python AST, JS/TS, Go, Rust `#[cfg(test)]`) and weak-test smells | [`find_test_gaps.py`](skills/test-gap-finder/scripts/find_test_gaps.py) |
| [`github-actions-audit`](skills/github-actions-audit/SKILL.md) | GitHub Actions security (`pull_request_target`, `${{ }}` script injection, SHA pinning, permissions) & CI cost/reliability | [`audit_workflows.py`](skills/github-actions-audit/scripts/audit_workflows.py) |
| [`api-contract-diff`](skills/api-contract-diff/SKILL.md) | OpenAPI 3.x & JSON Schema breaking-change detector with request vs. response variance & local `$ref` resolution | [`diff_contracts.py`](skills/api-contract-diff/scripts/diff_contracts.py) |
| [`skill-authoring`](skills/skill-authoring/SKILL.md) | `agentskills.io` spec validation, progressive disclosure budgets, link checks, script checks & third-party skill security audit | [`validate_skill.py`](skills/skill-authoring/scripts/validate_skill.py) |

## Standalone CLI Usage

Every bundled script also runs directly from your terminal or CI pipeline with `--help`, `--json`, and clean exit codes:

```bash
# Audit your current branch diff before opening a PR
python3 skills/pr-review-triage/scripts/analyze_diff.py --base main

# Audit all GitHub Actions workflows in a repository
python3 skills/github-actions-audit/scripts/audit_workflows.py --path . --fail-on high

# Diff an OpenAPI 3.x spec against main for breaking changes
python3 skills/api-contract-diff/scripts/diff_contracts.py --base main --file openapi.yaml --fail-on-breaking

# Find highest-complexity untested source files in a repo
python3 skills/test-gap-finder/scripts/find_test_gaps.py --path .

# Validate any agentskills.io skill directory strictly (and audit third-party skills before installing)
python3 skills/skill-authoring/scripts/validate_skill.py --all --strict skills/
```

## Verification & Testing

This repository validates itself on every commit with zero external runtime dependencies:

```bash
# Run the complete local verification suite
make check
```

`make check` performs five gates: strict `agentskills.io` validation, GitHub Actions self-audit, Python compilation, CLI `--help` smoke tests for every bundled script, and the full unit/integration suite. The individual commands are:

```bash
# 1. Strictly validate all 8 skills against agentskills.io rules + security lint
python3 skills/skill-authoring/scripts/validate_skill.py --all --strict skills

# 2. Self-audit this repository's GitHub Actions CI workflow
python3 skills/github-actions-audit/scripts/audit_workflows.py --path .github/workflows --fail-on low

# 3. Run the full unit & integration test suite (works with stdlib unittest or pytest)
python3 -m unittest discover -s tests -v
```

## Security

Treat third-party Agent Skills as executable code. Before installing one, audit it with the bundled validator:

```bash
python3 skills/skill-authoring/scripts/validate_skill.py --strict /path/to/untrusted-skill
```

The validator checks hidden Unicode, prompt-override phrases, pipe-to-shell installers, credential exfiltration patterns, and symlinks escaping the skill directory. See [SECURITY.md](SECURITY.md) for private vulnerability reporting.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) for guidelines on adding new skills, maintaining strict `agentskills.io` conformance, and writing zero-dependency scripts with tests.

## License

[MIT](LICENSE)
