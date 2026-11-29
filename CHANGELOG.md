# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-11-29

### Added
- `pr-review-triage`: Evidence-first PR/diff risk triage skill with `scripts/analyze_diff.py` and P0–P3 severity rubric.
- `git-bisect-debug`: Systematic root-cause debugging and `git bisect run` oracle skill with `scripts/bug_context.py`.
- `dependency-audit`: Polyglot (JS/TS, Python, Go, Rust) dependency hygiene & supply-chain skill with `scripts/scan_deps.py`.
- `release-changelog`: SemVer 2.0 calculator, manifest drift checker, and Keep-a-Changelog generator skill with `scripts/release_notes.py`.
- `test-gap-finder`: Complexity-ranked untested module & weak-test smell analyzer skill with `scripts/find_test_gaps.py`.
- `github-actions-audit`: GitHub Actions 10-rule security & reliability static analyzer skill with `scripts/audit_workflows.py`.
- `api-contract-diff`: OpenAPI 3.x & JSON Schema structural breaking-change detector skill with `scripts/diff_contracts.py`.
- `skill-authoring`: Official `agentskills.io` spec validator, progressive-disclosure linter, and third-party skill security auditor with `scripts/validate_skill.py`.
- Hardened GitHub Actions CI workflow (`.github/workflows/ci.yml`) and full stdlib test suite covering all 8 skills.
- `skill-authoring` security hardening: reverse-order credential-exfil detection, symlink-escape detection, Unicode filename checks, and unchecked-script warnings.
- Public repository readiness: `SECURITY.md`, Dependabot for GitHub Actions, `CODEOWNERS`, executable script modes, `Makefile` verification targets, Python compilation and CLI smoke-test CI gates.
