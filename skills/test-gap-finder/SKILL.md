---
name: test-gap-finder
description: Identify untested source modules, rank test coverage gaps by complexity and churn, detect weak or skipped tests, and design high-signal edge-case tests across Python, JS/TS, Go, and Rust. Use when asked to improve test coverage, find missing tests, add tests for changed files, or audit test quality. Do not use for debugging an already-failing test.
license: MIT
compatibility: Requires Python 3.9+ (optional git for --changed-only)
metadata:
  author: "piolpro"
  version: "1.0.0"
  category: "testing"
---

# Targeted Test Gap Finder & Edge-Case Design

Map real coverage gaps deterministically, rank modules by branching complexity, surface weak tests (`.only`, skipped, assertion-free), and write focused behavioral tests.

## Available Scripts & References

- `scripts/find_test_gaps.py` — Scans Python, JS/TS, Go, and Rust source modules, maps them to test files (including Rust inline `#[cfg(test)]`), ranks untested modules by complexity, and flags `.only`, skipped, and assertion-free tests.
- [Edge-Case Design Matrix](references/edge-case-matrix.md) — Boundary/failure-mode checklist and testing anti-patterns.

## Workflow

1. **Measure coverage gaps deterministically:**
   - Full repository scan:
     ```bash
     python3 scripts/find_test_gaps.py --path . --json
     ```
   - Branch/diff-scoped scan before opening a PR:
     ```bash
     python3 scripts/find_test_gaps.py --path . --changed-only --base main --json
     ```
2. **Fix high-severity test smells first.** Immediately remove any `TEST_FOCUSED_ONLY` (`.only`/`fit`) smells because they silently disable sibling tests in CI; audit `TEST_NO_ASSERTION` and `TEST_SKIPPED` findings.
3. **Prioritize modules by `priority_score` and risk.** Start with the highest-branching untested modules in core logic, auth, parsing, or state transitions rather than trivial getters.
4. **Design behavior-first tests.** Read the target module completely, consult [references/edge-case-matrix.md](references/edge-case-matrix.md), and cover:
   - Core contract / happy path
   - Boundary values and empty/malformed inputs
   - Error propagation and cleanup paths
5. **Run the real test runner and verify signal.** Execute the project's test command (`pytest`, `npm test`, `go test ./...`, `cargo test`) and confirm every new test runs quickly, deterministically, and without hitting external networks.

## Gotchas

- **Follow the repository's existing test framework and file placement.** Do not introduce a new test runner or conflicting directory layout when the repo already uses `tests/test_*.py`, `*.test.ts`, or `*_test.go`.
- **Do not mock away the logic under test.** Use temporary directories (`tmp_path` / `t.TempDir()`), in-memory fakes, or local fixtures instead of stubbing core functions.
- **Avoid brittle snapshot tests for structured logic.** Assert specific semantic fields and invariants rather than fragile full-string dumps.
- **Check real coverage tools when installed.** Combine `scripts/find_test_gaps.py` (which works without running code) with `pytest --cov`, `vitest --coverage`, or `go test -coverprofile` when available to inspect uncovered branches inside already-tested files.

## Output Template

```markdown
### Test Gap Audit
- **Analyzed:** `<N>` modules (`<pct>%` matched to tests); `<smells>` test smell(s)

### Priority Gaps Addressed
1. `path/to/module` (`priority_score`, `<branches>` branches) -> added `<test_file>` covering:
   - Happy path: ...
   - Edge/error cases: ...

### Verification
- Command run: `<test command>` -> PASS (`<X>` passed, `0` failed)
```
