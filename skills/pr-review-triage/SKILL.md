---
name: pr-review-triage
description: Triage and review pull requests or local git diffs with evidence-first risk analysis, severity-ranked findings (P0-P3), untested-change detection, and added-line static red-flag scanning. Use when reviewing a PR, auditing branch changes before merge, checking a diff for regressions or security bugs, or preparing a self-review. Do not use for writing commit messages or generating release changelogs.
license: MIT
compatibility: Requires git and Python 3.9+
metadata:
  author: "piolpro"
  version: "1.0.0"
  category: "code-review"
---

# PR Review & Diff Triage

Perform focused, high-signal code reviews grounded in deterministic diff analysis rather than generic style commentary.

## Available Scripts & References

- `scripts/analyze_diff.py` — Classifies changed files by risk zone, scans added lines for static red flags with exact line numbers, flags removed public symbols, and highlights modified source files without test changes.
- [Review Rubric & Language Checklists](references/review-rubric.md) — Severity taxonomy (P0–P3) and targeted security/language checklists.

## Workflow

1. **Gather deterministic diff signals first.** Run `scripts/analyze_diff.py` before reading files linearly:
   - Branch diff against default branch:
     ```bash
     python3 scripts/analyze_diff.py --json
     ```
   - Specific git range or staged diff:
     ```bash
     python3 scripts/analyze_diff.py --base origin/main --head HEAD --json
     python3 scripts/analyze_diff.py --staged --json
     ```
   - Reviewing a GitHub PR diff piped from `gh`:
     ```bash
     gh pr diff <number> | python3 scripts/analyze_diff.py --diff-file - --json
     ```
2. **Triage review order by risk, not alphabet.** Inspect files in this priority order:
   1. Any file with `high`-severity red flags or in `auth-security` / `database-migrations`
   2. `api-contracts`, `infra-ci`, and `config-deps`
   3. Files listed in `removed_public_symbols` (verify all call sites were updated)
   4. `source` logic files, especially those in `untested_modified_sources`
   5. `tests` and `docs`
3. **Read surrounding context, not just hunk lines.** Open the full function/module around every high-risk hunk to verify invariants, callers, error propagation, and concurrency assumptions. Consult [references/review-rubric.md](references/review-rubric.md) for high-risk zones.
4. **Verify static findings before reporting them.** Treat `red_flags` and `untested_modified_sources` as high-signal leads, not automatic defects — confirm each one against the real code so you emit zero false positives.
5. **Emit a severity-ranked review.** Assign `P0`, `P1`, `P2`, or `P3` per [references/review-rubric.md](references/review-rubric.md), provide exact `file:line` citations, explain the concrete failure scenario, and propose a minimal fix.

## Gotchas

- **Do not review pre-existing untouched code as PR blockers.** Clearly separate issues introduced by the diff from pre-existing debt (mention pre-existing bugs only if the PR interacts with them or creates a security hazard).
- **Never invent line numbers or symbol names.** Cite only line numbers verified from the diff or file contents.
- **Check removed public symbols across the entire repo.** Renaming or deleting an exported function/type often breaks downstream callers or packages outside the modified directory.
- **Test fixtures can trigger secret heuristics.** Confirm whether a flagged credential is an intentional unit-test fixture before marking it `P0`; still flag real-format live keys (`AKIA...`, `sk_live_...`, `ghp_...`).
- **Keep nitpicks quiet when blockers exist.** If a PR has `P0`/`P1` correctness or security defects, do not bury them under ten `P3` formatting comments.

## Output Template

```markdown
### PR Review Summary
- **Verdict:** APPROVE | REQUEST CHANGES | COMMENT
- **Scope:** `<size_bucket>` (`<files>` files, `+<add>` / `-<del>`)
- **Risk Zones Touched:** `<zones>`

### Findings
#### [P0/P1/P2/P3] `<short title>` — `path/to/file:line`
- **Problem:** Concrete failure mode or invariant broken.
- **Evidence:** Relevant snippet or behavior traced in context.
- **Suggested Fix:** Minimal concrete change.

### Verification Gaps
- Missing tests or manual checks needed before merge (or "None").
```
