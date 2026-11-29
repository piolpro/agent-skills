---
name: git-bisect-debug
description: Systematically debug bugs, regressions, and test failures using evidence-first hypothesis elimination, git history analysis, and automated git bisect run oracles. Use when diagnosing a failing test, tracking down when a regression was introduced, investigating unexpected runtime errors, or isolating root cause before patching. Do not use for writing new features or general code reviews.
license: MIT
compatibility: Requires git and Python 3.9+
metadata:
  author: "piolpro"
  version: "1.0.0"
  category: "debugging"
---

# Systematic Root-Cause Debugging & Git Bisect

Isolate the true root cause of a bug or regression using reproducible experiments and deterministic git history analysis before writing any fix.

## Available Scripts & References

- `scripts/bug_context.py` — Checks repository bisect readiness (dirty tree, shallow clone, active bisect/rebase), extracts recent commit history and churn hotspots for suspect paths, and computes exact `git bisect` ranges and step counts.
- [Deterministic Reproduction & Bisect Guide](references/bisect-and-repro.md) — `git bisect run` exit code contract (`0`/`1`/`125`), oracle script template, flaky-bug strategies, and hypothesis log format.

## Workflow

1. **Reproduce deterministically first.** Before reading speculative fixes or editing code, run the smallest command that reproduces the exact failure and record the observed error, exit code, and inputs.
2. **Collect git & churn context.** Run `scripts/bug_context.py` scoped to the suspect area (and pass `--good <ref>` if a last-known-good commit or tag exists):
   ```bash
   python3 scripts/bug_context.py --path src/auth --good v1.4.0 --json
   ```
   Inspect `readiness.warnings`, recent commits touching dependencies/CI (`touches_deps_or_ci`), and churn `hotspots`.
3. **Choose isolation strategy:**
   - **Known-good commit exists (regression):** Read [references/bisect-and-repro.md](references/bisect-and-repro.md), place a non-interactive oracle script outside the repository (e.g., `/tmp/bisect_oracle.sh`), ensure `readiness.bisect_ready` is true, and run:
     ```bash
     git bisect start <bad> <good>
     git bisect run /tmp/bisect_oracle.sh
     ```
     Always run `git bisect reset` immediately after identifying the first bad commit!
   - **No known-good commit (latent bug):** Form 2–3 falsifiable hypotheses, design one cheap discriminating check per hypothesis, and eliminate them systematically until one root cause explains 100% of observed evidence.
4. **Verify the root cause, not just the symptom.** Read the offending commit (`git show <culprit>`) or fault path and trace *why* the invariant fails.
5. **Write a failing regression test, then apply the minimal fix.**
   - Add a focused test capturing the exact failure mode.
   - Run the test and confirm it **fails** before your fix.
   - Apply the smallest clean fix addressing root cause.
   - Re-run the regression test AND the broader test suite to verify zero collateral breakage.

## Gotchas

- **Never leave a repository mid-bisect.** Always run `git bisect reset` (even if the bisect errors out) so `HEAD` returns to the original branch.
- **Unbuildable intermediate commits need exit code `125`.** Returning `1` or `127` when a build fails falsely marks an unbuildable commit as "bad" and steers bisect to the wrong commit.
- **Shallow clones break bisect silently or fail.** If `is_shallow_clone` is true, deepen or unshallow history (`git fetch --unshallow`) before starting bisect.
- **Keep the bisect oracle script outside the working tree.** A script tracked inside the repo may disappear when bisect checks out an older commit; an untracked script inside the repo can cause checkout collisions.
- **Watch for silent dependency/environment regressions.** If the same commit passes with older deps and fails today, inspect lockfile commits (`touches_deps_or_ci: true`) or runtime version changes rather than application code alone.

## Output Template

```markdown
### Root-Cause Analysis
- **Symptom:** Exact error or failing command.
- **Culprit / Fault Location:** `<commit-sha>` (if regression) and `path/to/file:line`.
- **Root Cause:** Concise causal explanation of the broken invariant.
- **Fix Applied:** Minimal change summary.
- **Verification:** Regression test added (`<test-path>`) — failed before fix, passes after fix; full suite result.
```
