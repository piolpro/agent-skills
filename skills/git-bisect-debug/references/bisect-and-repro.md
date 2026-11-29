# Deterministic Reproduction & `git bisect run` Guide

Load this reference when building a non-interactive bisect oracle or debugging flaky failures.

## `git bisect run` Exit Code Contract

| Exit Code | Meaning to `git bisect` | When to Return It |
| --- | --- | --- |
| `0` | **Good** (bug does NOT reproduce) | The repro test passes cleanly. |
| `1`–`124`, `126`, `127` | **Bad** (bug reproduces) | The specific failing assertion/error reproduces. |
| `125` | **Skip** (untestable commit) | Project fails to compile, dependency install fails, or unrelated breakage prevents testing the target bug. |
| `>= 128` (or signal) | **Abort bisect immediately** | Fatal environment failure (disk full, missing tool). |

> Warning: An uncaught `127` ("command not found") is treated as **BAD**, NOT skip! Explicitly check tool/build availability and return `125` if the commit cannot be built or run.

## Reusable Bisect Oracle Template

Keep the oracle script **outside** the git repo (e.g., `/tmp/bisect_oracle.sh`) so `git bisect` checkouts never delete or conflict with it:

```bash
#!/usr/bin/env bash
set -u

# 1. Clean any untracked build residue from previous step
# (only remove known build dirs; never delete user files)

# 2. Build / compile step — return 125 if an older commit cannot build
if ! npm run build >/dev/null 2>&1; then
  exit 125
fi

# 3. Run the minimal targeted reproducer with a timeout so hangs fail cleanly
timeout 30s pytest tests/test_target.py -k "test_regression"
rc=$?

# 124 from GNU timeout means hang -> treat as bad (1)
if [ "$rc" -eq 124 ]; then
  exit 1
fi
exit "$rc"
```

## Debugging Flaky / Non-Deterministic Bugs

Before bisecting a flaky bug, make the oracle statistically reliable:
1. Eliminate wall-clock, random-seed, and network nondeterminism (`PYTHONHASHSEED`, fixed seeds, offline mocks).
2. If the failure occurs with probability $p$ per run, run the test $N$ times inside the oracle and return `1` on the first failure (e.g., $N=5$ turns a 50% flake into 97% detection).
3. If the bug only fails under load/concurrency, run with race detectors (`go test -race`, `pytest -n auto`, `ThreadSanitizer`).

## Hypothesis Elimination Log

Track hypotheses explicitly instead of editing code randomly:

```markdown
| # | Hypothesis | Prediction if True | Experiment & Result | Status |
| --- | --- | --- | --- | --- |
| H1 | Cache key omits tenant ID | Two tenants requesting `/items` get identical payload | Repro test fails when `tenant_b` calls right after `tenant_a` | Confirmed |
| H2 | SQL query drops filter | Direct DB query returns wrong rows | Direct query returns tenant-scoped rows | Refuted |
```
