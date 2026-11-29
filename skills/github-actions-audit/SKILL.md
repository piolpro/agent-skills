---
name: github-actions-audit
description: Audit GitHub Actions workflow files (.github/workflows/*.yml) for security vulnerabilities, supply-chain risks, reliability gaps, and wasted CI minutes. Detects unpinned action tags, script injection via github.event expressions, dangerous pull_request_target checkouts, overly broad GITHUB_TOKEN permissions, missing job timeouts, and missing concurrency groups. Use when writing, reviewing, or hardening GitHub Actions CI/CD workflows. Do not use for local shell scripts or GitLab CI.
license: MIT
compatibility: Requires Python 3.9+
metadata:
  author: "piolpro"
  version: "1.0.0"
  category: "ci-cd-security"
---

# GitHub Actions Security & Reliability Audit

Audit and harden `.github/workflows/*.yml` files deterministically before merging CI/CD changes.

## Available Scripts & References

- `scripts/audit_workflows.py` — Line-accurate static analyzer checking 10 security and reliability rules (`GHA001`–`GHA010`), including `pull_request_target` Pwn Request detection, `${{ }}` script injection, secret interpolation, `GITHUB_TOKEN` permissions, 40-char SHA pinning, job timeouts, concurrency cancellation, deprecated runners, and unpinned Docker digests.
- [GitHub Actions Hardening Patterns](references/gha-hardening.md) — Safe `env:` indirection, `pull_request_target` alternatives, minimal permissions matrix, SHA pinning comments, and safe concurrency rules.

## Workflow

1. **Run the deterministic workflow auditor:**
   ```bash
   python3 scripts/audit_workflows.py --path . --json
   ```
   To audit a single workflow file or enforce a CI gate:
   ```bash
   python3 scripts/audit_workflows.py --path .github/workflows/ci.yml --fail-on high
   ```
2. **Triage findings strictly by severity:**
   - **Critical (`GHA001`):** `pull_request_target` checking out untrusted PR head code. Must redesign before merge.
   - **High (`GHA002`, `GHA003`, `GHA005` mutable branch, `GHA009`):** Script injection in `run:`, `write-all` permissions, `@main`/`@latest` actions, direct `${{ secrets.* }}` shell interpolation.
   - **Medium (`GHA004`, `GHA005` mutable tag, `GHA006`, `GHA008`, `GHA010`):** Missing `permissions:`, tag-pinned actions, missing `timeout-minutes`, deprecated runners/actions, unpinned `docker://` images.
   - **Low (`GHA007`):** Missing `concurrency:` cancellation on PR workflows.
3. **Apply minimal hardening patches** using [references/gha-hardening.md](references/gha-hardening.md). When resolving commit SHAs for action tags, verify real SHAs via `gh api repos/<owner>/<repo>/git/ref/tags/<tag>` — never guess or fabricate commit SHAs!
4. **Re-run `scripts/audit_workflows.py`** to confirm zero remaining issues without breaking workflow triggers or deploy semantics.

## Gotchas

- **Never fabricate commit SHAs.** If you lack network/`gh` access to resolve an action tag to its exact 40-char commit SHA, report the unpinned action and the exact `gh api` lookup command instead of inventing a hash.
- **Do not set `cancel-in-progress: true` unconditionally on deploy or release workflows.** Canceling an in-flight production deploy mid-step can leave infrastructure half-updated; scope cancellation to `pull_request` events (`cancel-in-progress: ${{ github.event_name == 'pull_request' }}`).
- **Keep `# vX.Y.Z` comments after pinned SHAs.** Automated updaters (Dependabot, Renovate) read the trailing comment to track version updates cleanly.
- **Reusable workflow caller jobs do not accept `timeout-minutes`.** Set `timeout-minutes` inside the called workflow's jobs, not on the caller `uses:` job.
- **Always double-quote shell variables populated from `env:`.** Writing `echo $PR_TITLE` unquoted still permits word splitting and glob expansion; write `printf '%s\n' "$PR_TITLE"`.

## Output Template

```markdown
### GitHub Actions Audit Summary
- **Workflows Scanned:** `<N>`
- **Findings:** `<critical>` critical, `<high>` high, `<medium>` medium, `<low>` low

### Findings & Fixes
- **[SEVERITY GHA00X]** `file:line` — concise risk + exact YAML fix.

### Verification
- Re-audit result after edits (`0` critical/high remaining).
```
