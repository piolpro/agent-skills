# GitHub Actions Hardening & Reliability Patterns

Load this reference when remediating findings from `scripts/audit_workflows.py`.

## Preventing Script Injection (`GHA002`)

Never interpolate untrusted event strings (`github.event.pull_request.title`, `github.event.issue.body`, `github.head_ref`, etc.) directly inside `run:`. Pass them via `env:` and double-quote the shell variable:

```yaml
# BAD — vulnerable to shell metacharacter injection in PR title
- run: echo "Reviewing ${{ github.event.pull_request.title }}"

# GOOD — data stays in environment variable, never parsed as shell syntax
- env:
    PR_TITLE: ${{ github.event.pull_request.title }}
  run: printf 'Reviewing %s\n' "$PR_TITLE"
```

## Safe `pull_request_target` Architecture (`GHA001`)

`pull_request_target` runs in the base repository context with write tokens and repository secrets. Never check out and execute untrusted fork PR code inside it.

Safe pattern:
1. Run untrusted build/test steps in an unprivileged `pull_request` workflow (read-only token, no secrets) and upload any needed metadata as an artifact.
2. If you need a privileged follow-up (e.g., posting a PR comment from a fork), trigger a separate `workflow_run` workflow that reads only structured data (never executes scripts from the artifact).

## Minimal `GITHUB_TOKEN` Permissions (`GHA003` / `GHA004`)

Always set minimal permissions at workflow root, then elevate only on the specific job that requires write scope:

```yaml
permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps: ...

  comment-pr:
    permissions:
      contents: read
      pull-requests: write
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps: ...
```

## Pinning Actions to Commit SHAs (`GHA005`)

Pin every third-party action to its full 40-character commit SHA and keep the SemVer tag in a trailing comment so Dependabot/Renovate can still automate updates:

```yaml
- uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
```

## Concurrency Groups (`GHA007`)

Cancel superseded runs on pull requests, **not** on `main` deploy or release workflows:

```yaml
concurrency:
  group: ${{ github.workflow }}-${{ github.ref }}
  cancel-in-progress: ${{ github.event_name == 'pull_request' }}
```
