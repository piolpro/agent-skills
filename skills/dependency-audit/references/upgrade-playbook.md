# Dependency Upgrade & Supply-Chain Playbook

Load this reference when planning upgrades, verifying lockfiles, or triaging supply-chain risks.

## Safe Incremental Upgrade Order

Never bundle unrelated major upgrades with security patches or feature PRs. Execute in isolated, reversible commits:

1. **Emergency security patches first:** Upgrade only affected packages (or apply scoped overrides/resolutions) and re-run the test suite.
2. **Lockfile-only patch/minor refresh:** Refresh transitive versions within existing SemVer ranges, inspect lockfile diff for unexpected new packages or install scripts.
3. **Direct minor upgrades:** Group closely related packages (e.g., `@types/*` with its runtime library).
4. **Major version upgrades one at a time:** Read the upstream CHANGELOG / migration guide before editing code; verify deprecations and peer dependency constraints.

## Deterministic Lockfile Verification Commands

| Ecosystem | Reproducible CI Install / Check | Built-In Vulnerability Audit |
| --- | --- | --- |
| npm | `npm ci` | `npm audit --omit=dev` |
| pnpm | `pnpm install --frozen-lockfile` | `pnpm audit --prod` |
| Yarn | `yarn install --immutable` (Berry) / `--frozen-lockfile` (Classic) | `yarn npm audit` |
| Python (uv) | `uv sync --frozen` | `uvx pip-audit` |
| Python (Poetry) | `poetry check --lock && poetry install --no-root` | `pip-audit` |
| Go | `go mod verify && go test ./...` | `govulncheck ./...` |
| Rust | `cargo check --locked` | `cargo audit` |

## Supply-Chain Red-Flag Triage

When evaluating a new dependency or suspicious upgrade diff:

- **Install-time scripts (`preinstall`/`postinstall`):** Check why native compilation or post-install execution is needed; prefer pure-JS/pure-Python/prebuilt-wheel alternatives when equivalent.
- **Unpinned VCS / tarball URLs:** Replace branch refs (`#main`) with full 40-char commit SHAs or published registry releases with integrity checksums.
- **Typosquatting check:** Verify exact spelling, official maintainer/org, repository URL, and download history before adding any new package.
- **License compatibility:** Flag copyleft licenses (`GPL`, `AGPL`) in permissive (`MIT`/`Apache-2.0`) or proprietary codebases before adoption.
