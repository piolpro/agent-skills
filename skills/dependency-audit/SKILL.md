---
name: dependency-audit
description: Audit project dependencies across JavaScript/TypeScript, Python, Go, and Rust for unpinned version ranges, lockfile drift, risky lifecycle scripts, VCS/URL dependencies, and upgrade hygiene. Use when reviewing dependency updates, checking package.json/pyproject.toml/go.mod/Cargo.toml health, investigating supply-chain risk, or planning safe upgrades. Do not use for writing application code.
license: MIT
compatibility: Requires Python 3.9+
metadata:
  author: "piolpro"
  version: "1.0.0"
  category: "security-and-dependencies"
---

# Dependency Hygiene & Supply-Chain Audit

Audit dependency manifests and lockfiles deterministically across Node/JS, Python, Go, and Rust before proposing or executing upgrades.

## Available Scripts & References

- `scripts/scan_deps.py` — Scans `package.json`, `package-lock.json`, `pyproject.toml`, `requirements*.txt`, `go.mod`, and `Cargo.toml` for unpinned ranges, missing/conflicting lockfiles, lockfile drift, unencrypted URLs, unpinned git dependencies, local path overrides, and install-time lifecycle scripts.
- [Upgrade & Supply-Chain Playbook](references/upgrade-playbook.md) — Incremental upgrade ordering, frozen-lockfile CI commands, and supply-chain triage criteria.

## Workflow

1. **Run the deterministic scanner first:**
   ```bash
   python3 scripts/scan_deps.py --path . --json
   ```
   For monorepos deeper than 4 levels, pass `--max-depth 6`.
2. **Run ecosystem-native advisory audits if available** (and network access is permitted), e.g., `npm audit`, `pnpm audit`, `pip-audit`, `govulncheck ./...`, or `cargo audit`. See [references/upgrade-playbook.md](references/upgrade-playbook.md).
3. **Prioritize remediation by blast radius:**
   - **High:** Unencrypted `http://` URLs (`DEP001`), unpinned git branches (`DEP002`), wildcard/`latest` ranges (`DEP003`), or reachable critical CVEs.
   - **Medium:** Missing or conflicting lockfiles (`DEP004`/`DEP005`), manifest-to-lockfile drift (`DEP006`), unexpected `postinstall` hooks (`DEP007`), local filesystem overrides (`DEP009`), unpinned Python dependencies (`DEP008`).
   - **Low:** Duplicate `dependencies`/`devDependencies` entries (`DEP010`), open-ended ranges with a lockfile.
4. **Apply upgrades incrementally and verify deterministically.** Follow the upgrade sequence in [references/upgrade-playbook.md](references/upgrade-playbook.md), regenerate lockfiles via the package manager (never by hand), run the frozen-lockfile install check, and execute the full test suite.

## Gotchas

- **Never hand-edit lockfiles.** Always update lockfiles using the ecosystem's package manager so integrity hashes and dependency graphs stay valid.
- **Libraries vs. applications treat `Cargo.lock` and upper bounds differently.** Applications should commit lockfiles; published libraries intentionally use flexible ranges (e.g., `>=1.2,<2.0`) to avoid diamond-dependency conflicts for consumers.
- **Monorepo lockfiles live at workspace root.** Do not generate duplicate per-package lockfiles inside workspace subdirectories.
- **Verify `postinstall` changes in lockfile diffs.** A minor patch bump that newly introduces `hasInstallScript: true` is a classic supply-chain compromise signal — inspect the package source before merging.
- **Do not run unapproved package installs blindly.** When auditing an untrusted repo, inspect `package.json` `scripts` first or use `--ignore-scripts` (`npm ci --ignore-scripts`).

## Output Template

```markdown
### Dependency Audit Summary
- **Ecosystems & Manifests:** `<list>`
- **Findings:** `<high>` high, `<medium>` medium, `<low>` low

### Prioritized Remediation Plan
1. **[HIGH DEP00X]** `file` (`package`) — risk explanation and exact fix command/change.

### Verification Steps
- Exact lockfile check and test commands to confirm zero regressions.
```
