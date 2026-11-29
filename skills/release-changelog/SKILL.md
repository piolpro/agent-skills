---
name: release-changelog
description: Analyze git history since the last SemVer tag, compute the exact next Semantic Version, detect manifest version drift, and generate Keep-a-Changelog release notes from real commits. Use when preparing a release, bumping versions, writing CHANGELOG.md or GitHub Release notes, or checking release readiness. Do not use for reviewing pull request code diffs.
license: MIT
compatibility: Requires git and Python 3.9+
metadata:
  author: "piolpro"
  version: "1.0.0"
  category: "release-engineering"
---

# Release Readiness & Changelog Generation

Prepare accurate SemVer releases and human-readable Keep-a-Changelog release notes grounded directly in git history and project manifests.

## Available Scripts & References

- `scripts/release_notes.py` — Finds the latest reachable SemVer tag, parses Conventional Commits and `BREAKING CHANGE:` footers, computes the next version (respecting `0.x.y` rules), detects manifest version drift, and emits a draft changelog.
- [SemVer 2.0 & Keep a Changelog Reference](references/semver-and-changelog.md) — Version bump table, editing rules for human-readable release notes, and pre-release checklist.

## Workflow

1. **Extract exact commit history and version calculation:**
   ```bash
   python3 scripts/release_notes.py --json
   ```
   Useful flags:
   - `--from v1.2.0 --to HEAD` to override the baseline ref
   - `--graduate-v1` when intentionally promoting `0.x.y` to `1.0.0`
   - `--version 2.0.0-rc.1` for explicit pre-release notes
2. **Audit release readiness signals** from the JSON output:
   - Check `working_tree_clean` and `head_tags` (avoid double-tagging the same commit).
   - Inspect `drift_warnings` to catch mismatches across `package.json`, `pyproject.toml`, `Cargo.toml`, `VERSION`, and the previous git tag.
   - If `commit_count == 0`, stop and confirm whether a release is actually needed.
3. **Edit the draft changelog for humans.** Consult [references/semver-and-changelog.md](references/semver-and-changelog.md):
   - Keep verified commit hashes and PR references from the script output — never invent SHAs or PR numbers.
   - Consolidate noisy internal commits (`Maintenance`) and clearly document **Before / After** migration steps for every `Breaking Changes` entry.
4. **Update version manifests & `CHANGELOG.md`** (if requested) and run the project's test and build commands.
5. **Confirm before irreversible publication.** Never run `git tag`, `git push --tags`, `gh release create`, or `npm publish` without explicit user confirmation of the final version and notes.

## Gotchas

- **Respect `0.x.y` SemVer semantics.** Breaking changes on `0.x.y` bump `minor` (`0.2.0 -> 0.3.0`), not `1.0.0`, unless the user explicitly asks to graduate to `1.0.0`.
- **Squash-merged PRs may hide breaking footers.** Check PR descriptions or `git log` bodies when commit subjects are non-conventional.
- **Check all version manifests, not just one.** Polyglot or monorepo projects often carry versions in `package.json`, `pyproject.toml`, `Cargo.toml`, and lockfiles simultaneously.
- **Use annotated tags for releases.** Prefer `git tag -a vX.Y.Z -m "Release vX.Y.Z"` over lightweight tags so `git describe` and release tooling track tagger metadata accurately.

## Output Template

```markdown
### Release Plan: `<target_tag>`
- **Bump:** `<previous_tag>` -> `<target_tag>` (`<bump_kind>`) — `<reason>`
- **Manifests to Update:** `<files>` (plus any drift warnings)
- **Readiness Checks:** Working tree, tests, build status

### Release Notes Draft
<edited Keep-a-Changelog markdown>

### Next Commands (Awaiting Confirmation)
```bash
git tag -a <target_tag> -m "Release <target_tag>"
git push origin <target_tag>
```
```
