# SemVer 2.0 & Keep a Changelog Reference

Load this reference when handling pre-1.0 versions, pre-releases, or polishing human-readable release notes.

## Semantic Versioning 2.0 Rules

| Version State | Breaking Change | New Feature (`feat`) | Bug Fix / Internal (`fix`, `perf`) |
| --- | --- | --- | --- |
| `0.y.z` (pre-1.0) | Bump `minor` (`0.(y+1).0`) per SemVer §4, OR graduate to `1.0.0` explicitly | Bump `minor` (`0.(y+1).0`) | Bump `patch` (`0.y.(z+1)`) |
| `>= 1.0.0` | Bump `major` (`(X+1).0.0`) | Bump `minor` (`X.(Y+1).0`) | Bump `patch` (`X.Y.(Z+1)`) |
| Pre-release (`1.2.0-rc.1`) | Next rc (`1.2.0-rc.2`) or graduate to `1.2.0` | Same | Same |

## Writing Release Notes for Humans (Keep a Changelog 1.1)

A raw git log is not a good changelog. After generating the draft with `scripts/release_notes.py`:

1. **Group by user impact:** Keep `Breaking Changes`, `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`, and `Security`.
2. **Rewrite internal commit jargon:** Turn `fix(auth): handle nil ptr in ValidateToken` into `Fixed a crash when validating tokens missing an issuer claim`.
3. **Omit pure noise:** Drop `chore: format` or typo commits in internal tests unless they affect users or contributors.
4. **Add migration instructions for every breaking change:** Show exact Before/After snippets so upgraders can migrate in minutes.

## Release Readiness Checklist

- [ ] Working tree is clean and on the intended release branch.
- [ ] All version manifests (`package.json`, `pyproject.toml`, `Cargo.toml`, lockfiles) agree on the new version.
- [ ] Full test suite and build/package check pass on the release commit.
- [ ] `CHANGELOG.md` updated with the new version and ISO date (`YYYY-MM-DD`).
- [ ] Annotated tag (`git tag -a vX.Y.Z -m "Release vX.Y.Z"`) — never push tags or publish releases without explicit user confirmation.
