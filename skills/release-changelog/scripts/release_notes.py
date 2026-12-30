#!/usr/bin/env python3
"""Deterministic SemVer bump calculator, manifest drift checker, and Keep-a-Changelog generator.

Zero external dependencies (Python 3.9+ standard library).
"""

from __future__ import annotations

import argparse
import datetime
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SEMVER_TAG_RE = re.compile(
    r"^(v)?(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)

CONVENTIONAL_RE = re.compile(
    r"^(?P<type>[a-zA-Z]+)(?:\((?P<scope>[^)\n]+)\))?(?P<bang>!)?:\s+(?P<desc>.+)$"
)

BREAKING_FOOTER_RE = re.compile(r"^BREAKING[ -]CHANGE:\s*(.+)$", re.MULTILINE)
PR_NUM_RE = re.compile(r"\(#(\d+)\)")

TYPE_TO_SECTION = {
    "feat": "Added",
    "fix": "Fixed",
    "perf": "Changed",
    "refactor": "Changed",
    "revert": "Reverted",
    "docs": "Documentation",
    "chore": "Maintenance",
    "ci": "Maintenance",
    "build": "Maintenance",
    "test": "Maintenance",
    "style": "Maintenance",
}


@dataclass(frozen=True)
class SemVer:
    prefix: str
    major: int
    minor: int
    patch: int
    prerelease: str = ""
    build: str = ""

    @property
    def core(self) -> str:
        return f"{self.major}.{self.minor}.{self.patch}"

    @property
    def tag(self) -> str:
        pre = f"-{self.prerelease}" if self.prerelease else ""
        bld = f"+{self.build}" if self.build else ""
        return f"{self.prefix}{self.core}{pre}{bld}"

    def sort_key(self) -> tuple[Any, ...]:
        # Per SemVer 2.0 §11: stable release > prerelease; numeric prerelease ids < alphanumeric ids
        is_stable = 1 if not self.prerelease else 0
        pre_parts: list[tuple[int, Any]] = []
        if self.prerelease:
            for ident in self.prerelease.split("."):
                if ident.isdigit():
                    pre_parts.append((0, int(ident)))
                else:
                    pre_parts.append((1, ident))
        return (self.major, self.minor, self.patch, is_stable, tuple(pre_parts))


@dataclass
class ParsedCommit:
    short_sha: str
    sha: str
    date: str
    author: str
    subject: str
    commit_type: str | None
    scope: str | None
    description: str
    section: str
    breaking: bool
    breaking_note: str | None = None
    pr_numbers: list[int] = field(default_factory=list)


def _run_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def parse_semver(raw: str) -> SemVer | None:
    m = SEMVER_TAG_RE.match(raw.strip())
    if not m or any(part.isdigit() and len(part) > 1 and part.startswith("0")
                    for part in (m.group(5) or "").split(".")):
        return None
    return SemVer(
        prefix=m.group(1) or "",
        major=int(m.group(2)),
        minor=int(m.group(3)),
        patch=int(m.group(4)),
        prerelease=m.group(5) or "",
        build=m.group(6) or "",
    )


def find_latest_semver_tag(repo: Path, to_ref: str) -> tuple[str, SemVer] | None:
    proc = _run_git(repo, ["tag", "--merged", to_ref])
    if proc.returncode != 0:
        return None
    candidates: list[tuple[SemVer, str]] = []
    for line in proc.stdout.splitlines():
        tag = line.strip()
        if not tag:
            continue
        sv = parse_semver(tag)
        if sv is not None:
            candidates.append((sv, tag))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0].sort_key())
    sv, tag = candidates[-1]
    return tag, sv


def collect_commits(repo: Path, from_ref: str | None, to_ref: str) -> list[ParsedCommit]:
    rev_range = f"{from_ref}..{to_ref}" if from_ref else to_ref
    proc = _run_git(
        repo,
        [
            "log",
            rev_range,
            "--no-merges",
            "--format=%x1e%h%x1f%H%x1f%cI%x1f%an%x1f%s%x1f%b",
        ],
    )
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git log failed for {rev_range}")

    commits: list[ParsedCommit] = []
    for rec in proc.stdout.split("\x1e"):
        rec = rec.strip("\n")
        if not rec:
            continue
        parts = rec.split("\x1f", 5)
        if len(parts) < 5:
            continue
        short_sha, full_sha, date_iso, author, subject = parts[:5]
        body = parts[5].strip() if len(parts) > 5 else ""

        m = CONVENTIONAL_RE.match(subject.strip())
        if m:
            ctype = m.group("type").lower()
            scope = m.group("scope").strip() if m.group("scope") else None
            bang = bool(m.group("bang"))
            desc = m.group("desc").strip()
            section = TYPE_TO_SECTION.get(ctype, "Other")
        else:
            ctype = None
            scope = None
            bang = False
            desc = subject.strip()
            section = "Other"

        footer_match = BREAKING_FOOTER_RE.search(body)
        breaking = bang or (footer_match is not None)
        breaking_note = footer_match.group(1).strip() if footer_match else (desc if bang else None)
        prs = sorted({int(n) for n in PR_NUM_RE.findall(subject + "\n" + body)})

        commits.append(
            ParsedCommit(
                short_sha=short_sha,
                sha=full_sha,
                date=date_iso,
                author=author,
                subject=subject.strip(),
                commit_type=ctype,
                scope=scope,
                description=desc,
                section=section,
                breaking=breaking,
                breaking_note=breaking_note,
                pr_numbers=prs,
            )
        )
    return commits


def compute_next_version(
    current: SemVer | None,
    commits: list[ParsedCommit],
    *,
    graduate_v1: bool = False,
) -> tuple[SemVer, str, str]:
    """Compute (next_semver, bump_kind, reason)."""
    prefix = current.prefix if current else "v"
    if not commits:
        base = current or SemVer(prefix=prefix, major=0, minor=0, patch=0)
        return base, "none", "No commits found in range."

    has_breaking = any(c.breaking for c in commits)
    has_feat = any(c.commit_type == "feat" for c in commits)

    if current is None:
        if graduate_v1:
            return SemVer(prefix=prefix, major=1, minor=0, patch=0), "major", "Initial 1.0.0 release (--graduate-v1)."
        if has_breaking or has_feat:
            return SemVer(prefix=prefix, major=0, minor=1, patch=0), "minor", "Initial 0.1.0 release with features."
        return SemVer(prefix=prefix, major=0, minor=0, patch=1), "patch", "Initial 0.0.1 release."

    if current.prerelease:
        # Graduating from prerelease to stable of same core version
        return (
            SemVer(prefix=prefix, major=current.major, minor=current.minor, patch=current.patch),
            "prerelease-graduate",
            f"Graduating prerelease {current.tag} to stable {prefix}{current.core}.",
        )

    if has_breaking:
        if current.major == 0 and not graduate_v1:
            return (
                SemVer(prefix=prefix, major=0, minor=current.minor + 1, patch=0),
                "minor",
                "Breaking change(s) on 0.x.y bump minor per SemVer 2.0 §4 (pass --graduate-v1 for 1.0.0).",
            )
        return (
            SemVer(prefix=prefix, major=current.major + 1, minor=0, patch=0),
            "major",
            "Breaking change(s) require a major version bump.",
        )

    if has_feat:
        return (
            SemVer(prefix=prefix, major=current.major, minor=current.minor + 1, patch=0),
            "minor",
            "New feature commit(s) ('feat') require a minor version bump.",
        )

    return (
        SemVer(prefix=prefix, major=current.major, minor=current.minor, patch=current.patch + 1),
        "patch",
        "Fixes/changes without new features or breaking changes require a patch bump.",
    )


def _extract_toml_section_version(path: Path, section_name: str) -> str | None:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        import tomllib  # type: ignore[import-not-found]

        data = tomllib.loads(text)
        sec = data.get(section_name)
        if isinstance(sec, dict) and isinstance(sec.get("version"), str):
            return sec["version"].strip()
        return None
    except ImportError:
        in_sec = False
        for raw in text.splitlines():
            line = raw.strip()
            if line.startswith("["):
                in_sec = line == f"[{section_name}]"
                continue
            if in_sec:
                m = re.match(r'^version\s*=\s*["\']([^"\']+)["\']', line)
                if m:
                    return m.group(1).strip()
        return None


def detect_version_manifests(repo: Path, latest_tag_sv: SemVer | None) -> tuple[list[dict[str, Any]], list[str]]:
    manifests: list[dict[str, Any]] = []
    drift_warnings: list[str] = []

    pkg = repo / "package.json"
    if pkg.is_file():
        try:
            d = json.loads(pkg.read_text(encoding="utf-8"))
            if isinstance(d, dict) and isinstance(d.get("version"), str):
                manifests.append({"file": "package.json", "version": d["version"].strip()})
        except Exception:
            pass

    pyproj = repo / "pyproject.toml"
    if pyproj.is_file():
        v = _extract_toml_section_version(pyproj, "project")
        if v:
            manifests.append({"file": "pyproject.toml", "version": v})

    cargo = repo / "Cargo.toml"
    if cargo.is_file():
        v = _extract_toml_section_version(cargo, "package")
        if v:
            manifests.append({"file": "Cargo.toml", "version": v})

    for vfile in ("VERSION", "version.txt"):
        p = repo / vfile
        if p.is_file():
            first = p.read_text(encoding="utf-8", errors="replace").strip().splitlines()
            if first and first[0].strip():
                manifests.append({"file": vfile, "version": first[0].strip()})

    distinct_versions = {m["version"].lstrip("v") for m in manifests}
    if len(distinct_versions) > 1:
        summary = ", ".join(f"{m['file']}={m['version']}" for m in manifests)
        drift_warnings.append(f"Version manifests disagree with each other: {summary}")

    if latest_tag_sv is not None:
        for m in manifests:
            if m["version"].lstrip("v") != latest_tag_sv.core:
                drift_warnings.append(
                    f"{m['file']} declares version '{m['version']}', while latest tag is '{latest_tag_sv.tag}'"
                )

    return manifests, drift_warnings


def build_changelog_markdown(
    version_label: str,
    release_date: str,
    commits: list[ParsedCommit],
    from_ref: str | None,
) -> str:
    lines: list[str] = [f"## [{version_label}] - {release_date}", ""]
    if not commits:
        lines.append("_No changes since previous release._")
        return "\n".join(lines) + "\n"

    breaking = [c for c in commits if c.breaking]
    if breaking:
        lines.append("### Breaking Changes")
        for c in breaking:
            scope = f"**{c.scope}:** " if c.scope else ""
            note = c.breaking_note or c.description
            lines.append(f"- {scope}{note} (`{c.short_sha}`)")
        lines.append("")

    section_order = ["Added", "Changed", "Fixed", "Reverted", "Documentation", "Maintenance", "Other"]
    grouped: dict[str, list[ParsedCommit]] = {}
    for c in commits:
        grouped.setdefault(c.section, []).append(c)

    for sec in section_order:
        items = grouped.get(sec)
        if not items:
            continue
        lines.append(f"### {sec}")
        for c in items:
            scope = f"**{c.scope}:** " if c.scope else ""
            lines.append(f"- {scope}{c.description} (`{c.short_sha}`)")
        lines.append("")

    if from_ref:
        lines.append(f"_Generated from `{from_ref}..HEAD` ({len(commits)} non-merge commit(s))._")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Compute next SemVer version, detect manifest drift, and draft Keep-a-Changelog release notes."
    )
    parser.add_argument("--repo", default=".", help="Path to git repository (default: .)")
    parser.add_argument("--from", dest="from_ref", default=None, help="Starting tag/commit (default: latest SemVer tag)")
    parser.add_argument("--to", dest="to_ref", default="HEAD", help="Target commit/ref (default: HEAD)")
    parser.add_argument(
        "--graduate-v1",
        action="store_true",
        help="Bump 0.x.y breaking changes to 1.0.0 instead of 0.(x+1).0",
    )
    parser.add_argument("--version", dest="override_version", default=None, help="Override target release version")
    parser.add_argument(
        "--date",
        default=datetime.date.today().isoformat(),
        help="Release date YYYY-MM-DD (default: today)",
    )
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    args = parser.parse_args(argv)

    if args.override_version is not None and not parse_semver(args.override_version):
        parser.error("--version must be a valid semantic version (optional v prefix)")
    repo = Path(args.repo).resolve()
    check = _run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    if check.returncode != 0:
        print(f"Error: not a git repository: {repo}", file=sys.stderr)
        return 2

    head_check = _run_git(repo, ["rev-parse", "--verify", f"{args.to_ref}^{{commit}}"])
    if head_check.returncode != 0:
        print(f"Error: invalid target ref or repository has no commits: {args.to_ref}", file=sys.stderr)
        return 2

    latest_tag: str | None = None
    latest_sv: SemVer | None = None
    if args.from_ref:
        verify_from = _run_git(repo, ["rev-parse", "--verify", f"{args.from_ref}^{{commit}}"])
        if verify_from.returncode != 0:
            print(f"Error: invalid --from ref: {args.from_ref}", file=sys.stderr)
            return 2
        latest_tag = args.from_ref
        latest_sv = parse_semver(args.from_ref)
    else:
        found = find_latest_semver_tag(repo, args.to_ref)
        if found:
            latest_tag, latest_sv = found

    try:
        commits = collect_commits(repo, latest_tag, args.to_ref)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    next_sv, bump_kind, bump_reason = compute_next_version(
        latest_sv, commits, graduate_v1=args.graduate_v1
    )
    target_version = args.override_version.lstrip("v") if args.override_version else next_sv.core
    target_tag = (
        args.override_version
        if args.override_version and args.override_version.startswith("v")
        else f"{next_sv.prefix}{target_version}"
    )

    manifests, drift_warnings = detect_version_manifests(repo, latest_sv)
    status_proc = _run_git(repo, ["status", "--porcelain"])
    dirty_files = [ln for ln in status_proc.stdout.splitlines() if ln.strip()]
    branch = _run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"]).stdout.strip() or "HEAD"
    head_tags = [
        t.strip()
        for t in _run_git(repo, ["tag", "--points-at", args.to_ref]).stdout.splitlines()
        if t.strip()
    ]

    changelog_md = build_changelog_markdown(target_version, args.date, commits, latest_tag)

    report = {
        "repo": str(repo),
        "branch": branch,
        "working_tree_clean": len(dirty_files) == 0,
        "head_tags": head_tags,
        "previous_tag": latest_tag,
        "previous_version": latest_sv.core if latest_sv else None,
        "recommended_bump": bump_kind,
        "bump_reason": bump_reason,
        "target_version": target_version,
        "target_tag": target_tag,
        "commit_count": len(commits),
        "breaking_count": sum(1 for c in commits if c.breaking),
        "manifests": manifests,
        "drift_warnings": drift_warnings,
        "changelog_markdown": changelog_md,
        "commits": [asdict(c) for c in commits],
    }

    output_format = "json" if args.json else args.format
    if output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        header = [
            "# Release Readiness & Changelog Draft",
            "",
            f"- **Branch:** `{branch}` (clean working tree: `{len(dirty_files) == 0}`)",
            f"- **Previous Tag:** `{latest_tag or 'none'}` -> **Next Target:** `{target_tag}` (`{bump_kind}` bump)",
            f"- **Reason:** {bump_reason}",
            f"- **Commits Analyzed:** {len(commits)} ({report['breaking_count']} breaking)",
        ]
        if head_tags:
            header.append(f"- **Note:** `{args.to_ref}` is already tagged: {', '.join(f'`{t}`' for t in head_tags)}")
        if drift_warnings:
            header.append("")
            header.append("## Manifest Version Drift Warnings")
            for w in drift_warnings:
                header.append(f"- {w}")
        header.extend(["", "## Draft Changelog Entry", "", changelog_md.rstrip()])
        print("\n".join(header))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
