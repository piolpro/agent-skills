#!/usr/bin/env python3
"""Deterministic git diff & PR risk analyzer for evidence-first code reviews.

Analyzes a git range, staged/working-tree diff, or unified diff stream and reports:
  - Diff size bucket and churn metrics
  - Risk-zone categorization per file (auth/security, database, infra/ci, api, deps, tests, docs)
  - Untested modified source files heuristic
  - Added-line static red flags with exact file:line locations (secrets redacted)
  - Removed public/exported symbol candidates

Zero external dependencies (Python 3.9+ standard library).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SOURCE_EXTS = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".mjs",
        ".cjs",
        ".go",
        ".rs",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".cs",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".hpp",
        ".swift",
        ".sol",
    }
)

DOC_EXTS = frozenset({".md", ".mdx", ".rst", ".txt", ".adoc"})

RISK_ZONE_RULES: list[tuple[str, re.Pattern[str]]] = [
    (
        "auth-security",
        re.compile(
            r"(?:^|/)(?:auth|login|oauth|oidc|jwt|session|rbac|acl|crypto|cipher|secret|token|security|permission|cors|csrf|middleware/auth)",
            re.IGNORECASE,
        ),
    ),
    (
        "database-migrations",
        re.compile(
            r"(?:^|/)(?:migrations?|alembic|prisma/migrations|drizzle|flyway|liquibase|schema\.sql|models/)|\.sql$",
            re.IGNORECASE,
        ),
    ),
    (
        "infra-ci",
        re.compile(
            r"(?:^|/)(?:\.github/workflows/|dockerfile|docker-compose|terraform|helm/|k8s/|kubernetes/|nginx|makefile|justfile|procfile)|\.(?:tf|tfvars|hcl)$",
            re.IGNORECASE,
        ),
    ),
    (
        "config-deps",
        re.compile(
            r"(?:^|/)(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|bun\.lockb?|pyproject\.toml|requirements[^/]*\.txt|poetry\.lock|uv\.lock|go\.mod|go\.sum|cargo\.toml|cargo\.lock|gemfile(?:\.lock)?|\.env(?:\.[^/]+)?)$",
            re.IGNORECASE,
        ),
    ),
    (
        "api-contracts",
        re.compile(
            r"(?:^|/)(?:openapi|swagger|routes/|controllers/|endpoints/|handlers/|schemas/|api/)|\.(?:proto|graphql|gql)$",
            re.IGNORECASE,
        ),
    ),
]

TEST_PATH_RE = re.compile(
    r"(?:^|/)(?:tests?|__tests__|spec|specs)/"
    r"|(?:^|/)test_[^/]+\.py$"
    r"|_test\.(?:py|go|rs|rb)$"
    r"|\.(?:test|spec)\.[^/]+$",
    re.IGNORECASE,
)

PLACEHOLDER_SECRET_RE = re.compile(
    r"(?:example|dummy|sample|test|fake|mock|changeme|placeholder|your[_-]|xxx+|redacted|localhost|12345|abcdef|process\.env|os\.environ|os\.getenv|\$\{)",
    re.IGNORECASE,
)

# (rule_id, severity, pattern, description, skip_in_tests, redact_match)
RED_FLAG_RULES: list[tuple[str, str, re.Pattern[str], str, bool, bool]] = [
    (
        "HARDCODED_AWS_KEY",
        "high",
        re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
        "Possible hardcoded AWS access key ID",
        False,
        True,
    ),
    (
        "HARDCODED_GITHUB_TOKEN",
        "high",
        re.compile(r"\b(?:ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|gho_[A-Za-z0-9]{30,})\b"),
        "Possible hardcoded GitHub token",
        False,
        True,
    ),
    (
        "HARDCODED_PRIVATE_KEY",
        "high",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
        "Private key block added to diff",
        False,
        True,
    ),
    (
        "HARDCODED_STRIPE_KEY",
        "high",
        re.compile(r"\b(?:sk_live_|rk_live_)[0-9A-Za-z]{16,}\b"),
        "Possible hardcoded live Stripe secret key",
        False,
        True,
    ),
    (
        "HARDCODED_SECRET_ASSIGNMENT",
        "high",
        re.compile(
            r"""\b(?:api_key|apikey|secret_key|client_secret|access_token|auth_token|private_key|db_password|password)\b\s*[:=]\s*(['"])([^'"\n]{12,})\1""",
            re.IGNORECASE,
        ),
        "Hardcoded secret-like literal assignment",
        True,
        True,
    ),
    (
        "UNSAFE_SHELL_EXEC",
        "high",
        re.compile(r"\b(?:subprocess\.\w+\([^)]*shell\s*=\s*True|os\.system\s*\(|child_process\.exec\s*\()"),
        "Shell command execution with potential command injection surface",
        True,
        False,
    ),
    (
        "UNSAFE_EVAL",
        "high",
        re.compile(r"(?<![.\w])(?:eval|exec)\s*\(|new\s+Function\s*\("),
        "Dynamic code execution (eval/exec/new Function)",
        True,
        False,
    ),
    (
        "UNSAFE_HTML_INJECTION",
        "high",
        re.compile(r"\bdangerouslySetInnerHTML\b|\.innerHTML\s*="),
        "Direct HTML injection sink (verify sanitization)",
        True,
        False,
    ),
    (
        "UNSAFE_YAML_LOAD",
        "high",
        re.compile(r"\byaml\.load\s*\((?![^)]*SafeLoader)"),
        "yaml.load() without SafeLoader; use yaml.safe_load()",
        True,
        False,
    ),
    (
        "SQL_STRING_INTERPOLATION",
        "high",
        re.compile(
            r"""(?:f["']|`)\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^"'`\n]*(?:\{[^}]+\}|\$\{[^}]+\})""",
            re.IGNORECASE,
        ),
        "Interpolated SQL query string; use parameterized queries",
        True,
        False,
    ),
    (
        "SILENT_ERROR_SWALLOW",
        "medium",
        re.compile(r"^\s*except\s*:\s*(?:pass\b)?$|^\s*except\s+Exception\s*:\s*pass\s*$|\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}"),
        "Exception swallowed silently without logging or re-raising",
        True,
        False,
    ),
    (
        "LINT_OR_TYPE_SUPPRESSION",
        "medium",
        re.compile(r"@ts-ignore\b|@ts-nocheck\b|eslint-disable\b|#\s*type:\s*ignore\b|#\s*noqa\b|//\s*nolint\b"),
        "Linter or type-check suppression added (verify justification)",
        True,
        False,
    ),
    (
        "DEBUG_ARTIFACT",
        "low",
        re.compile(r"\b(?:debugger\s*;|pdb\.set_trace\s*\(|breakpoint\s*\(|console\.log\s*\()"),
        "Debug statement added",
        True,
        False,
    ),
    (
        "TODO_INTRODUCED",
        "info",
        re.compile(r"(?://|#|/\*)\s*\b(?:TODO|FIXME|HACK|XXX)\b"),
        "TODO/FIXME/HACK comment introduced in diff",
        False,
        False,
    ),
]

PUBLIC_SYMBOL_PATTERNS: list[re.Pattern[str]] = [
    re.compile(r"^\s*export\s+(?:default\s+)?(?:async\s+)?(?:function|class|const|let|type|interface|enum)\s+([A-Za-z_]\w*)"),
    re.compile(r"^(?:async\s+)?def\s+([a-zA-Z][a-zA-Z0-9_]*)\s*\("),
    re.compile(r"^class\s+([a-zA-Z][a-zA-Z0-9_]*)\b"),
    re.compile(r"^func\s+(?:\([^)]*\)\s*)?([A-Z][a-zA-Z0-9_]*)\s*\("),
    re.compile(r"^\s*pub(?:\(crate\))?\s+(?:async\s+)?(?:fn|struct|enum|trait|type)\s+([A-Za-z_]\w*)"),
]

HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


@dataclass
class FileDiffSummary:
    path: str
    old_path: str | None = None
    status: str = "modified"  # added | modified | deleted | renamed
    additions: int = 0
    deletions: int = 0
    binary: bool = False
    risk_zones: list[str] = field(default_factory=list)


@dataclass
class RedFlag:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    snippet: str


@dataclass
class RemovedSymbol:
    file: str
    symbol: str
    line: int


def _run_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _unquote_git_path(raw: str) -> str:
    raw = raw.strip()
    if raw.startswith('"') and raw.endswith('"'):
        # Decode standard git C-style escaped path
        inner = raw[1:-1]
        return bytes(inner, "utf-8").decode("unicode_escape", errors="replace")
    return raw


def _strip_diff_prefix(path: str) -> str:
    if path.startswith(("a/", "b/")):
        return path[2:]
    return path


def _classify_zones(path: str) -> list[str]:
    zones: list[str] = []
    if TEST_PATH_RE.search(path):
        zones.append("tests")
    for zone, pat in RISK_ZONE_RULES:
        if pat.search(path):
            zones.append(zone)
    suffix = Path(path).suffix.lower()
    if suffix in DOC_EXTS or path.lower().startswith("docs/"):
        zones.append("docs")
    if not zones:
        zones.append("source" if suffix in SOURCE_EXTS else "other")
    return zones


def _redact_secret(text: str, match: re.Match[str]) -> str:
    secret = match.group(2) if match.lastindex and match.lastindex >= 2 else match.group(0)
    if len(secret) <= 8:
        masked = "***"
    else:
        masked = f"{secret[:4]}...{secret[-2:]}"
    return text.replace(secret, masked)


def _extract_public_symbol(line: str) -> str | None:
    for pat in PUBLIC_SYMBOL_PATTERNS:
        m = pat.match(line)
        if m:
            sym = m.group(1)
            if not sym.startswith("_"):
                return sym
    return None


def _size_bucket(total_changed: int) -> str:
    if total_changed <= 20:
        return "XS"
    if total_changed <= 100:
        return "S"
    if total_changed <= 400:
        return "M"
    if total_changed <= 1000:
        return "L"
    return "XL"


def parse_unified_diff(diff_text: str) -> tuple[list[FileDiffSummary], list[RedFlag], list[RemovedSymbol]]:
    """Parse unified diff output into file summaries, red flags, and removed public symbols."""
    files: list[FileDiffSummary] = []
    flags: list[RedFlag] = []
    removed_symbols: list[RemovedSymbol] = []

    current: FileDiffSummary | None = None
    new_line = 0
    old_line = 0
    added_symbols_by_file: dict[str, set[str]] = {}
    removed_candidates_by_file: dict[str, list[tuple[str, int]]] = {}

    for raw_line in diff_text.splitlines():
        if raw_line.startswith("diff --git "):
            # Parse a/... b/...
            rest = raw_line[len("diff --git ") :]
            m = re.match(r'^(".*?"|\S+)\s+(".*?"|\S+)$', rest)
            if m:
                old_p = _strip_diff_prefix(_unquote_git_path(m.group(1)))
                new_p = _strip_diff_prefix(_unquote_git_path(m.group(2)))
            else:
                parts = rest.split(" ")
                old_p = _strip_diff_prefix(parts[0])
                new_p = _strip_diff_prefix(parts[-1])
            current = FileDiffSummary(path=new_p, old_path=old_p if old_p != new_p else None)
            files.append(current)
            new_line = 0
            old_line = 0
            continue

        if current is None:
            # Support non-git unified diffs starting with --- / +++
            if raw_line.startswith("+++ "):
                target = raw_line[4:].split("\t", 1)[0].strip()
                if target != "/dev/null":
                    clean = _strip_diff_prefix(_unquote_git_path(target))
                    current = FileDiffSummary(path=clean)
                    files.append(current)
            continue

        if raw_line.startswith("new file mode"):
            current.status = "added"
            continue
        if raw_line.startswith("deleted file mode"):
            current.status = "deleted"
            continue
        if raw_line.startswith("rename from "):
            current.old_path = _unquote_git_path(raw_line[len("rename from ") :])
            current.status = "renamed"
            continue
        if raw_line.startswith("rename to "):
            current.path = _unquote_git_path(raw_line[len("rename to ") :])
            current.status = "renamed"
            continue
        if raw_line.startswith("Binary files ") or raw_line.startswith("GIT binary patch"):
            current.binary = True
            continue
        if raw_line.startswith("--- "):
            if raw_line[4:].strip() == "/dev/null":
                current.status = "added"
            continue
        if raw_line.startswith("+++ "):
            target = raw_line[4:].split("\t", 1)[0].strip()
            if target == "/dev/null":
                current.status = "deleted"
            else:
                current.path = _strip_diff_prefix(_unquote_git_path(target))
            continue

        hunk = HUNK_RE.match(raw_line)
        if hunk:
            old_line = int(hunk.group(1))
            new_line = int(hunk.group(3))
            continue

        if raw_line.startswith("+") and not raw_line.startswith("+++"):
            content = raw_line[1:]
            current.additions += 1
            is_test = bool(TEST_PATH_RE.search(current.path))
            is_doc = Path(current.path).suffix.lower() in DOC_EXTS

            sym = _extract_public_symbol(content)
            if sym:
                added_symbols_by_file.setdefault(current.path, set()).add(sym)

            if not is_doc:
                for rule_id, severity, pat, desc, skip_tests, redact in RED_FLAG_RULES:
                    if skip_tests and is_test:
                        continue
                    m = pat.search(content)
                    if not m:
                        continue
                    if rule_id == "HARDCODED_SECRET_ASSIGNMENT" and PLACEHOLDER_SECRET_RE.search(content):
                        continue
                    snippet = content.strip()
                    if redact:
                        snippet = _redact_secret(snippet, m)
                    if len(snippet) > 120:
                        snippet = snippet[:117] + "..."
                    flags.append(
                        RedFlag(
                            rule_id=rule_id,
                            severity=severity,
                            file=current.path,
                            line=new_line,
                            message=desc,
                            snippet=snippet,
                        )
                    )
            new_line += 1
            continue

        if raw_line.startswith("-") and not raw_line.startswith("---"):
            content = raw_line[1:]
            current.deletions += 1
            if not TEST_PATH_RE.search(current.path) and Path(current.path).suffix.lower() in SOURCE_EXTS:
                sym = _extract_public_symbol(content)
                if sym:
                    removed_candidates_by_file.setdefault(current.path, []).append((sym, old_line))
            old_line += 1
            continue

        if raw_line.startswith(" "):
            old_line += 1
            new_line += 1

    for f in files:
        f.risk_zones = _classify_zones(f.path)

    for fpath, candidates in removed_candidates_by_file.items():
        readded = added_symbols_by_file.get(fpath, set())
        seen_syms: set[str] = set()
        for sym, lineno in candidates:
            if sym not in readded and sym not in seen_syms:
                seen_syms.add(sym)
                removed_symbols.append(RemovedSymbol(file=fpath, symbol=sym, line=lineno))

    return files, flags, removed_symbols


def _find_untested_sources(files: list[FileDiffSummary]) -> list[str]:
    changed_tests = [f.path for f in files if "tests" in f.risk_zones]
    test_tokens = [Path(t).stem.lower() for t in changed_tests]

    untested: list[str] = []
    for f in files:
        if f.status == "deleted" or f.binary:
            continue
        if "tests" in f.risk_zones or "docs" in f.risk_zones or "config-deps" in f.risk_zones:
            continue
        suffix = Path(f.path).suffix.lower()
        if suffix not in SOURCE_EXTS:
            continue
        if Path(f.path).name == "__init__.py" and f.additions <= 5:
            continue
        stem = Path(f.path).stem.lower()
        # Match stem against modified test filenames (e.g., auth.py -> test_auth.py / auth.test.ts)
        matched = any(
            tok == f"test_{stem}"
            or tok == f"{stem}_test"
            or tok == f"{stem}.test"
            or tok == f"{stem}.spec"
            or stem in tok.replace(".", "_").split("_")
            for tok in test_tokens
        )
        if not matched:
            untested.append(f.path)
    return untested


def _detect_default_base(repo: Path) -> str | None:
    for candidate in ("origin/main", "main", "origin/master", "master"):
        proc = _run_git(repo, ["rev-parse", "--verify", "--quiet", candidate])
        if proc.returncode == 0:
            return candidate
    return None


def _get_git_diff(repo: Path, base: str | None, head: str, staged: bool, working_tree: bool) -> tuple[str, str]:
    check = _run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    if check.returncode != 0:
        raise RuntimeError(f"Not a git repository: {repo}")

    if staged:
        proc = _run_git(repo, ["diff", "--cached", "--unified=3", "--no-color"])
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.strip() or "git diff --cached failed")
        return proc.stdout, "staged (index vs HEAD)"

    if working_tree:
        proc = _run_git(repo, ["diff", "HEAD", "--unified=3", "--no-color"])
        if proc.returncode != 0:
            # Unborn HEAD fallback
            proc = _run_git(repo, ["diff", "--unified=3", "--no-color"])
        return proc.stdout, "working-tree vs HEAD"

    resolved_base = base or _detect_default_base(repo)
    if resolved_base:
        head_sha = _run_git(repo, ["rev-parse", head]).stdout.strip()
        base_sha = _run_git(repo, ["rev-parse", resolved_base]).stdout.strip()
        if head_sha and base_sha and head_sha == base_sha:
            # On default branch directly: fall back to HEAD~1..HEAD if available, else working tree
            parent = _run_git(repo, ["rev-parse", "--verify", "--quiet", f"{head}~1"])
            if parent.returncode == 0:
                proc = _run_git(repo, ["diff", "--unified=3", "--no-color", f"{head}~1", head])
                return proc.stdout, f"{head}~1..{head}"
            proc = _run_git(repo, ["diff", "--unified=3", "--no-color"])
            return proc.stdout, "working-tree (single-commit default branch)"

        mb = _run_git(repo, ["merge-base", resolved_base, head])
        if mb.returncode == 0 and mb.stdout.strip():
            merge_base = mb.stdout.strip()
            proc = _run_git(repo, ["diff", "--unified=3", "--no-color", merge_base, head])
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip() or "git diff failed")
            return proc.stdout, f"{resolved_base}...{head} (merge-base {merge_base[:8]})"

    # Fallback when no base branch exists
    parent = _run_git(repo, ["rev-parse", "--verify", "--quiet", f"{head}~1"])
    if parent.returncode == 0:
        proc = _run_git(repo, ["diff", "--unified=3", "--no-color", f"{head}~1", head])
        return proc.stdout, f"{head}~1..{head}"

    raise RuntimeError(
        "Could not determine a base ref to diff against. Pass --base <ref>, --staged, --working-tree, or --diff-file."
    )


def analyze(diff_text: str, diff_source: str) -> dict[str, Any]:
    files, flags, removed_symbols = parse_unified_diff(diff_text)
    total_add = sum(f.additions for f in files)
    total_del = sum(f.deletions for f in files)
    total_changed = total_add + total_del

    zone_counts: dict[str, int] = {}
    for f in files:
        for z in f.risk_zones:
            zone_counts[z] = zone_counts.get(z, 0) + 1

    severity_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    flags.sort(key=lambda fl: (severity_order.get(fl.severity, 9), fl.file, fl.line))

    untested = _find_untested_sources(files)
    high_risk_zones = {"auth-security", "database-migrations", "infra-ci", "api-contracts", "config-deps"}
    high_risk_files = [f.path for f in files if any(z in high_risk_zones for z in f.risk_zones)]

    return {
        "diff_source": diff_source,
        "summary": {
            "files_changed": len(files),
            "additions": total_add,
            "deletions": total_del,
            "total_changed_lines": total_changed,
            "size_bucket": _size_bucket(total_changed),
            "binary_files": sum(1 for f in files if f.binary),
            "risk_zone_counts": dict(sorted(zone_counts.items())),
            "high_severity_flags": sum(1 for fl in flags if fl.severity == "high"),
            "medium_severity_flags": sum(1 for fl in flags if fl.severity == "medium"),
        },
        "high_risk_files": high_risk_files,
        "untested_modified_sources": untested,
        "removed_public_symbols": [asdict(s) for s in removed_symbols],
        "red_flags": [asdict(fl) for fl in flags],
        "files": [asdict(f) for f in sorted(files, key=lambda x: -(x.additions + x.deletions))],
    }


def format_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    lines: list[str] = [
        "# PR / Diff Triage Analysis",
        "",
        f"- **Source:** `{report['diff_source']}`",
        f"- **Size:** `{s['size_bucket']}` ({s['files_changed']} files, +{s['additions']} / -{s['deletions']} lines)",
        f"- **Red Flags:** {s['high_severity_flags']} high, {s['medium_severity_flags']} medium, {len(report['red_flags'])} total",
        "",
    ]

    if s["risk_zone_counts"]:
        lines.append("## Risk Zones")
        for zone, count in s["risk_zone_counts"].items():
            lines.append(f"- `{zone}`: {count} file(s)")
        lines.append("")

    if report["red_flags"]:
        lines.append("## Static Red Flags (Added Lines)")
        for fl in report["red_flags"]:
            lines.append(
                f"- **[{fl['severity'].upper()} {fl['rule_id']}]** `{fl['file']}:{fl['line']}` — {fl['message']} (`{fl['snippet']}`)"
            )
        lines.append("")

    if report["removed_public_symbols"]:
        lines.append("## Removed Public Symbol Candidates")
        for sym in report["removed_public_symbols"]:
            lines.append(f"- `{sym['file']}:{sym['line']}` — `{sym['symbol']}`")
        lines.append("")

    if report["untested_modified_sources"]:
        lines.append("## Modified Source Files Without Matching Test Changes (Heuristic)")
        for path in report["untested_modified_sources"]:
            lines.append(f"- `{path}`")
        lines.append("")

    if report["files"]:
        lines.append("## Changed Files (Sorted by Churn)")
        lines.append("| File | Status | + | - | Risk Zones |")
        lines.append("| --- | --- | ---: | ---: | --- |")
        for f in report["files"][:40]:
            zones = ", ".join(f["risk_zones"])
            lines.append(f"| `{f['path']}` | {f['status']} | +{f['additions']} | -{f['deletions']} | {zones} |")
        if len(report["files"]) > 40:
            lines.append(f"\n_...and {len(report['files']) - 40} more file(s)._")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Analyze a git diff or PR for review triage.")
    parser.add_argument("--repo", default=".", help="Path to git repository (default: .)")
    parser.add_argument("--base", default=None, help="Base git ref (default: auto-detect main/master)")
    parser.add_argument("--head", default="HEAD", help="Head git ref (default: HEAD)")
    parser.add_argument("--staged", action="store_true", help="Analyze staged changes (git diff --cached)")
    parser.add_argument("--working-tree", action="store_true", help="Analyze uncommitted working-tree changes")
    parser.add_argument("--diff-file", default=None, help="Read unified diff from file path, or '-' for stdin")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    parser.add_argument(
        "--fail-on-high",
        action="store_true",
        help="Exit with code 1 if any high-severity static red flags are found",
    )
    args = parser.parse_args(argv)

    try:
        if args.diff_file is not None:
            if args.diff_file == "-":
                diff_text = sys.stdin.read()
                source = "stdin unified diff"
            else:
                p = Path(args.diff_file)
                if not p.is_file():
                    raise RuntimeError(f"Diff file not found: {p}")
                diff_text = p.read_text(encoding="utf-8", errors="replace")
                source = str(p)
        else:
            diff_text, source = _get_git_diff(
                Path(args.repo).resolve(),
                base=args.base,
                head=args.head,
                staged=args.staged,
                working_tree=args.working_tree,
            )
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    report = analyze(diff_text, source)
    output_format = "json" if args.json else args.format
    if output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report), end="")

    if args.fail_on_high and report["summary"]["high_severity_flags"] > 0:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
