#!/usr/bin/env python3
"""Static security, reliability, and cost auditor for GitHub Actions workflows.

Audits .github/workflows/*.{yml,yaml} with exact 1-indexed line numbers and zero
external dependencies (Python 3.9+ standard library).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

UNTRUSTED_EXPR_RE = re.compile(
    r"\$\{\{[^}]*\b("
    r"github\.event\.issue\.(?:title|body)"
    r"|github\.event\.pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)"
    r"|github\.event\.comment\.body"
    r"|github\.event\.review\.body"
    r"|github\.event\.review_comment\.body"
    r"|github\.event\.discussion\.(?:title|body)"
    r"|github\.event\.pages\[[^\]]*\]\.page_name"
    r"|github\.event\.commits\[[^\]]*\]\.(?:message|author\.(?:name|email))"
    r"|github\.event\.head_commit\.(?:message|author\.(?:name|email))"
    r"|github\.head_ref"
    r")\b[^}]*\}\}"
)

SECRETS_EXPR_RE = re.compile(r"\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}")
PR_HEAD_REF_RE = re.compile(
    r"github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|refs/pull/"
)

DEPRECATED_RUNNERS = {
    "ubuntu-18.04": "ubuntu-24.04",
    "ubuntu-20.04": "ubuntu-24.04",
    "macos-11": "macos-15",
    "macos-12": "macos-15",
    "macos-13": "macos-15",
    "windows-2019": "windows-2022",
}

LEGACY_ACTION_MAJORS: dict[str, set[str]] = {
    "actions/checkout": {"v1", "v2", "v3"},
    "actions/setup-node": {"v1", "v2", "v3"},
    "actions/setup-python": {"v1", "v2", "v3", "v4"},
    "actions/cache": {"v1", "v2", "v3"},
    "actions/upload-artifact": {"v1", "v2", "v3"},
    "actions/download-artifact": {"v1", "v2", "v3"},
}

SHA40_RE = re.compile(r"^[0-9a-fA-F]{40}$")
MUTABLE_BRANCH_RE = re.compile(r"^(?:main|master|latest|head|dev|develop|trunk)$", re.IGNORECASE)
WRITE_PERMS_SENSITIVE = frozenset({"contents", "packages", "id-token", "actions", "security-events", "deployments"})


@dataclass
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str
    remediation: str


def _strip_comment(val: str) -> str:
    in_quote: str | None = None
    for idx, ch in enumerate(val):
        if in_quote:
            if ch == in_quote:
                in_quote = None
            continue
        if ch in ('"', "'"):
            in_quote = ch
        elif ch == "#" and (idx == 0 or val[idx - 1].isspace()):
            return val[:idx].strip()
    return val.strip()


def _unquote(val: str) -> str:
    s = _strip_comment(val).strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def _indent_of(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _collect_block(lines: list[str], start_idx: int, parent_indent: int) -> list[tuple[int, str]]:
    """Collect indented lines belonging to a YAML block starting after start_idx."""
    block: list[tuple[int, str]] = []
    i = start_idx + 1
    while i < len(lines):
        raw = lines[i]
        stripped = raw.strip()
        if not stripped:
            block.append((i + 1, ""))
            i += 1
            continue
        ind = _indent_of(raw)
        if ind <= parent_indent:
            break
        block.append((i + 1, raw))
        i += 1
    return block


def _extract_triggers(lines: list[str]) -> set[str]:
    triggers: set[str] = set()
    for idx, raw in enumerate(lines):
        if _indent_of(raw) != 0:
            continue
        m = re.match(r"""^['"]?on['"]?\s*:(.*)$""", raw)
        if not m:
            continue
        rest = _strip_comment(m.group(1)).strip()
        if rest:
            if rest.startswith("[") and rest.endswith("]"):
                for part in rest[1:-1].split(","):
                    tok = _unquote(part).strip()
                    if tok:
                        triggers.add(tok)
            else:
                triggers.add(_unquote(rest))
        else:
            block = _collect_block(lines, idx, 0)
            min_ind: int | None = None
            for _, bline in block:
                s = bline.strip()
                if not s or s.startswith("#"):
                    continue
                ind = _indent_of(bline)
                if min_ind is None:
                    min_ind = ind
                if ind == min_ind:
                    if s.startswith("- "):
                        triggers.add(_unquote(s[2:]))
                    elif ":" in s:
                        triggers.add(_unquote(s.split(":", 1)[0]))
        break
    return triggers


def _audit_uses_ref(
    uses_val: str, rel: str, line_no: int, findings: list[Finding]
) -> None:
    ref_spec = _unquote(uses_val)
    if not ref_spec or ref_spec.startswith("./") or ref_spec.startswith(".\\"):
        return

    if ref_spec.startswith("docker://"):
        if "@sha256:" not in ref_spec:
            findings.append(
                Finding(
                    "GHA010",
                    "medium",
                    rel,
                    line_no,
                    f"Docker action '{ref_spec}' is not pinned to an immutable @sha256 digest",
                    "Pin container image references with '@sha256:<digest>'.",
                )
            )
        return

    if "@" not in ref_spec:
        findings.append(
            Finding(
                "GHA005",
                "high",
                rel,
                line_no,
                f"Action reference '{ref_spec}' has no version or commit SHA",
                "Pin action to a full 40-character commit SHA with a version comment (e.g., @<sha> # v7.0.1).",
            )
        )
        return

    action_name, ref = ref_spec.rsplit("@", 1)
    # Normalize owner/repo from owner/repo/subpath
    parts = action_name.split("/")
    base_action = "/".join(parts[:2]).lower() if len(parts) >= 2 else action_name.lower()

    if base_action in LEGACY_ACTION_MAJORS:
        major_tag = ref.split(".", 1)[0].lower()
        if major_tag in LEGACY_ACTION_MAJORS[base_action]:
            findings.append(
                Finding(
                    "GHA008",
                    "medium",
                    rel,
                    line_no,
                    f"Legacy action major version '{action_name}@{ref}' may rely on deprecated Node runtimes",
                    f"Upgrade '{base_action}' to a current release pinned by full 40-char commit SHA.",
                )
            )

    if not SHA40_RE.match(ref):
        sev = "high" if MUTABLE_BRANCH_RE.match(ref) else "medium"
        kind = "mutable branch" if sev == "high" else "mutable tag"
        findings.append(
            Finding(
                "GHA005",
                sev,
                rel,
                line_no,
                f"Action '{action_name}@{ref}' is pinned to a {kind}, not a 40-char commit SHA",
                "Pin to the exact 40-character commit SHA and keep the version in a trailing comment (# vX.Y.Z).",
            )
        )


def _audit_permissions_block(
    lines: list[str], idx: int, indent: int, rel: str, scope: str, findings: list[Finding]
) -> bool:
    """Audit a permissions: declaration. Returns True if permissions were found."""
    raw = lines[idx]
    rest = _strip_comment(raw.split(":", 1)[1]).strip()
    line_no = idx + 1
    if rest:
        val = _unquote(rest).lower()
        if val == "write-all":
            findings.append(
                Finding(
                    "GHA003",
                    "high",
                    rel,
                    line_no,
                    f"Overly broad '{scope}' permissions: write-all grants full GITHUB_TOKEN write access",
                    "Declare least-privilege permissions explicitly (e.g., contents: read).",
                )
            )
        return True

    block = _collect_block(lines, idx, indent)
    if scope == "workflow":
        for bline_no, bline in block:
            s = bline.strip()
            if not s or s.startswith("#") or ":" not in s:
                continue
            k, v = [p.strip() for p in s.split(":", 1)]
            perm_key = _unquote(k).lower()
            perm_val = _unquote(v).lower()
            if perm_key in WRITE_PERMS_SENSITIVE and perm_val == "write":
                findings.append(
                    Finding(
                        "GHA003",
                        "medium",
                        rel,
                        bline_no,
                        f"Top-level workflow grants '{perm_key}: write' to every job",
                        "Set top-level permissions to 'contents: read' (or '{}') and grant write permissions only on the specific job that needs it.",
                    )
                )
    return True


def audit_workflow_file(path: Path, rel: str) -> list[Finding]:
    findings: list[Finding] = []
    text = path.read_text(encoding="utf-8", errors="replace").replace("\r\n", "\n")
    lines = text.splitlines()
    if not lines:
        return findings

    triggers = _extract_triggers(lines)
    has_prt = "pull_request_target" in triggers
    has_top_permissions = False
    has_top_concurrency = False
    jobs_start_idx: int | None = None

    for idx, raw in enumerate(lines):
        if _indent_of(raw) != 0:
            continue
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if re.match(r"^permissions\s*:", stripped):
            has_top_permissions = _audit_permissions_block(lines, idx, 0, rel, "workflow", findings)
        elif re.match(r"^concurrency\s*:", stripped):
            has_top_concurrency = True
        elif re.match(r"^jobs\s*:", stripped):
            jobs_start_idx = idx

    if ("pull_request" in triggers or "pull_request_target" in triggers) and not has_top_concurrency:
        # Check if any job defines concurrency
        has_any_job_concurrency = any(
            re.match(r"^\s+concurrency\s*:", ln) for ln in lines
        )
        if not has_any_job_concurrency:
            findings.append(
                Finding(
                    "GHA007",
                    "low",
                    rel,
                    1,
                    "PR workflow does not declare a 'concurrency:' group to cancel superseded runs",
                    "Add a workflow-level concurrency group with 'cancel-in-progress: true' for PR workflows.",
                )
            )

    if jobs_start_idx is None:
        if not has_top_permissions:
            findings.append(
                Finding(
                    "GHA004",
                    "medium",
                    rel,
                    1,
                    "Workflow does not declare an explicit top-level 'permissions:' block",
                    "Add 'permissions: { contents: read }' at workflow root to enforce least privilege.",
                )
            )
        return findings

    # Locate individual jobs directly under jobs:
    job_block = _collect_block(lines, jobs_start_idx, 0)
    job_indent: int | None = None
    job_starts: list[tuple[int, str, int]] = []  # (0-based idx, job_id, indent)
    for line_no, raw in job_block:
        s = raw.strip()
        if not s or s.startswith("#"):
            continue
        ind = _indent_of(raw)
        if job_indent is None:
            job_indent = ind
        if ind == job_indent and ":" in s and not s.startswith("- "):
            job_id = _unquote(s.split(":", 1)[0])
            job_starts.append((line_no - 1, job_id, ind))

    all_jobs_have_perms = len(job_starts) > 0

    for j_pos, (j_idx, job_id, j_ind) in enumerate(job_starts):
        end_idx = job_starts[j_pos + 1][0] if j_pos + 1 < len(job_starts) else len(lines)
        job_lines = [(i, lines[i]) for i in range(j_idx + 1, end_idx)]
        # Stop if another top-level key appears after jobs:
        trimmed_job_lines: list[tuple[int, str]] = []
        for li, lraw in job_lines:
            if lraw.strip() and not lraw.strip().startswith("#") and _indent_of(lraw) <= 0:
                break
            trimmed_job_lines.append((li, lraw))

        job_prop_indent: int | None = None
        for _, lraw in trimmed_job_lines:
            s = lraw.strip()
            if s and not s.startswith("#"):
                job_prop_indent = _indent_of(lraw)
                break
        if job_prop_indent is None:
            continue

        has_timeout = False
        has_job_perms = False
        is_reusable_caller = False
        steps_idx: int | None = None

        for li, lraw in trimmed_job_lines:
            s = lraw.strip()
            if not s or s.startswith("#"):
                continue
            ind = _indent_of(lraw)
            if ind != job_prop_indent:
                continue
            if re.match(r"^timeout-minutes\s*:", s):
                has_timeout = True
            elif re.match(r"^permissions\s*:", s):
                has_job_perms = _audit_permissions_block(lines, li, ind, rel, f"job '{job_id}'", findings)
            elif re.match(r"^uses\s*:", s):
                is_reusable_caller = True
                _audit_uses_ref(s.split(":", 1)[1], rel, li + 1, findings)
            elif re.match(r"^runs-on\s*:", s):
                runner_raw = _unquote(s.split(":", 1)[1]).lower()
                for dep_runner, replacement in DEPRECATED_RUNNERS.items():
                    if dep_runner in runner_raw:
                        findings.append(
                            Finding(
                                "GHA008",
                                "medium",
                                rel,
                                li + 1,
                                f"Job '{job_id}' uses deprecated runner '{dep_runner}'",
                                f"Migrate runner to '{replacement}' (or 'ubuntu-latest' / current supported image).",
                            )
                        )
            elif re.match(r"^steps\s*:", s):
                steps_idx = li

        if not has_job_perms:
            all_jobs_have_perms = False

        if not has_timeout and not is_reusable_caller:
            findings.append(
                Finding(
                    "GHA006",
                    "medium",
                    rel,
                    j_idx + 1,
                    f"Job '{job_id}' has no 'timeout-minutes' limit (defaults to 360 minutes)",
                    "Set an explicit 'timeout-minutes:' (e.g., 15 or 30) to prevent hung jobs from burning CI minutes.",
                )
            )

        if steps_idx is not None:
            _audit_steps(lines, steps_idx, job_prop_indent, rel, has_prt, findings)

    if not has_top_permissions and not all_jobs_have_perms:
        findings.append(
            Finding(
                "GHA004",
                "medium",
                rel,
                1,
                "Workflow lacks an explicit 'permissions:' block (relies on repo/org default GITHUB_TOKEN scope)",
                "Declare top-level 'permissions: { contents: read }' and grant additional scopes per job only where required.",
            )
        )

    return findings


def _audit_steps(
    lines: list[str],
    steps_idx: int,
    steps_indent: int,
    rel: str,
    has_prt: bool,
    findings: list[Finding],
) -> None:
    step_block = _collect_block(lines, steps_idx, steps_indent)
    if not step_block:
        return

    # Partition step_block into individual steps starting with "- "
    steps: list[list[tuple[int, str]]] = []
    step_dash_indent: int | None = None
    for line_no, raw in step_block:
        s = raw.strip()
        if not s or s.startswith("#"):
            if steps:
                steps[-1].append((line_no, raw))
            continue
        ind = _indent_of(raw)
        if s.startswith("- ") or s == "-":
            if step_dash_indent is None or ind <= step_dash_indent:
                step_dash_indent = ind
                steps.append([(line_no, raw)])
                continue
        if steps:
            steps[-1].append((line_no, raw))

    for step in steps:
        is_checkout = False
        checkout_line = step[0][0]
        prt_unsafe_ref_line: int | None = None

        i = 0
        while i < len(step):
            line_no, raw = step[i]
            s = raw.strip()
            if not s or s.startswith("#"):
                i += 1
                continue
            # Normalize leading "- " on first key of step
            key_text = s[2:].strip() if s.startswith("- ") else s
            key_indent = _indent_of(raw) + (2 if s.startswith("- ") else 0)

            if re.match(r"^uses\s*:", key_text):
                uses_val = key_text.split(":", 1)[1]
                _audit_uses_ref(uses_val, rel, line_no, findings)
                clean_uses = _unquote(uses_val).lower()
                if clean_uses.startswith("actions/checkout@"):
                    is_checkout = True
                    checkout_line = line_no
            elif re.match(r"^ref\s*:", key_text) and has_prt:
                ref_val = key_text.split(":", 1)[1]
                if PR_HEAD_REF_RE.search(ref_val):
                    prt_unsafe_ref_line = line_no
            elif re.match(r"^run\s*:", key_text):
                rest = key_text.split(":", 1)[1].strip()
                run_lines: list[tuple[int, str]] = []
                if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                    i += 1
                    while i < len(step):
                        r_lno, r_raw = step[i]
                        if not r_raw.strip():
                            run_lines.append((r_lno, ""))
                            i += 1
                            continue
                        if _indent_of(r_raw) <= key_indent:
                            break
                        run_lines.append((r_lno, r_raw))
                        i += 1
                    _audit_run_lines(run_lines, rel, findings)
                    continue
                else:
                    run_lines.append((line_no, rest))
                    _audit_run_lines(run_lines, rel, findings)
            i += 1

        if has_prt and is_checkout and prt_unsafe_ref_line is not None:
            findings.append(
                Finding(
                    "GHA001",
                    "critical",
                    rel,
                    prt_unsafe_ref_line or checkout_line,
                    "pull_request_target workflow checks out untrusted PR head code with privileged token/secrets access",
                    "Avoid checking out PR head in pull_request_target; split into an unprivileged pull_request workflow + workflow_run consumer, or never run untrusted code/scripts.",
                )
            )


def _audit_run_lines(run_lines: list[tuple[int, str]], rel: str, findings: list[Finding]) -> None:
    for line_no, text in run_lines:
        m_untrusted = UNTRUSTED_EXPR_RE.search(text)
        if m_untrusted:
            expr = m_untrusted.group(1)
            findings.append(
                Finding(
                    "GHA002",
                    "high",
                    rel,
                    line_no,
                    f"Direct script injection risk: untrusted '${{{{ {expr} }}}}' interpolated inside 'run:' shell command",
                    "Pass the expression through a step 'env:' variable and reference it as a quoted shell variable (\"$VAR\").",
                )
            )
        m_sec = SECRETS_EXPR_RE.search(text)
        if m_sec:
            findings.append(
                Finding(
                    "GHA009",
                    "high",
                    rel,
                    line_no,
                    f"Secret expression '{m_sec.group(0)}' interpolated directly inside 'run:' script",
                    "Pass secrets via step 'env:' instead of direct '${{ secrets.* }}' shell interpolation to prevent command injection or accidental command-line exposure.",
                )
            )


def discover_workflows(target: Path) -> list[Path]:
    target = target.resolve()
    if target.is_file():
        return [target]
    wf_dir = target / ".github" / "workflows"
    if wf_dir.is_dir():
        search_root = wf_dir
    else:
        search_root = target
    return sorted(
        p
        for p in search_root.iterdir()
        if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )


def audit_path(target: Path) -> dict[str, Any]:
    target = target.resolve()
    files = discover_workflows(target)
    all_findings: list[Finding] = []
    base = target.parent if target.is_file() else target

    for wf in files:
        try:
            rel = str(wf.relative_to(base))
        except ValueError:
            rel = wf.name
        all_findings.extend(audit_workflow_file(wf, rel))

    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.line, f.rule_id))
    counts = {sev: sum(1 for f in all_findings if f.severity == sev) for sev in ("critical", "high", "medium", "low")}

    return {
        "target": str(target),
        "workflows_scanned": len(files),
        "workflow_files": [
            str(f.relative_to(base)) if base in f.parents else f.name for f in files
        ],
        "finding_counts": counts,
        "findings": [asdict(f) for f in all_findings],
    }


def format_markdown(report: dict[str, Any]) -> str:
    c = report["finding_counts"]
    lines: list[str] = [
        "# GitHub Actions Workflow Audit",
        "",
        f"- **Workflows Scanned:** {report['workflows_scanned']}",
        f"- **Findings:** {c['critical']} critical, {c['high']} high, {c['medium']} medium, {c['low']} low",
        "",
    ]

    if report["findings"]:
        lines.append("## Findings")
        for f in report["findings"]:
            lines.append(
                f"- **[{f['severity'].upper()} {f['rule_id']}]** `{f['file']}:{f['line']}` — {f['message']}. _{f['remediation']}_"
            )
        lines.append("")
    else:
        lines.append("All scanned GitHub Actions workflows passed with zero findings.\n")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Audit GitHub Actions workflows for security, supply-chain, and reliability issues."
    )
    parser.add_argument(
        "--path",
        default=".",
        help="Repository root, .github/workflows directory, or single workflow file (default: .)",
    )
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    parser.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low"),
        default=None,
        help="Exit 1 if any finding meets or exceeds this severity threshold",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.exists():
        print(f"Error: path not found: {target}", file=sys.stderr)
        return 2

    report = audit_path(target)
    output_format = "json" if args.json else args.format
    if output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report), end="")

    if args.fail_on:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER.get(f["severity"], 9) <= threshold for f in report["findings"]):
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
