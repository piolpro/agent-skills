#!/usr/bin/env python3
"""Collect deterministic git debugging context and bisect readiness plans.

Reports:
  - Repository bisect readiness (clean working tree, shallow clone check, in-progress operations)
  - Recent commits touching suspect paths (with churn stats and dependency/config change flags)
  - High-churn file hotspots in the inspected window
  - Exact git bisect range metrics (commit count, ancestor check, log2 step count, ready commands)

Zero external dependencies (Python 3.9+ standard library).
"""

from __future__ import annotations

import argparse
import json
import math
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

DEP_CONFIG_RE = re.compile(
    r"(?:^|/)(?:package\.json|package-lock\.json|pnpm-lock\.yaml|yarn\.lock|pyproject\.toml|requirements[^/]*\.txt|uv\.lock|poetry\.lock|go\.mod|go\.sum|cargo\.toml|cargo\.lock|dockerfile|docker-compose|\.github/workflows/)",
    re.IGNORECASE,
)


def _run_git(repo: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def _git_path_exists(repo: Path, rel: str) -> bool:
    proc = _run_git(repo, ["rev-parse", "--git-path", rel])
    if proc.returncode != 0 or not proc.stdout.strip():
        return False
    p = Path(proc.stdout.strip())
    if not p.is_absolute():
        p = repo / p
    return p.exists()


def _check_readiness(repo: Path) -> dict[str, Any]:
    branch_proc = _run_git(repo, ["rev-parse", "--abbrev-ref", "HEAD"])
    head_proc = _run_git(repo, ["log", "-1", "--format=%h%x1f%H%x1f%cI%x1f%s"])
    if head_proc.returncode != 0 or not head_proc.stdout.strip():
        raise RuntimeError("Repository has no commits yet.")

    parts = head_proc.stdout.strip().split("\x1f")
    status_proc = _run_git(repo, ["status", "--porcelain"])
    dirty_lines = [ln for ln in status_proc.stdout.splitlines() if ln.strip()]

    shallow_proc = _run_git(repo, ["rev-parse", "--is-shallow-repository"])
    is_shallow = shallow_proc.returncode == 0 and shallow_proc.stdout.strip() == "true"

    in_progress: list[str] = []
    for label, marker in (
        ("bisect", "BISECT_LOG"),
        ("merge", "MERGE_HEAD"),
        ("rebase", "rebase-merge"),
        ("rebase-apply", "rebase-apply"),
        ("cherry-pick", "CHERRY_PICK_HEAD"),
    ):
        if _git_path_exists(repo, marker):
            in_progress.append(label)

    warnings: list[str] = []
    if dirty_lines:
        warnings.append(
            f"Working tree has {len(dirty_lines)} uncommitted change(s); stash or commit before running git bisect."
        )
    if is_shallow:
        warnings.append(
            "Repository is a shallow clone; run 'git fetch --unshallow' (or deepen history) before bisecting."
        )
    if in_progress:
        warnings.append(f"Git operation(s) already in progress: {', '.join(in_progress)}.")

    return {
        "branch": branch_proc.stdout.strip() or "HEAD",
        "head_short": parts[0],
        "head_sha": parts[1],
        "head_date": parts[2],
        "head_subject": parts[3] if len(parts) > 3 else "",
        "working_tree_clean": len(dirty_lines) == 0,
        "dirty_file_count": len(dirty_lines),
        "is_shallow_clone": is_shallow,
        "in_progress_operations": in_progress,
        "bisect_ready": len(dirty_lines) == 0 and not is_shallow and len(in_progress) == 0,
        "warnings": warnings,
    }


def _collect_commits(
    repo: Path,
    bad_ref: str,
    good_ref: str | None,
    paths: list[str],
    since: str | None,
    limit: int,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    rev_spec = f"{good_ref}..{bad_ref}" if good_ref else bad_ref
    cmd = [
        "log",
        rev_spec,
        f"-n{limit}",
        "--numstat",
        "--format=%x1e%h%x1f%H%x1f%cI%x1f%an%x1f%s",
    ]
    if since:
        cmd.append(f"--since={since}")
    if paths:
        cmd.append("--")
        cmd.extend(paths)

    proc = _run_git(repo, cmd)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git log failed for {rev_spec}")

    commits: list[dict[str, Any]] = []
    file_touches: dict[str, dict[str, int]] = {}

    for record in proc.stdout.split("\x1e"):
        record = record.strip("\n")
        if not record:
            continue
        lines = record.splitlines()
        header = lines[0].split("\x1f")
        if len(header) < 5:
            continue
        short_sha, full_sha, date_iso, author, subject = header[:5]
        additions = 0
        deletions = 0
        touched_files: list[str] = []
        dep_or_config_touched = False

        for stat_line in lines[1:]:
            if not stat_line.strip():
                continue
            cols = stat_line.split("\t", 2)
            if len(cols) != 3:
                continue
            add_s, del_s, fpath = cols
            a = int(add_s) if add_s.isdigit() else 0
            d = int(del_s) if del_s.isdigit() else 0
            additions += a
            deletions += d
            touched_files.append(fpath)
            if DEP_CONFIG_RE.search(fpath):
                dep_or_config_touched = True
            entry = file_touches.setdefault(fpath, {"commits": 0, "churn": 0})
            entry["commits"] += 1
            entry["churn"] += a + d

        commits.append(
            {
                "short_sha": short_sha,
                "sha": full_sha,
                "date": date_iso,
                "author": author,
                "subject": subject,
                "files_changed": len(touched_files),
                "additions": additions,
                "deletions": deletions,
                "touches_deps_or_ci": dep_or_config_touched,
                "sample_files": touched_files[:8],
            }
        )

    hotspots = [
        {"path": fpath, "commits": info["commits"], "churn": info["churn"]}
        for fpath, info in sorted(
            file_touches.items(), key=lambda kv: (-kv[1]["commits"], -kv[1]["churn"], kv[0])
        )[:15]
    ]
    return commits, hotspots


def _build_bisect_plan(
    repo: Path, bad_ref: str, good_ref: str | None, commits: list[dict[str, Any]]
) -> dict[str, Any]:
    resolved_bad = _run_git(repo, ["rev-parse", "--verify", f"{bad_ref}^{{commit}}"])
    if resolved_bad.returncode != 0:
        raise RuntimeError(f"Invalid --bad ref: {bad_ref}")
    bad_sha = resolved_bad.stdout.strip()

    chosen_good = good_ref
    good_source = "explicit"
    if not chosen_good:
        # Suggest latest reachable tag or oldest commit in window
        tag_proc = _run_git(repo, ["describe", "--tags", "--abbrev=0", bad_ref])
        if tag_proc.returncode == 0 and tag_proc.stdout.strip():
            chosen_good = tag_proc.stdout.strip()
            good_source = "suggested-latest-tag"
        elif len(commits) >= 2:
            chosen_good = commits[-1]["short_sha"]
            good_source = "suggested-window-oldest"

    if not chosen_good:
        return {
            "available": False,
            "reason": "Need at least 2 commits or an explicit --good ref to compute a bisect range.",
        }

    resolved_good = _run_git(repo, ["rev-parse", "--verify", f"{chosen_good}^{{commit}}"])
    if resolved_good.returncode != 0:
        raise RuntimeError(f"Invalid --good ref: {chosen_good}")
    good_sha = resolved_good.stdout.strip()

    anc = _run_git(repo, ["merge-base", "--is-ancestor", good_sha, bad_sha])
    is_ancestor = anc.returncode == 0

    count_proc = _run_git(repo, ["rev-list", "--count", f"{good_sha}..{bad_sha}"])
    total_commits = int(count_proc.stdout.strip()) if count_proc.returncode == 0 and count_proc.stdout.strip().isdigit() else 0

    fp_proc = _run_git(repo, ["rev-list", "--first-parent", "--count", f"{good_sha}..{bad_sha}"])
    first_parent_commits = int(fp_proc.stdout.strip()) if fp_proc.returncode == 0 and fp_proc.stdout.strip().isdigit() else 0

    est_steps = math.ceil(math.log2(total_commits)) if total_commits > 1 else total_commits

    warnings: list[str] = []
    if not is_ancestor:
        warnings.append(
            f"'{chosen_good}' is not a direct ancestor of '{bad_ref}'; git bisect will test merge-base history."
        )
    if total_commits == 0:
        warnings.append(f"Range {chosen_good}..{bad_ref} contains 0 commits.")

    return {
        "available": True,
        "good_ref": chosen_good,
        "good_sha": good_sha[:10],
        "good_source": good_source,
        "bad_ref": bad_ref,
        "bad_sha": bad_sha[:10],
        "good_is_ancestor_of_bad": is_ancestor,
        "commits_in_range": total_commits,
        "first_parent_commits": first_parent_commits,
        "estimated_bisect_steps": est_steps,
        "warnings": warnings,
        "commands": [
            f"git bisect start {bad_ref} {chosen_good}",
            "git bisect run <path/to/oracle.sh>",
            "git bisect reset",
        ],
    }


def format_markdown(report: dict[str, Any]) -> str:
    r = report["readiness"]
    bp = report["bisect_plan"]
    lines: list[str] = [
        "# Git Debugging & Bisect Context",
        "",
        f"- **Branch / HEAD:** `{r['branch']}` @ `{r['head_short']}` ({r['head_subject']})",
        f"- **Bisect Ready:** {'YES' if r['bisect_ready'] else 'NO'} "
        f"(clean tree: {r['working_tree_clean']}, shallow: {r['is_shallow_clone']})",
    ]
    if r["warnings"]:
        lines.append("")
        lines.append("## Readiness Warnings")
        for w in r["warnings"]:
            lines.append(f"- {w}")

    lines.append("")
    lines.append("## Bisect Plan")
    if bp.get("available"):
        lines.append(
            f"- **Range:** `{bp['good_ref']}` (`{bp['good_sha']}`, {bp['good_source']}) .. "
            f"`{bp['bad_ref']}` (`{bp['bad_sha']}`)"
        )
        lines.append(
            f"- **Commits:** {bp['commits_in_range']} total ({bp['first_parent_commits']} first-parent) "
            f"-> ~{bp['estimated_bisect_steps']} bisect step(s)"
        )
        for w in bp.get("warnings", []):
            lines.append(f"- **Warning:** {w}")
        lines.append("```bash")
        lines.extend(bp["commands"])
        lines.append("```")
    else:
        lines.append(f"- {bp.get('reason', 'Unavailable')}")

    if report["hotspots"]:
        lines.append("")
        lines.append("## File Churn Hotspots")
        lines.append("| File | Commits | Total Churn |")
        lines.append("| --- | ---: | ---: |")
        for h in report["hotspots"]:
            lines.append(f"| `{h['path']}` | {h['commits']} | {h['churn']} |")

    if report["recent_commits"]:
        lines.append("")
        lines.append("## Recent Commits")
        lines.append("| Commit | Date | Files | +/- | Deps/CI | Subject |")
        lines.append("| --- | --- | ---: | --- | --- | --- |")
        for c in report["recent_commits"]:
            dep_flag = "yes" if c["touches_deps_or_ci"] else "-"
            subj = c["subject"].replace("|", "\\|")
            lines.append(
                f"| `{c['short_sha']}` | {c['date'][:10]} | {c['files_changed']} | "
                f"+{c['additions']}/-{c['deletions']} | {dep_flag} | {subj} |"
            )

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Collect deterministic git history context and bisect plan for root-cause debugging."
    )
    parser.add_argument("--repo", default=".", help="Path to git repository (default: .)")
    parser.add_argument(
        "--path",
        action="append",
        default=[],
        help="Suspect file or directory path to scope git history (repeatable)",
    )
    parser.add_argument("--good", default=None, help="Known-good commit or tag")
    parser.add_argument("--bad", default="HEAD", help="Known-bad commit or ref (default: HEAD)")
    parser.add_argument("--since", default=None, help="Limit log window (e.g., '2 weeks ago' or '2026-10-01')")
    parser.add_argument("--limit", type=int, default=25, help="Max recent commits to inspect (default: 25)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    args = parser.parse_args(argv)

    repo = Path(args.repo).resolve()
    check = _run_git(repo, ["rev-parse", "--is-inside-work-tree"])
    if check.returncode != 0:
        print(f"Error: not a git repository: {repo}", file=sys.stderr)
        return 2

    try:
        readiness = _check_readiness(repo)
        commits, hotspots = _collect_commits(
            repo=repo,
            bad_ref=args.bad,
            good_ref=args.good,
            paths=args.path,
            since=args.since,
            limit=max(1, args.limit),
        )
        bisect_plan = _build_bisect_plan(repo, args.bad, args.good, commits)
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    report = {
        "repo": str(repo),
        "scoped_paths": args.path,
        "readiness": readiness,
        "bisect_plan": bisect_plan,
        "hotspots": hotspots,
        "recent_commits": commits,
    }

    output_format = "json" if args.json else args.format
    if output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
