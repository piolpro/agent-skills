#!/usr/bin/env python3
"""Discover untested source modules and weak-test smells across Python, JS/TS, Go, and Rust.

Uses Python's stdlib AST for Python complexity & assertion analysis and clean
token/regex analysis for JS/TS, Go, and Rust. Zero external dependencies (Python 3.9+).
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import subprocess
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

SKIP_DIRS = frozenset(
    {
        ".git",
        "node_modules",
        ".venv",
        "venv",
        "env",
        "__pycache__",
        ".tox",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        "vendor",
        ".next",
        ".nuxt",
        "coverage",
        "migrations",
        "alembic",
    }
)

EXT_TO_LANG = {
    ".py": "python",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "typescript",
    ".go": "go",
    ".rs": "rust",
}

CONFIG_SKIP_RE = re.compile(
    r"(?:^|/)(?:setup\.py|conftest\.py|manage\.py|__main__\.py|[^/]+\.config\.[jt]sx?|"
    r"[^/]+\.config\.[mc]js|[^/]+\.d\.ts|eslint\.config\.[^/]+|vite\.config\.[^/]+|"
    r"vitest\.config\.[^/]+|jest\.config\.[^/]+|webpack\.config\.[^/]+|next\.config\.[^/]+)$",
    re.IGNORECASE,
)

GENERATED_HEADER_RE = re.compile(r"Code generated .* DO NOT EDIT|@generated", re.IGNORECASE)

TEST_DIR_PARTS = frozenset({"test", "tests", "__tests__", "spec", "specs", "e2e"})

FOCUSED_TEST_RE = re.compile(r"\b(?:describe|it|test|context)\.only\s*\(|\b(?:fit|fdescribe)\s*\(")
SKIPPED_TEST_RE = re.compile(
    r"@(?:pytest\.mark\.skip(?:if)?|unittest\.skip(?:If|Unless)?)\b"
    r"|\b(?:describe|it|test|context)\.skip\s*\("
    r"|\b(?:xit|xtest|xdescribe)\s*\("
    r"|\bt\.Skip(?:f|Now)?\s*\("
    r"|#\[ignore(?:\s*=\s*\"[^\"]*\")?\]"
)


@dataclass
class SourceModule:
    path: str
    language: str
    loc: int
    functions: int
    public_functions: int
    branches: int
    priority_score: int
    matched_tests: list[str] = field(default_factory=list)
    inline_tests: bool = False


@dataclass
class TestSmell:
    rule_id: str
    severity: str
    file: str
    line: int
    message: str


def _is_test_file(rel_path: str, lang: str) -> bool:
    p = Path(rel_path)
    name = p.name
    parts_low = {part.lower() for part in p.parts[:-1]}
    if lang == "python":
        if name == "conftest.py":
            return False
        if name.startswith("test_") or name.endswith("_test.py"):
            return True
        return bool(parts_low & TEST_DIR_PARTS) and name != "__init__.py"
    if lang in ("javascript", "typescript"):
        if re.search(r"\.(?:test|spec)\.[^.]+$", name, re.IGNORECASE):
            return True
        return bool(parts_low & TEST_DIR_PARTS)
    if lang == "go":
        return name.endswith("_test.go")
    if lang == "rust":
        return bool(parts_low & {"tests", "benches"})
    return False


def _strip_c_style_comments(text: str) -> str:
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    text = re.sub(r"//[^\n]*", "", text)
    return text


def _analyze_python_source(text: str) -> tuple[int, int, int, int]:
    """Return (non_blank_loc, functions, public_functions, branches)."""
    loc = sum(1 for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#"))
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return loc, 0, 0, 0

    functions = 0
    public_functions = 0
    branches = 0
    match_cls = getattr(ast, "Match", None)
    try_star_cls = getattr(ast, "TryStar", None)

    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions += 1
            if not node.name.startswith("_"):
                public_functions += 1
        elif isinstance(
            node,
            (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.ExceptHandler, ast.IfExp, ast.BoolOp),
        ):
            branches += 1
        elif match_cls is not None and isinstance(node, match_cls):
            branches += 1
        elif try_star_cls is not None and isinstance(node, try_star_cls):
            branches += 1

    return loc, functions, public_functions, branches


def _analyze_generic_source(text: str, lang: str) -> tuple[int, int, int, int, bool]:
    """Return (loc, functions, public_functions, branches, has_inline_tests)."""
    has_inline = lang == "rust" and bool(re.search(r"#\[cfg\(test\)\]", text))
    # Exclude Rust inline #[cfg(test)] block from production complexity if present
    scan_text = text.split("#[cfg(test)]", 1)[0] if has_inline else text
    stripped = _strip_c_style_comments(scan_text)
    loc = sum(1 for ln in stripped.splitlines() if ln.strip())

    if lang in ("javascript", "typescript"):
        funcs = len(
            re.findall(
                r"\b(?:async\s+)?function\s+\w+\s*\(|\b(?:const|let|var)\s+\w+\s*=\s*(?:async\s*)?\([^)]*\)\s*=>",
                stripped,
            )
        )
        pub_funcs = len(
            re.findall(
                r"\bexport\s+(?:default\s+)?(?:async\s+)?(?:function|class|const)\s+\w+",
                stripped,
            )
        )
    elif lang == "go":
        funcs = len(re.findall(r"(?m)^func\s+(?:\([^)]*\)\s*)?\w+\s*\(", stripped))
        pub_funcs = len(re.findall(r"(?m)^func\s+(?:\([^)]*\)\s*)?[A-Z]\w*\s*\(", stripped))
    else:  # rust
        funcs = len(re.findall(r"\b(?:async\s+)?fn\s+\w+", stripped))
        pub_funcs = len(re.findall(r"\bpub(?:\([^)]*\))?\s+(?:async\s+)?fn\s+\w+", stripped))

    branches = len(re.findall(r"\b(?:if|else\s+if|for|while|switch|case|catch|match)\b|&&|\|\|", stripped))
    return loc, funcs, pub_funcs, branches, has_inline


def _decorator_name(dec: ast.expr) -> str:
    node = dec.func if isinstance(dec, ast.Call) else dec
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _scan_test_smells(rel_path: str, lang: str, text: str) -> list[TestSmell]:
    smells: list[TestSmell] = []
    if lang != "python":
        for line_no, line in enumerate(text.splitlines(), start=1):
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            if lang in ("javascript", "typescript") and FOCUSED_TEST_RE.search(line):
                smells.append(
                    TestSmell(
                        "TEST_FOCUSED_ONLY",
                        "high",
                        rel_path,
                        line_no,
                        "Focused test (.only/fit/fdescribe) skips other tests in CI",
                    )
                )
            if SKIPPED_TEST_RE.search(line):
                smells.append(
                    TestSmell(
                        "TEST_SKIPPED",
                        "medium",
                        rel_path,
                        line_no,
                        "Skipped/ignored test found; verify if still intentionally disabled",
                    )
                )
        return smells

    try:
        tree = ast.parse(text)
    except SyntaxError:
        return smells

    skip_dec_names = {
        "pytest.mark.skip",
        "pytest.mark.skipif",
        "mark.skip",
        "mark.skipif",
        "unittest.skip",
        "unittest.skipIf",
        "unittest.skipUnless",
        "skip",
        "skipIf",
        "skipUnless",
    }
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            for dec in node.decorator_list:
                dname = _decorator_name(dec)
                if dname in skip_dec_names:
                    smells.append(
                        TestSmell(
                            "TEST_SKIPPED",
                            "medium",
                            rel_path,
                            getattr(dec, "lineno", node.lineno),
                            f"Skipped test decorator '@{dname}' on '{node.name}'; verify if still intentionally disabled",
                        )
                    )
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            has_assertion = False
            for sub in ast.walk(node):
                if isinstance(sub, ast.Assert):
                    has_assertion = True
                elif isinstance(sub, ast.Call):
                    call_name = ""
                    if isinstance(sub.func, ast.Name):
                        call_name = sub.func.id.lower()
                    elif isinstance(sub.func, ast.Attribute):
                        call_name = sub.func.attr.lower()
                    if call_name == "skiptest" or (
                        isinstance(sub.func, ast.Attribute)
                        and isinstance(sub.func.value, ast.Name)
                        and sub.func.value.id == "pytest"
                        and sub.func.attr == "skip"
                    ):
                        smells.append(
                            TestSmell(
                                "TEST_SKIPPED",
                                "medium",
                                rel_path,
                                sub.lineno,
                                f"Unconditional/runtime skip inside '{node.name}'",
                            )
                        )
                    if any(
                        tok in call_name
                        for tok in ("assert", "raises", "warns", "fail", "check", "verify", "expect")
                    ):
                        has_assertion = True
            if not has_assertion:
                smells.append(
                    TestSmell(
                        "TEST_NO_ASSERTION",
                        "medium",
                        rel_path,
                        node.lineno,
                        f"Test function '{node.name}' appears to have no assertion or exception check",
                    )
                )

    return smells


def _get_changed_files(root: Path, base: str | None) -> set[str]:
    cmds = []
    if base:
        cmds.append(["git", "-C", str(root), "diff", "--name-only", f"{base}...HEAD"])
    else:
        cmds.append(["git", "-C", str(root), "diff", "--name-only", "HEAD"])
        cmds.append(["git", "-C", str(root), "ls-files", "--others", "--exclude-standard"])

    changed: set[str] = set()
    for cmd in cmds:
        proc = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", check=False)
        if proc.returncode != 0:
            if base:
                raise RuntimeError(proc.stderr.strip() or f"git diff failed for base '{base}'")
            continue
        for ln in proc.stdout.splitlines():
            if ln.strip():
                changed.add(ln.strip())
    return changed


def _match_tests_for_source(
    src_rel: str,
    lang: str,
    test_files: list[str],
    test_contents: dict[str, str],
) -> list[str]:
    p = Path(src_rel)
    stem = p.stem
    stem_low = stem.lower()
    matched: list[str] = []

    for tf in test_files:
        tp = Path(tf)
        tstem = tp.stem.lower()

        if lang == "go":
            if tp.parent == p.parent and tp.name == f"{stem}_test.go":
                matched.append(tf)
                continue
        elif lang == "python":
            if tstem in (f"test_{stem_low}", f"{stem_low}_test"):
                matched.append(tf)
                continue
        elif lang in ("javascript", "typescript"):
            if tstem in (f"{stem_low}.test", f"{stem_low}.spec"):
                matched.append(tf)
                continue
        elif lang == "rust":
            if stem_low in tstem:
                matched.append(tf)
                continue

        # Reference / import check inside test file content
        content = test_contents.get(tf, "")
        if len(stem) >= 3 and (
            re.search(rf"\b{re.escape(stem)}\b", content)
            and (
                p.name in content
                or f"import {stem}" in content
                or f"from " in content and stem in content
                or f"/{stem}" in content
                or f"'{stem}" in content
                or f'"{stem}' in content
            )
        ):
            matched.append(tf)

    return sorted(set(matched))


def analyze_repo(root: Path, *, changed_only: bool = False, base: str | None = None, top: int = 25) -> dict[str, Any]:
    root = root.resolve()
    changed_filter: set[str] | None = None
    if changed_only:
        check = subprocess.run(
            ["git", "-C", str(root), "rev-parse", "--is-inside-work-tree"],
            capture_output=True,
            text=True,
            check=False,
        )
        if check.returncode != 0:
            raise RuntimeError(f"--changed-only requires a git repository: {root}")
        changed_filter = _get_changed_files(root, base)

    all_test_files: list[str] = []
    test_contents: dict[str, str] = {}
    smells: list[TestSmell] = []
    source_candidates: list[tuple[str, str, Path]] = []

    for cur_root, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        cur_path = Path(cur_root)
        for fname in sorted(files):
            fpath = cur_path / fname
            ext = fpath.suffix.lower()
            lang = EXT_TO_LANG.get(ext)
            if not lang:
                continue
            rel = str(fpath.relative_to(root)).replace(os.sep, "/")

            if _is_test_file(rel, lang):
                all_test_files.append(rel)
                text = fpath.read_text(encoding="utf-8", errors="replace")
                test_contents[rel] = text
                smells.extend(_scan_test_smells(rel, lang, text))
                continue

            if CONFIG_SKIP_RE.search(rel):
                continue
            if lang == "go" and fname.endswith(".pb.go"):
                continue
            source_candidates.append((rel, lang, fpath))

    sources: list[SourceModule] = []
    for rel, lang, fpath in source_candidates:
        if changed_filter is not None and rel not in changed_filter:
            continue
        text = fpath.read_text(encoding="utf-8", errors="replace")
        head_sample = "\n".join(text.splitlines()[:5])
        if GENERATED_HEADER_RE.search(head_sample):
            continue

        if lang == "python":
            loc, funcs, pub_funcs, branches = _analyze_python_source(text)
            inline_tests = False
            # Skip empty or pure re-export __init__.py files
            if fpath.name == "__init__.py" and funcs == 0 and branches == 0:
                continue
        else:
            loc, funcs, pub_funcs, branches, inline_tests = _analyze_generic_source(text, lang)

        if loc == 0:
            continue

        matched = _match_tests_for_source(rel, lang, all_test_files, test_contents)
        score = branches * 2 + funcs * 3 + loc // 10
        sources.append(
            SourceModule(
                path=rel,
                language=lang,
                loc=loc,
                functions=funcs,
                public_functions=pub_funcs,
                branches=branches,
                priority_score=score,
                matched_tests=matched,
                inline_tests=inline_tests,
            )
        )

    untested = [s for s in sources if not s.matched_tests and not s.inline_tests]
    untested.sort(key=lambda s: (-s.priority_score, -s.loc, s.path))

    tested = [s for s in sources if s.matched_tests or s.inline_tests]
    sev_order = {"high": 0, "medium": 1, "low": 2}
    smells.sort(key=lambda sm: (sev_order.get(sm.severity, 9), sm.file, sm.line))

    coverage_ratio = round(len(tested) / len(sources), 3) if sources else 1.0

    return {
        "root": str(root),
        "changed_only": changed_only,
        "summary": {
            "source_modules_analyzed": len(sources),
            "modules_with_matching_tests": len(tested),
            "untested_modules": len(untested),
            "module_test_ratio": coverage_ratio,
            "test_files_scanned": len(all_test_files),
            "test_smells_found": len(smells),
        },
        "untested_top": [asdict(s) for s in untested[:top]],
        "tested_modules": [
            {"path": s.path, "matched_tests": s.matched_tests, "inline_tests": s.inline_tests}
            for s in tested
        ],
        "test_smells": [asdict(sm) for sm in smells],
    }


def format_markdown(report: dict[str, Any]) -> str:
    s = report["summary"]
    pct = round(s["module_test_ratio"] * 100, 1)
    lines: list[str] = [
        "# Test Coverage Gap & Quality Analysis",
        "",
        f"- **Source Modules Analyzed:** {s['source_modules_analyzed']} ({pct}% matched to tests)",
        f"- **Untested Modules:** {s['untested_modules']}",
        f"- **Test Files Scanned:** {s['test_files_scanned']} ({s['test_smells_found']} test quality smell(s))",
        "",
    ]

    if report["untested_top"]:
        lines.append("## Highest-Priority Untested Modules")
        lines.append("| Priority | File | Lang | LOC | Functions | Branches |")
        lines.append("| ---: | --- | --- | ---: | ---: | ---: |")
        for m in report["untested_top"]:
            lines.append(
                f"| {m['priority_score']} | `{m['path']}` | {m['language']} | {m['loc']} | {m['functions']} | {m['branches']} |"
            )
        lines.append("")
    else:
        lines.append("All analyzed source modules have matching test coverage.\n")

    if report["test_smells"]:
        lines.append("## Existing Test Quality Smells")
        for sm in report["test_smells"]:
            lines.append(
                f"- **[{sm['severity'].upper()} {sm['rule_id']}]** `{sm['file']}:{sm['line']}` — {sm['message']}"
            )
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Find untested source modules ranked by complexity and detect test quality smells."
    )
    parser.add_argument("--path", default=".", help="Repository root directory (default: .)")
    parser.add_argument(
        "--changed-only",
        action="store_true",
        help="Analyze only source files modified in git working tree or vs --base",
    )
    parser.add_argument("--base", default=None, help="Base git ref for --changed-only")
    parser.add_argument("--top", type=int, default=25, help="Max untested modules to display (default: 25)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_dir():
        print(f"Error: directory not found: {target}", file=sys.stderr)
        return 2

    try:
        report = analyze_repo(target, changed_only=args.changed_only, base=args.base, top=max(1, args.top))
    except RuntimeError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    output_format = "json" if args.json else args.format
    if output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report), end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
