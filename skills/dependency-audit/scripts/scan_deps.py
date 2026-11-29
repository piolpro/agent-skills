#!/usr/bin/env python3
"""Zero-dependency polyglot dependency hygiene & supply-chain risk scanner.

Supports JavaScript/TypeScript (package.json + lockfiles), Python (pyproject.toml,
requirements*.txt), Go (go.mod + go.sum), and Rust (Cargo.toml + Cargo.lock).

Python 3.9+ standard library only (uses tomllib on 3.11+ with a built-in fallback).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from dataclasses import asdict, dataclass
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
        "dist",
        "build",
        "target",
        "vendor",
        ".next",
        ".nuxt",
        "coverage",
    }
)

JS_LOCKFILES = ("package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lock", "bun.lockb")
PY_LOCKFILES = ("uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock", "pylock.toml")

SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}


@dataclass
class Finding:
    rule_id: str
    severity: str
    ecosystem: str
    file: str
    package: str | None
    message: str
    remediation: str


def _parse_toml_fallback(text: str) -> dict[str, Any]:
    """Minimal TOML subset parser for Python 3.9/3.10 fallback."""
    root: dict[str, Any] = {}
    current: dict[str, Any] = root
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        raw = lines[i].strip()
        i += 1
        if not raw or raw.startswith("#"):
            continue
        if raw.startswith("[["):
            continue
        if raw.startswith("[") and raw.endswith("]"):
            section = raw[1:-1].strip()
            parts = [p.strip().strip('"').strip("'") for p in section.split(".")]
            cur = root
            for part in parts:
                nxt = cur.setdefault(part, {})
                if isinstance(nxt, dict):
                    cur = nxt
            current = cur
            continue
        if "=" not in raw:
            continue
        key, val = raw.split("=", 1)
        key = key.strip().strip('"').strip("'")
        val = val.strip()
        # Handle multiline arrays
        if val.startswith("[") and not _brackets_balanced(val):
            buf = [val]
            while i < len(lines) and not _brackets_balanced("\n".join(buf)):
                buf.append(lines[i].strip())
                i += 1
            val = " ".join(buf)
        current[key] = _parse_toml_value(val)
    return root


def _brackets_balanced(s: str) -> bool:
    depth = 0
    in_str: str | None = None
    escaped = False
    for ch in s:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str == '"':
            escaped = True
            continue
        if in_str:
            if ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
        elif ch == "#":
            break
    return depth <= 0


def _strip_toml_comment(val: str) -> str:
    in_str: str | None = None
    escaped = False
    for idx, ch in enumerate(val):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str == '"':
            escaped = True
            continue
        if in_str:
            if ch == in_str:
                in_str = None
            continue
        if ch in ('"', "'"):
            in_str = ch
        elif ch == "#":
            return val[:idx].strip()
    return val.strip()


def _parse_toml_value(raw: str) -> Any:
    val = _strip_toml_comment(raw)
    if not val:
        return ""
    if (val.startswith('"') and val.endswith('"')) or (val.startswith("'") and val.endswith("'")):
        return val[1:-1]
    if val == "true":
        return True
    if val == "false":
        return False
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1]
        items: list[Any] = []
        for match in re.finditer(r'"([^"]*)"|\'([^\']*)\'', inner):
            items.append(match.group(1) if match.group(1) is not None else match.group(2))
        return items
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1]
        tbl: dict[str, Any] = {}
        for part in inner.split(","):
            if "=" in part:
                k, v = part.split("=", 1)
                tbl[k.strip().strip('"').strip("'")] = _parse_toml_value(v)
        return tbl
    return val


def load_toml(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        import tomllib  # type: ignore[import-not-found]

        return tomllib.loads(text)
    except ImportError:
        return _parse_toml_fallback(text)


def _find_upward(start: Path, root: Path, names: tuple[str, ...]) -> list[Path]:
    """Find matching filenames in start or ancestor directories up to root."""
    cur = start.resolve()
    root_res = root.resolve()
    found: list[Path] = []
    while True:
        matches = [cur / n for n in names if (cur / n).is_file()]
        if matches:
            found.extend(matches)
            break
        if cur == root_res or cur.parent == cur:
            break
        cur = cur.parent
    return found


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.resolve().relative_to(root.resolve()))
    except ValueError:
        return str(path)


def _is_git_sha_pinned(spec: str) -> bool:
    if "#" not in spec:
        return False
    frag = spec.rsplit("#", 1)[1].strip()
    if frag.startswith("commit="):
        frag = frag[len("commit=") :]
    return bool(re.fullmatch(r"[0-9a-fA-F]{40}", frag))


def _scan_package_json(pkg_path: Path, root: Path) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    rel = _rel(pkg_path, root)
    try:
        data = json.loads(pkg_path.read_text(encoding="utf-8"))
    except Exception as exc:
        findings.append(
            Finding("DEP000", "high", "npm", rel, None, f"Invalid JSON: {exc}", "Fix syntax errors in package.json.")
        )
        return {"ecosystem": "npm", "file": rel, "error": str(exc)}, findings

    if not isinstance(data, dict):
        return {"ecosystem": "npm", "file": rel, "error": "Root JSON value is not an object"}, findings

    deps = data.get("dependencies") if isinstance(data.get("dependencies"), dict) else {}
    dev_deps = data.get("devDependencies") if isinstance(data.get("devDependencies"), dict) else {}
    peer_deps = data.get("peerDependencies") if isinstance(data.get("peerDependencies"), dict) else {}
    opt_deps = data.get("optionalDependencies") if isinstance(data.get("optionalDependencies"), dict) else {}
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}

    # Duplicate dep across dependencies and devDependencies
    for dup in sorted(set(deps.keys()) & set(dev_deps.keys())):
        findings.append(
            Finding(
                "DEP010",
                "low",
                "npm",
                rel,
                dup,
                f"Package '{dup}' is declared in both dependencies and devDependencies",
                "Keep the package in only one section to avoid resolution ambiguity.",
            )
        )

    # Check lockfiles in same dir or workspace ancestors
    local_locks = [pkg_path.parent / lf for lf in JS_LOCKFILES if (pkg_path.parent / lf).is_file()]
    ancestor_locks = _find_upward(pkg_path.parent, root, JS_LOCKFILES)

    if len(local_locks) > 1:
        names = ", ".join(p.name for p in local_locks)
        findings.append(
            Finding(
                "DEP005",
                "medium",
                "npm",
                rel,
                None,
                f"Multiple conflicting JS lockfiles present ({names})",
                "Standardize on one package manager and remove extra lockfiles.",
            )
        )
    elif not ancestor_locks and (deps or dev_deps or opt_deps):
        findings.append(
            Finding(
                "DEP004",
                "medium",
                "npm",
                rel,
                None,
                "No JavaScript lockfile found (package-lock.json, pnpm-lock.yaml, yarn.lock, or bun.lock)",
                "Commit a lockfile for deterministic installs and CI integrity verification.",
            )
        )

    # Check version specifiers
    for section_name, section in (
        ("dependencies", deps),
        ("devDependencies", dev_deps),
        ("optionalDependencies", opt_deps),
    ):
        for name, raw_spec in sorted(section.items()):
            spec = str(raw_spec).strip()
            low = spec.lower()
            if low.startswith("http://"):
                findings.append(
                    Finding(
                        "DEP001",
                        "high",
                        "npm",
                        rel,
                        name,
                        f"Unencrypted HTTP dependency URL in {section_name}: {spec}",
                        "Use a registry version range or HTTPS with integrity verification.",
                    )
                )
            elif low.startswith(("git+", "git://", "github:")) or (
                low.startswith("https://") and (".git" in low or "github.com/" in low)
            ):
                if not _is_git_sha_pinned(spec):
                    findings.append(
                        Finding(
                            "DEP002",
                            "high",
                            "npm",
                            rel,
                            name,
                            f"Unpinned VCS/git dependency in {section_name}: {spec}",
                            "Pin to an immutable 40-character commit SHA (#<sha>) or published registry version.",
                        )
                    )
            elif low in ("*", "latest", "next", "canary", "x", ""):
                findings.append(
                    Finding(
                        "DEP003",
                        "high",
                        "npm",
                        rel,
                        name,
                        f"Floating wildcard/dist-tag version '{spec}' in {section_name}",
                        "Pin to an explicit SemVer range (e.g., ^1.2.3) backed by a lockfile.",
                    )
                )
            elif re.match(r"^>=\s*\d", spec) and "<" not in spec:
                findings.append(
                    Finding(
                        "DEP003",
                        "medium",
                        "npm",
                        rel,
                        name,
                        f"Open-ended lower-bound range '{spec}' in {section_name} has no upper major bound",
                        "Use a caret/tilde range or add an upper bound to avoid unintended major upgrades.",
                    )
                )
            elif low.startswith(("file:", "link:")):
                findings.append(
                    Finding(
                        "DEP009",
                        "medium",
                        "npm",
                        rel,
                        name,
                        f"Local filesystem dependency '{spec}' in {section_name}",
                        "Use workspace protocol (workspace:*) or a published version for reproducible builds.",
                    )
                )

    # Install-time lifecycle scripts in root manifest
    for hook in ("preinstall", "install", "postinstall"):
        if hook in scripts:
            findings.append(
                Finding(
                    "DEP007",
                    "medium",
                    "npm",
                    rel,
                    None,
                    f"Manifest defines install-time lifecycle script '{hook}': {str(scripts[hook])[:80]}",
                    "Audit install scripts carefully and ensure they perform no unexpected network or shell execution.",
                )
            )

    # Check package-lock.json consistency & transitive install scripts if present locally
    lock_path = pkg_path.parent / "package-lock.json"
    transitive_install_scripts = 0
    if lock_path.is_file():
        try:
            lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
            packages = lock_data.get("packages") if isinstance(lock_data, dict) else None
            if isinstance(packages, dict):
                root_entry = packages.get("", {})
                if isinstance(root_entry, dict):
                    lock_deps = set(root_entry.get("dependencies", {}).keys()) | set(
                        root_entry.get("devDependencies", {}).keys()
                    ) | set(root_entry.get("optionalDependencies", {}).keys())
                    manifest_deps = set(deps.keys()) | set(dev_deps.keys()) | set(opt_deps.keys())
                    missing_in_lock = sorted(manifest_deps - lock_deps)
                    if missing_in_lock:
                        sample = ", ".join(missing_in_lock[:5])
                        findings.append(
                            Finding(
                                "DEP006",
                                "medium",
                                "npm",
                                _rel(lock_path, root),
                                missing_in_lock[0],
                                f"package-lock.json is out of sync: {len(missing_in_lock)} package(s) missing ({sample})",
                                "Regenerate the lockfile with npm install and verify with npm ci.",
                            )
                        )
                for pkg_key, pkg_meta in packages.items():
                    if pkg_key and isinstance(pkg_meta, dict) and pkg_meta.get("hasInstallScript"):
                        transitive_install_scripts += 1
        except Exception as exc:
            findings.append(
                Finding(
                    "DEP006",
                    "medium",
                    "npm",
                    _rel(lock_path, root),
                    None,
                    f"Could not parse package-lock.json: {exc}",
                    "Regenerate package-lock.json cleanly.",
                )
            )

    summary = {
        "ecosystem": "npm",
        "file": rel,
        "direct_dependencies": len(deps),
        "dev_dependencies": len(dev_deps),
        "peer_dependencies": len(peer_deps),
        "optional_dependencies": len(opt_deps),
        "lockfiles_found": [_rel(p, root) for p in ancestor_locks],
        "transitive_packages_with_install_scripts": transitive_install_scripts,
    }
    return summary, findings


def _audit_py_requirement(
    req_line: str, rel: str, has_lockfile: bool, findings: list[Finding]
) -> str | None:
    """Audit a single PEP 508 / requirements.txt entry. Returns package name or None."""
    # Strip environment marker (; python_version < ...)
    spec = req_line.split(";", 1)[0].strip()
    if not spec:
        return None
    low = spec.lower()

    if low.startswith("http://") or "@ http://" in low:
        findings.append(
            Finding(
                "DEP001",
                "high",
                "python",
                rel,
                spec[:40],
                f"Unencrypted HTTP Python dependency: {spec}",
                "Use HTTPS or a pinned PyPI release with hash checking.",
            )
        )
        return spec.split()[0]

    if "git+" in low or low.startswith(("hg+", "svn+", "bzr+")):
        pkg = spec.split("@", 1)[0].strip() if "@" in spec and not low.startswith("git+") else spec[:40]
        if not re.search(r"@[0-9a-fA-F]{40}\b", spec):
            findings.append(
                Finding(
                    "DEP002",
                    "high",
                    "python",
                    rel,
                    pkg,
                    f"Unpinned VCS Python dependency: {spec}",
                    "Pin to a full 40-char commit SHA (@<sha>) or published wheel version.",
                )
            )
        return pkg

    if "@ file://" in low or low.startswith(("file://", "./", "../", "-e ./", "-e ../")):
        findings.append(
            Finding(
                "DEP009",
                "medium",
                "python",
                rel,
                spec[:40],
                f"Local path dependency: {spec}",
                "Replace local paths with workspace/index packages for reproducible builds.",
            )
        )
        return spec[:40]

    # Standard PEP 508 name[extras] version_spec
    m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]+\])?\s*(.*)$", spec)
    if not m:
        return None
    name, constraint = m.group(1), m.group(2).strip()
    # Ignore hashes appended in requirements.txt
    constraint_no_hash = re.sub(r"--hash=\S+", "", constraint).strip()

    if not constraint_no_hash:
        findings.append(
            Finding(
                "DEP008",
                "medium",
                "python",
                rel,
                name,
                f"Completely unpinned Python dependency '{name}' (no version constraint)",
                "Add a version constraint (e.g., >=1.2,<2.0) and commit a lockfile.",
            )
        )
    elif constraint_no_hash in ("*", "==*", "== *"):
        findings.append(
            Finding(
                "DEP003",
                "high",
                "python",
                rel,
                name,
                f"Wildcard version specifier for '{name}': {constraint_no_hash}",
                "Specify an explicit compatible version range.",
            )
        )
    elif constraint_no_hash.startswith(">=") and "<" not in constraint_no_hash and not has_lockfile:
        findings.append(
            Finding(
                "DEP008",
                "low",
                "python",
                rel,
                name,
                f"Open-ended lower bound '{name}{constraint_no_hash}' without a committed lockfile",
                "Commit a lockfile (uv.lock / poetry.lock) or add an upper major bound.",
            )
        )
    return name


def _scan_pyproject(path: Path, root: Path) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    rel = _rel(path, root)
    try:
        data = load_toml(path)
    except Exception as exc:
        findings.append(
            Finding("DEP000", "high", "python", rel, None, f"Invalid TOML: {exc}", "Fix syntax errors in pyproject.toml.")
        )
        return {"ecosystem": "python", "file": rel, "error": str(exc)}, findings

    locks = _find_upward(path.parent, root, PY_LOCKFILES)
    has_lock = len(locks) > 0

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    direct_reqs = project.get("dependencies") if isinstance(project.get("dependencies"), list) else []
    opt_groups = project.get("optional-dependencies") if isinstance(project.get("optional-dependencies"), dict) else {}
    dep_groups = data.get("dependency-groups") if isinstance(data.get("dependency-groups"), dict) else {}

    poetry_deps = (
        data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        if isinstance(data.get("tool"), dict)
        and isinstance(data.get("tool", {}).get("poetry"), dict)
        and isinstance(data.get("tool", {}).get("poetry", {}).get("dependencies"), dict)
        else {}
    )

    total_direct = 0
    total_optional = 0

    for item in direct_reqs:
        if isinstance(item, str):
            total_direct += 1
            _audit_py_requirement(item, rel, has_lock, findings)

    for grp in list(opt_groups.values()) + list(dep_groups.values()):
        if isinstance(grp, list):
            for item in grp:
                if isinstance(item, str):
                    total_optional += 1
                    _audit_py_requirement(item, rel, has_lock, findings)

    for pkg, spec in sorted(poetry_deps.items()):
        if pkg.lower() == "python":
            continue
        total_direct += 1
        if isinstance(spec, str):
            if spec.strip() == "*":
                findings.append(
                    Finding(
                        "DEP003",
                        "high",
                        "python",
                        rel,
                        pkg,
                        f"Wildcard Poetry dependency '{pkg} = \"*\"'",
                        "Pin to a SemVer caret range (e.g., ^1.2).",
                    )
                )
        elif isinstance(spec, dict):
            if "git" in spec and "rev" not in spec:
                findings.append(
                    Finding(
                        "DEP002",
                        "high",
                        "python",
                        rel,
                        pkg,
                        f"Unpinned git Poetry dependency '{pkg}' (missing 'rev')",
                        "Pin 'rev' to a full commit SHA or use a published version.",
                    )
                )
            if "path" in spec:
                findings.append(
                    Finding(
                        "DEP009",
                        "medium",
                        "python",
                        rel,
                        pkg,
                        f"Local path Poetry dependency '{pkg}' -> {spec['path']}",
                        "Verify local path dependencies are intended for workspace packaging only.",
                    )
                )

    if not has_lock and (total_direct + total_optional) > 0:
        findings.append(
            Finding(
                "DEP004",
                "medium",
                "python",
                rel,
                None,
                "No Python lockfile found (uv.lock, poetry.lock, pdm.lock, or Pipfile.lock)",
                "Commit a lockfile for reproducible installs (e.g., uv lock).",
            )
        )

    return {
        "ecosystem": "python",
        "file": rel,
        "direct_dependencies": total_direct,
        "optional_or_group_dependencies": total_optional,
        "lockfiles_found": [_rel(p, root) for p in locks],
    }, findings


def _scan_requirements_txt(path: Path, root: Path) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    rel = _rel(path, root)
    locks = _find_upward(path.parent, root, PY_LOCKFILES)
    has_lock = len(locks) > 0

    raw_lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
    # Join backslash line continuations
    logical_lines: list[str] = []
    buf = ""
    for line in raw_lines:
        stripped = line.rstrip()
        if stripped.endswith("\\"):
            buf += stripped[:-1] + " "
        else:
            buf += stripped
            logical_lines.append(buf.strip())
            buf = ""
    if buf.strip():
        logical_lines.append(buf.strip())

    count = 0
    hashed = 0
    for line in logical_lines:
        if not line or line.startswith("#"):
            continue
        # Remove inline comments
        line = re.sub(r"\s+#.*$", "", line).strip()
        if not line:
            continue
        if line.startswith(("--index-url", "-i", "--extra-index-url", "--find-links", "-f")):
            if "http://" in line.lower():
                findings.append(
                    Finding(
                        "DEP001",
                        "high",
                        "python",
                        rel,
                        None,
                        f"Unencrypted HTTP package index directive: {line[:80]}",
                        "Always use HTTPS for Python package indexes.",
                    )
                )
            continue
        if line.startswith(("-r ", "--requirement ", "-c ", "--constraint ", "--trusted-host", "--")):
            if line.startswith("--trusted-host"):
                findings.append(
                    Finding(
                        "DEP001",
                        "high",
                        "python",
                        rel,
                        None,
                        f"TLS verification bypassed via '{line}'",
                        "Remove --trusted-host and serve packages over valid HTTPS.",
                    )
                )
            continue
        if "--hash=" in line:
            hashed += 1
        pkg = _audit_py_requirement(line, rel, has_lock or "--hash=" in line, findings)
        if pkg:
            count += 1

    return {
        "ecosystem": "python-requirements",
        "file": rel,
        "direct_dependencies": count,
        "hashed_entries": hashed,
        "lockfiles_found": [_rel(p, root) for p in locks],
    }, findings


def _scan_go_mod(path: Path, root: Path) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    rel = _rel(path, root)
    text = path.read_text(encoding="utf-8", errors="replace")

    direct = 0
    indirect = 0
    replaces = 0
    in_require = False
    in_replace = False

    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("//"):
            continue
        if line.startswith("require ("):
            in_require = True
            continue
        if line.startswith("replace ("):
            in_replace = True
            continue
        if line == ")":
            in_require = False
            in_replace = False
            continue

        if in_require or line.startswith("require "):
            body = line[len("require ") :].strip() if line.startswith("require ") else line
            if "// indirect" in body:
                indirect += 1
            else:
                direct += 1
        elif in_replace or line.startswith("replace "):
            body = line[len("replace ") :].strip() if line.startswith("replace ") else line
            replaces += 1
            if "=>" in body:
                left, right = [p.strip() for p in body.split("=>", 1)]
                target = right.split()[0] if right else ""
                if target.startswith((".", "/", "~")):
                    findings.append(
                        Finding(
                            "DEP009",
                            "medium",
                            "go",
                            rel,
                            left.split()[0],
                            f"Local filesystem replace directive: {left} => {target}",
                            "Remove local replace directives before release or use go.work locally.",
                        )
                    )

    go_sum = path.parent / "go.sum"
    if (direct + indirect) > 0 and not go_sum.is_file():
        findings.append(
            Finding(
                "DEP004",
                "medium",
                "go",
                rel,
                None,
                "Missing go.sum checksum file alongside go.mod with external modules",
                "Run 'go mod tidy' and commit go.sum for cryptographic module verification.",
            )
        )

    return {
        "ecosystem": "go",
        "file": rel,
        "direct_dependencies": direct,
        "indirect_dependencies": indirect,
        "replace_directives": replaces,
        "lockfiles_found": [_rel(go_sum, root)] if go_sum.is_file() else [],
    }, findings


def _scan_cargo_toml(path: Path, root: Path) -> tuple[dict[str, Any], list[Finding]]:
    findings: list[Finding] = []
    rel = _rel(path, root)
    try:
        data = load_toml(path)
    except Exception as exc:
        findings.append(
            Finding("DEP000", "high", "rust", rel, None, f"Invalid TOML: {exc}", "Fix syntax errors in Cargo.toml.")
        )
        return {"ecosystem": "rust", "file": rel, "error": str(exc)}, findings

    locks = _find_upward(path.parent, root, ("Cargo.lock",))
    dep_sections: list[tuple[str, dict[str, Any]]] = []
    for sec in ("dependencies", "dev-dependencies", "build-dependencies"):
        if isinstance(data.get(sec), dict):
            dep_sections.append((sec, data[sec]))
    if isinstance(data.get("workspace"), dict) and isinstance(data["workspace"].get("dependencies"), dict):
        dep_sections.append(("workspace.dependencies", data["workspace"]["dependencies"]))

    total = 0
    for sec_name, table in dep_sections:
        for pkg, spec in sorted(table.items()):
            total += 1
            if isinstance(spec, str):
                if spec.strip() == "*":
                    findings.append(
                        Finding(
                            "DEP003",
                            "high",
                            "rust",
                            rel,
                            pkg,
                            f"Wildcard version '*' in [{sec_name}] for '{pkg}'",
                            "Pin to an explicit SemVer requirement (e.g., \"1.2\").",
                        )
                    )
            elif isinstance(spec, dict):
                ver = spec.get("version")
                if isinstance(ver, str) and ver.strip() == "*":
                    findings.append(
                        Finding(
                            "DEP003",
                            "high",
                            "rust",
                            rel,
                            pkg,
                            f"Wildcard version '*' in [{sec_name}] for '{pkg}'",
                            "Pin to an explicit SemVer requirement.",
                        )
                    )
                if "git" in spec:
                    git_url = str(spec["git"])
                    if git_url.lower().startswith("http://"):
                        findings.append(
                            Finding(
                                "DEP001",
                                "high",
                                "rust",
                                rel,
                                pkg,
                                f"Unencrypted HTTP git dependency for '{pkg}': {git_url}",
                                "Use HTTPS git URLs or crates.io releases.",
                            )
                        )
                    if "rev" not in spec and "tag" not in spec:
                        findings.append(
                            Finding(
                                "DEP002",
                                "high",
                                "rust",
                                rel,
                                pkg,
                                f"Unpinned git dependency '{pkg}' (missing 'rev' or 'tag')",
                                "Pin 'rev' to a full commit SHA or publish to crates.io.",
                            )
                        )
                if "path" in spec:
                    p_target = (path.parent / str(spec["path"])).resolve()
                    try:
                        p_target.relative_to(root.resolve())
                    except ValueError:
                        findings.append(
                            Finding(
                                "DEP009",
                                "medium",
                                "rust",
                                rel,
                                pkg,
                                f"Path dependency '{pkg}' points outside repository root ({spec['path']})",
                                "Keep path dependencies inside the workspace or publish to a registry.",
                            )
                        )

    is_bin = (path.parent / "src" / "main.rs").is_file() or bool(data.get("bin"))
    if is_bin and total > 0 and not locks:
        findings.append(
            Finding(
                "DEP004",
                "medium",
                "rust",
                rel,
                None,
                "Binary crate is missing Cargo.lock",
                "Commit Cargo.lock for binary applications and verify with 'cargo check --locked'.",
            )
        )

    return {
        "ecosystem": "rust",
        "file": rel,
        "direct_dependencies": total,
        "lockfiles_found": [_rel(p, root) for p in locks],
    }, findings


def scan_directory(root: Path, max_depth: int) -> dict[str, Any]:
    root = root.resolve()
    manifests: list[dict[str, Any]] = []
    all_findings: list[Finding] = []

    for cur_root, dirs, files in os.walk(root):
        cur_path = Path(cur_root)
        depth = len(cur_path.relative_to(root).parts)
        if depth >= max_depth:
            dirs[:] = []
        else:
            dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)

        for fname in sorted(files):
            fpath = cur_path / fname
            if fname == "package.json":
                summary, fnds = _scan_package_json(fpath, root)
                manifests.append(summary)
                all_findings.extend(fnds)
            elif fname == "pyproject.toml":
                summary, fnds = _scan_pyproject(fpath, root)
                manifests.append(summary)
                all_findings.extend(fnds)
            elif re.fullmatch(r"requirements(?:[-_.][A-Za-z0-9_.-]+)?\.txt", fname):
                summary, fnds = _scan_requirements_txt(fpath, root)
                manifests.append(summary)
                all_findings.extend(fnds)
            elif fname == "go.mod":
                summary, fnds = _scan_go_mod(fpath, root)
                manifests.append(summary)
                all_findings.extend(fnds)
            elif fname == "Cargo.toml":
                summary, fnds = _scan_cargo_toml(fpath, root)
                manifests.append(summary)
                all_findings.extend(fnds)

    all_findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.file, f.rule_id, f.package or ""))
    counts = {sev: sum(1 for f in all_findings if f.severity == sev) for sev in ("high", "medium", "low")}

    return {
        "root": str(root),
        "manifests_scanned": len(manifests),
        "finding_counts": counts,
        "manifests": manifests,
        "findings": [asdict(f) for f in all_findings],
    }


def format_markdown(report: dict[str, Any]) -> str:
    c = report["finding_counts"]
    lines: list[str] = [
        "# Dependency Hygiene & Supply-Chain Audit",
        "",
        f"- **Manifests Scanned:** {report['manifests_scanned']}",
        f"- **Findings:** {c['high']} high, {c['medium']} medium, {c['low']} low",
        "",
    ]

    if report["manifests"]:
        lines.append("## Manifests")
        lines.append("| Ecosystem | File | Direct Deps | Lockfile(s) |")
        lines.append("| --- | --- | ---: | --- |")
        for m in report["manifests"]:
            locks = ", ".join(f"`{x}`" for x in m.get("lockfiles_found", [])) or "_none_"
            lines.append(
                f"| `{m['ecosystem']}` | `{m['file']}` | {m.get('direct_dependencies', 0)} | {locks} |"
            )
        lines.append("")

    if report["findings"]:
        lines.append("## Findings")
        for f in report["findings"]:
            pkg = f" (`{f['package']}`)" if f["package"] else ""
            lines.append(
                f"- **[{f['severity'].upper()} {f['rule_id']}]** `{f['file']}`{pkg} — {f['message']}. _{f['remediation']}_"
            )
        lines.append("")
    else:
        lines.append("No dependency hygiene issues detected.\n")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Scan JS/TS, Python, Go, and Rust manifests for dependency hygiene and supply-chain risks."
    )
    parser.add_argument("--path", default=".", help="Repository or directory root to scan (default: .)")
    parser.add_argument("--max-depth", type=int, default=4, help="Maximum directory traversal depth (default: 4)")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    parser.add_argument(
        "--fail-on",
        choices=("high", "medium", "low"),
        default=None,
        help="Exit 1 if any finding meets or exceeds this severity threshold",
    )
    args = parser.parse_args(argv)

    target = Path(args.path)
    if not target.is_dir():
        print(f"Error: directory not found: {target}", file=sys.stderr)
        return 2

    report = scan_directory(target, max_depth=max(0, args.max_depth))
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
