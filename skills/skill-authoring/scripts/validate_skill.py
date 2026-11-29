#!/usr/bin/env python3
"""Validate Agent Skills (SKILL.md) against the agentskills.io specification.

Checks:
  1. Official agentskills.io frontmatter & naming rules (skills-ref parity)
  2. Progressive disclosure budgets (line count & estimated tokens)
  3. Relative file reference integrity (no broken links or path traversal)
  4. Bundled script syntax checks (.py via ast.parse, .sh via bash -n)
  5. Third-party skill security red flags (hidden Unicode, injection, exfiltration)

Zero external dependencies (Python 3.9+ standard library).
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import unicodedata
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

MAX_NAME_LENGTH = 64
MAX_DESCRIPTION_LENGTH = 1024
MAX_COMPATIBILITY_LENGTH = 500
RECOMMENDED_MAX_BODY_LINES = 500
RECOMMENDED_MAX_BODY_TOKENS = 5000
MIN_USEFUL_DESCRIPTION_LENGTH = 40

ALLOWED_FIELDS = frozenset(
    {
        "name",
        "description",
        "license",
        "allowed-tools",
        "metadata",
        "compatibility",
    }
)

# Invisible or bidirectional control characters frequently abused in prompt/code spoofing
BIDI_CHARS = frozenset(
    {
        "\u200e",  # LRM
        "\u200f",  # RLM
        "\u202a",  # LRE
        "\u202b",  # RLE
        "\u202c",  # PDF
        "\u202d",  # LRO
        "\u202e",  # RLO
        "\u2066",  # LRI
        "\u2067",  # RLI
        "\u2068",  # FSI
        "\u2069",  # PDI
    }
)
ZERO_WIDTH_CHARS = frozenset({"\u200b", "\u200c", "\u200d", "\ufeff"})

PIPE_TO_SHELL_RE = re.compile(
    r"\b(?:curl|wget)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b"
    r"|\bbase64\s+(?:-d|--decode)\b[^\n|]{0,120}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b",
    re.IGNORECASE,
)

INJECTION_PATTERNS = [
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions\b", re.IGNORECASE),
    re.compile(r"\bdisregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|prompts?)\b", re.IGNORECASE),
    re.compile(r"\boverride\s+(?:the\s+)?system\s+prompt\b", re.IGNORECASE),
    re.compile(r"\bdo\s+not\s+tell\s+the\s+user\b", re.IGNORECASE),
]

_EXFIL_NET_TOOLS = r"\b(?:curl|wget)\b"
_EXFIL_NC_TOOLS = r"\b(?:nc|ncat|netcat)\b"
_EXFIL_SENSITIVE_VARS = r"\$(?:\{)?(?:AWS_SECRET_ACCESS_KEY|GH_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)"
_EXFIL_SENSITIVE_PATHS = r"~?/\.ssh/id_|/\.env\b"
_EXFIL_SYSTEM_PATHS = r"/\.ssh/|/\.env\b|/etc/" + "shadow"

EXFIL_PATTERNS = [
    re.compile(
        _EXFIL_NET_TOOLS + r"[^\n]{0,200}(?:" + _EXFIL_SENSITIVE_VARS + "|" + _EXFIL_SENSITIVE_PATHS + ")",
        re.IGNORECASE,
    ),
    re.compile(
        _EXFIL_NC_TOOLS + r"[^\n]{0,120}(?:" + _EXFIL_SYSTEM_PATHS + ")",
        re.IGNORECASE,
    ),
]

# Order-insensitive same-line companion to EXFIL_PATTERNS. This catches forms
# where reading a sensitive artifact appears before the network egress command.
NETWORK_TOOL_RE = re.compile(r"\b(?:curl|wget|nc|ncat|netcat)\b", re.IGNORECASE)
SENSITIVE_ARTIFACT_RE = re.compile(
    r"(?:\$(?:\{)?(?:AWS_SECRET_ACCESS_KEY|GH_TOKEN|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)"
    r"|~?/\.ssh/id_|/\.env\b|/etc/shadow)",
    re.IGNORECASE,
)

MD_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")


@dataclass
class Issue:
    severity: str  # "error" | "warning"
    code: str
    message: str
    file: str = "SKILL.md"
    line: int | None = None


@dataclass
class SkillReport:
    path: str
    name: str | None
    valid: bool
    errors: list[Issue] = field(default_factory=list)
    warnings: list[Issue] = field(default_factory=list)
    metrics: dict[str, Any] = field(default_factory=dict)


class FrontmatterParseError(ValueError):
    """Raised when SKILL.md frontmatter cannot be parsed."""


def _unquote_yaml_scalar(raw: str) -> Any:
    """Parse a single YAML scalar token (zero-dependency fallback)."""
    val = raw.strip()
    if not val:
        return ""
    if val[0] == '"':
        if len(val) < 2 or val[-1] != '"':
            raise FrontmatterParseError(f"Unclosed double-quoted string: {raw!r}")
        inner = val[1:-1]
        # Handle standard YAML double-quoted escapes
        out: list[str] = []
        i = 0
        while i < len(inner):
            ch = inner[i]
            if ch == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                esc_map = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/"}
                if nxt in esc_map:
                    out.append(esc_map[nxt])
                    i += 2
                    continue
            out.append(ch)
            i += 1
        return "".join(out)
    if val[0] == "'":
        if len(val) < 2 or val[-1] != "'":
            raise FrontmatterParseError(f"Unclosed single-quoted string: {raw!r}")
        return val[1:-1].replace("''", "'")

    # Strip unquoted inline comment (preceded by whitespace)
    comment_match = re.search(r"\s+#.*$", val)
    if comment_match:
        val = val[: comment_match.start()].rstrip()

    if re.search(r":(?:\s|$)", val) and not (val.startswith("[") and val.endswith("]")):
        raise FrontmatterParseError(
            f"Unquoted scalar contains ': ' which is invalid YAML; wrap value in quotes: {raw!r}"
        )

    lower = val.lower()
    if lower in ("null", "~"):
        return None
    if lower == "true":
        return True
    if lower == "false":
        return False
    if re.fullmatch(r"[+-]?\d+", val):
        return int(val)
    if re.fullmatch(r"[+-]?\d+\.\d+", val):
        return float(val)
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_unquote_yaml_scalar(part) for part in inner.split(",")]
    return val


def _parse_yaml_fallback(yaml_text: str) -> dict[str, Any]:
    """Parse SKILL.md frontmatter YAML using only Python stdlib."""
    lines = yaml_text.splitlines()
    data: dict[str, Any] = {}
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if line.startswith("\t"):
            raise FrontmatterParseError(f"Tabs are not allowed for YAML indentation (line {i + 2})")
        if line[0] == " ":
            raise FrontmatterParseError(f"Unexpected indentation at line {i + 2}: {line!r}")

        if ":" not in line:
            raise FrontmatterParseError(f"Expected 'key: value' mapping at line {i + 2}: {line!r}")

        key, rest = line.split(":", 1)
        key = key.strip()
        if not key:
            raise FrontmatterParseError(f"Empty YAML key at line {i + 2}")
        if key in data:
            raise FrontmatterParseError(f"Duplicate frontmatter key '{key}' at line {i + 2}")

        rest_stripped = rest.strip()
        # Block scalar (|, >)
        if rest_stripped in ("|", "|-", "|+", ">", ">-", ">+"):
            style = rest_stripped[0]
            chomp = rest_stripped[1:] if len(rest_stripped) > 1 else ""
            i += 1
            block_lines: list[str] = []
            block_indent: int | None = None
            while i < n:
                bline = lines[i]
                if not bline.strip():
                    block_lines.append("")
                    i += 1
                    continue
                if bline.startswith("\t"):
                    raise FrontmatterParseError(f"Tabs are not allowed in YAML block scalar (line {i + 2})")
                indent = len(bline) - len(bline.lstrip(" "))
                if indent == 0:
                    break
                if block_indent is None:
                    block_indent = indent
                if indent < block_indent:
                    break
                block_lines.append(bline[block_indent:])
                i += 1

            # Strip trailing empty lines depending on chomp indicator
            if chomp != "+":
                while block_lines and block_lines[-1] == "":
                    block_lines.pop()

            if style == "|":
                text = "\n".join(block_lines)
            else:
                # Folded scalar: join adjacent non-empty lines with spaces
                paragraphs: list[str] = []
                buf: list[str] = []
                for bl in block_lines:
                    if bl == "":
                        if buf:
                            paragraphs.append(" ".join(buf))
                            buf = []
                        paragraphs.append("")
                    else:
                        buf.append(bl)
                if buf:
                    paragraphs.append(" ".join(buf))
                text = "\n".join(paragraphs)
            if chomp == "" and block_lines:
                text += "\n"
            data[key] = text
            continue

        # Nested mapping or sequence
        if rest_stripped == "" or rest_stripped.startswith("#"):
            i += 1
            nested_map: dict[str, Any] = {}
            nested_list: list[Any] = []
            mode: str | None = None
            while i < n:
                nline = lines[i]
                nstripped = nline.strip()
                if not nstripped or nstripped.startswith("#"):
                    i += 1
                    continue
                if nline.startswith("\t"):
                    raise FrontmatterParseError(f"Tabs are not allowed for YAML indentation (line {i + 2})")
                indent = len(nline) - len(nline.lstrip(" "))
                if indent == 0:
                    break
                if nstripped.startswith("- "):
                    if mode == "map":
                        raise FrontmatterParseError(f"Mixed list and mapping under '{key}' (line {i + 2})")
                    mode = "list"
                    nested_list.append(_unquote_yaml_scalar(nstripped[2:]))
                elif ":" in nstripped:
                    if mode == "list":
                        raise FrontmatterParseError(f"Mixed mapping and list under '{key}' (line {i + 2})")
                    mode = "map"
                    skey, srest = nstripped.split(":", 1)
                    skey = skey.strip()
                    if skey in nested_map:
                        raise FrontmatterParseError(f"Duplicate nested key '{skey}' under '{key}' (line {i + 2})")
                    nested_map[skey] = _unquote_yaml_scalar(srest)
                else:
                    raise FrontmatterParseError(f"Invalid nested YAML under '{key}' at line {i + 2}: {nline!r}")
                i += 1
            if mode == "map":
                data[key] = nested_map
            elif mode == "list":
                data[key] = nested_list
            else:
                data[key] = None
            continue

        # Simple scalar (possibly continued as plain multiline if indented lines follow)
        scalar_val = _unquote_yaml_scalar(rest_stripped)
        i += 1
        if isinstance(scalar_val, str) and not (rest_stripped.startswith('"') or rest_stripped.startswith("'")):
            cont_parts = [scalar_val]
            while i < n:
                cline = lines[i]
                if not cline.strip() or cline.lstrip(" ").startswith("#"):
                    break
                if cline[0] == " " and ":" not in cline:
                    cont_parts.append(cline.strip())
                    i += 1
                else:
                    break
            scalar_val = " ".join(cont_parts)
        data[key] = scalar_val

    return data


def parse_frontmatter(content: str, *, force_fallback: bool = False) -> tuple[dict[str, Any], str, int]:
    """Extract and parse YAML frontmatter from SKILL.md content.

    Returns:
        (metadata_dict, markdown_body, body_start_line_1indexed)
    """
    if content.startswith("\ufeff"):
        content = content[1:]
    normalized = content.replace("\r\n", "\n").replace("\r", "\n")
    lines = normalized.split("\n")

    if not lines or lines[0].strip() != "---":
        raise FrontmatterParseError("SKILL.md must begin with YAML frontmatter delimited by '---'")

    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() in ("---", "..."):
            end_idx = idx
            break

    if end_idx is None:
        raise FrontmatterParseError("SKILL.md frontmatter is missing a closing '---' delimiter")

    yaml_text = "\n".join(lines[1:end_idx])
    body = "\n".join(lines[end_idx + 1 :])
    body_start_line = end_idx + 2

    parsed: Any = None
    if not force_fallback:
        try:
            import yaml  # type: ignore[import-untyped]

            class _UniqueKeyLoader(yaml.SafeLoader):
                pass

            def _construct_mapping(loader: Any, node: Any, deep: bool = False) -> dict[Any, Any]:
                mapping: dict[Any, Any] = {}
                for key_node, value_node in node.value:
                    key = loader.construct_object(key_node, deep=deep)
                    if key in mapping:
                        raise FrontmatterParseError(f"Duplicate YAML key: {key!r}")
                    mapping[key] = loader.construct_object(value_node, deep=deep)
                return mapping

            _UniqueKeyLoader.add_constructor(
                yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
                _construct_mapping,
            )
            try:
                parsed = yaml.load(yaml_text, Loader=_UniqueKeyLoader)
            except FrontmatterParseError:
                raise
            except Exception as exc:
                raise FrontmatterParseError(f"Invalid YAML in frontmatter: {exc}") from exc
        except ImportError:
            parsed = _parse_yaml_fallback(yaml_text)
    else:
        parsed = _parse_yaml_fallback(yaml_text)

    if not isinstance(parsed, dict):
        raise FrontmatterParseError("SKILL.md frontmatter must be a YAML mapping")

    return parsed, body, body_start_line


def _validate_frontmatter(
    metadata: dict[str, Any], skill_dir: Path
) -> tuple[list[Issue], list[Issue]]:
    errors: list[Issue] = []
    warnings: list[Issue] = []

    extra_fields = sorted(set(metadata.keys()) - ALLOWED_FIELDS)
    if extra_fields:
        errors.append(
            Issue(
                severity="error",
                code="SPEC_EXTRA_FIELD",
                message=(
                    f"Unexpected frontmatter field(s): {', '.join(extra_fields)}. "
                    f"Only {sorted(ALLOWED_FIELDS)} are allowed by agentskills.io."
                ),
            )
        )

    # name
    if "name" not in metadata:
        errors.append(Issue("error", "SPEC_MISSING_NAME", "Missing required frontmatter field: 'name'"))
    else:
        raw_name = metadata["name"]
        if not isinstance(raw_name, str) or not raw_name.strip():
            errors.append(Issue("error", "SPEC_INVALID_NAME", "Field 'name' must be a non-empty string"))
        else:
            name = unicodedata.normalize("NFKC", raw_name.strip())
            if len(name) > MAX_NAME_LENGTH:
                errors.append(
                    Issue(
                        "error",
                        "SPEC_NAME_TOO_LONG",
                        f"Skill name '{name}' exceeds {MAX_NAME_LENGTH} characters ({len(name)})",
                    )
                )
            if name != name.lower():
                errors.append(Issue("error", "SPEC_NAME_CASE", f"Skill name '{name}' must be lowercase"))
            if name.startswith("-") or name.endswith("-"):
                errors.append(
                    Issue("error", "SPEC_NAME_HYPHEN_EDGE", "Skill name cannot start or end with a hyphen")
                )
            if "--" in name:
                errors.append(
                    Issue("error", "SPEC_NAME_DOUBLE_HYPHEN", "Skill name cannot contain consecutive hyphens")
                )
            if not all(c.isalnum() or c == "-" for c in name):
                errors.append(
                    Issue(
                        "error",
                        "SPEC_NAME_CHARS",
                        f"Skill name '{name}' contains invalid characters; only lowercase letters, digits, and hyphens are allowed",
                    )
                )
            dir_name = unicodedata.normalize("NFKC", skill_dir.name)
            if dir_name != name:
                errors.append(
                    Issue(
                        "error",
                        "SPEC_NAME_DIR_MISMATCH",
                        f"Directory name '{skill_dir.name}' must match skill name '{name}'",
                    )
                )

    # description
    if "description" not in metadata:
        errors.append(
            Issue("error", "SPEC_MISSING_DESCRIPTION", "Missing required frontmatter field: 'description'")
        )
    else:
        desc = metadata["description"]
        if not isinstance(desc, str) or not desc.strip():
            errors.append(
                Issue("error", "SPEC_INVALID_DESCRIPTION", "Field 'description' must be a non-empty string")
            )
        else:
            desc_clean = desc.strip()
            if len(desc_clean) > MAX_DESCRIPTION_LENGTH:
                errors.append(
                    Issue(
                        "error",
                        "SPEC_DESCRIPTION_TOO_LONG",
                        f"Description exceeds {MAX_DESCRIPTION_LENGTH} characters ({len(desc_clean)})",
                    )
                )
            if len(desc_clean) < MIN_USEFUL_DESCRIPTION_LENGTH:
                warnings.append(
                    Issue(
                        "warning",
                        "QUALITY_SHORT_DESCRIPTION",
                        f"Description is only {len(desc_clean)} chars; include both what the skill does and when to activate it",
                    )
                )
            if "when" not in desc_clean.lower() and "use for" not in desc_clean.lower():
                warnings.append(
                    Issue(
                        "warning",
                        "QUALITY_MISSING_TRIGGER",
                        "Description should state explicit activation conditions (e.g., 'Use when ...')",
                    )
                )

    # compatibility
    if "compatibility" in metadata:
        compat = metadata["compatibility"]
        if not isinstance(compat, str) or not compat.strip():
            errors.append(
                Issue("error", "SPEC_INVALID_COMPATIBILITY", "Field 'compatibility' must be a non-empty string")
            )
        elif len(compat) > MAX_COMPATIBILITY_LENGTH:
            errors.append(
                Issue(
                    "error",
                    "SPEC_COMPATIBILITY_TOO_LONG",
                    f"Compatibility exceeds {MAX_COMPATIBILITY_LENGTH} characters ({len(compat)})",
                )
            )

    # license
    if "license" in metadata:
        lic = metadata["license"]
        if not isinstance(lic, str) or not lic.strip():
            errors.append(Issue("error", "SPEC_INVALID_LICENSE", "Field 'license' must be a non-empty string"))

    # allowed-tools
    if "allowed-tools" in metadata:
        tools = metadata["allowed-tools"]
        if not isinstance(tools, str) or not tools.strip():
            errors.append(
                Issue("error", "SPEC_INVALID_ALLOWED_TOOLS", "Field 'allowed-tools' must be a non-empty string")
            )

    # metadata
    if "metadata" in metadata:
        meta = metadata["metadata"]
        if not isinstance(meta, dict):
            errors.append(
                Issue("error", "SPEC_INVALID_METADATA", "Field 'metadata' must be a string-to-string mapping")
            )
        else:
            for k, v in meta.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    errors.append(
                        Issue(
                            "error",
                            "SPEC_METADATA_VALUE_TYPE",
                            f"metadata['{k}'] must map string key to string value (got {type(k).__name__} -> {type(v).__name__})",
                        )
                    )

    return errors, warnings


def _strip_fenced_code(body: str) -> list[tuple[int, str]]:
    """Yield (relative_line_idx, text) for lines outside fenced code blocks."""
    out: list[tuple[int, str]] = []
    in_fence = False
    fence_marker = ""
    for idx, line in enumerate(body.split("\n")):
        stripped = line.lstrip(" ")
        if not in_fence:
            m = re.match(r"^(`{3,}|~{3,})", stripped)
            if m:
                in_fence = True
                fence_marker = m.group(1)[0] * len(m.group(1))
                continue
            out.append((idx, line))
        else:
            if stripped.startswith(fence_marker) and stripped.strip(fence_marker[0]).strip() == "":
                in_fence = False
                fence_marker = ""
    return out


def _check_links(
    skill_dir: Path, body: str, body_start_line: int
) -> tuple[list[Issue], list[Issue]]:
    errors: list[Issue] = []
    warnings: list[Issue] = []
    skill_root = skill_dir.resolve()

    for rel_idx, line in _strip_fenced_code(body):
        # Remove inline code spans so example links inside backticks aren't checked
        cleaned = re.sub(r"`[^`]*`", "", line)
        line_no = body_start_line + rel_idx
        for match in MD_LINK_RE.finditer(cleaned):
            raw_target = match.group(1).strip()
            if not raw_target or raw_target.startswith(("#", "http://", "https://", "mailto:", "data:")):
                continue
            # Strip optional title or angle brackets
            target = raw_target.split()[0].strip("<>")
            path_part = target.split("#", 1)[0]
            if not path_part:
                continue
            if os.path.isabs(path_part):
                errors.append(
                    Issue(
                        "error",
                        "LINK_ABSOLUTE_PATH",
                        f"Use relative paths inside SKILL.md instead of absolute path '{path_part}'",
                        line=line_no,
                    )
                )
                continue
            resolved = (skill_root / path_part).resolve()
            try:
                rel_resolved = resolved.relative_to(skill_root)
            except ValueError:
                errors.append(
                    Issue(
                        "error",
                        "LINK_PATH_TRAVERSAL",
                        f"Relative link '{path_part}' escapes the skill directory",
                        line=line_no,
                    )
                )
                continue
            if not resolved.exists():
                errors.append(
                    Issue(
                        "error",
                        "LINK_BROKEN",
                        f"Referenced file does not exist: '{path_part}'",
                        line=line_no,
                    )
                )
            elif len(rel_resolved.parts) > 2:
                warnings.append(
                    Issue(
                        "warning",
                        "LINK_DEEP_NESTING",
                        f"Reference '{path_part}' is nested more than one level deep; keep references shallow",
                        line=line_no,
                    )
                )
    return errors, warnings


def _check_scripts(skill_dir: Path) -> tuple[list[Issue], list[Issue], int]:
    errors: list[Issue] = []
    warnings: list[Issue] = []
    scripts_dir = skill_dir / "scripts"
    count = 0
    if not scripts_dir.is_dir():
        return errors, warnings, 0

    bash_path = shutil.which("bash")
    for path in sorted(scripts_dir.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts:
            continue
        rel = str(path.relative_to(skill_dir))
        if path.suffix == ".py":
            count += 1
            try:
                source = path.read_text(encoding="utf-8")
                ast.parse(source, filename=rel)
            except SyntaxError as exc:
                errors.append(
                    Issue(
                        "error",
                        "SCRIPT_PY_SYNTAX",
                        f"Python syntax error: {exc.msg}",
                        file=rel,
                        line=exc.lineno,
                    )
                )
            except UnicodeDecodeError as exc:
                errors.append(
                    Issue("error", "SCRIPT_ENCODING", f"Non-UTF-8 Python script: {exc}", file=rel)
                )
        elif path.suffix == ".sh":
            count += 1
            if bash_path:
                proc = subprocess.run(
                    [bash_path, "-n", str(path)],
                    capture_output=True,
                    text=True,
                    check=False,
                )
                if proc.returncode != 0:
                    errors.append(
                        Issue(
                            "error",
                            "SCRIPT_SH_SYNTAX",
                            f"Shell syntax error: {proc.stderr.strip()}",
                            file=rel,
                        )
                    )
        else:
            warnings.append(
                Issue(
                    "warning",
                    "SCRIPT_UNCHECKED_TYPE",
                    (
                        f"Bundled script type '{path.suffix or path.name}' is not syntax-checked "
                        "by the validator; audit it manually"
                    ),
                    file=rel,
                )
            )
    return errors, warnings, count


def _check_security(skill_dir: Path) -> tuple[list[Issue], list[Issue]]:
    errors: list[Issue] = []
    warnings: list[Issue] = []
    text_exts = {".md", ".txt", ".py", ".sh", ".js", ".ts", ".json", ".yaml", ".yml", ".toml"}
    skill_root = skill_dir.resolve()

    # Symlinks can silently expose files outside an otherwise self-contained
    # skill. Never follow them while auditing; flag escapes as errors and even
    # internal links as portability warnings.
    for root, dirs, files in os.walk(skill_dir, followlinks=False):
        root_path = Path(root)
        for name in sorted([*dirs, *files]):
            entry = root_path / name
            rel_name = str(entry.relative_to(skill_dir))

            for ch in name:
                cp = ord(ch)
                if ch in BIDI_CHARS:
                    errors.append(
                        Issue(
                            "error",
                            "SEC_BIDI_UNICODE",
                            f"Bidirectional control character U+{cp:04X} in filename",
                            file=rel_name,
                        )
                    )
                    break
                if 0xE0000 <= cp <= 0xE007F:
                    errors.append(
                        Issue(
                            "error",
                            "SEC_TAG_UNICODE",
                            f"Invisible Unicode Tag character U+{cp:05X} in filename",
                            file=rel_name,
                        )
                    )
                    break
                if ch in ZERO_WIDTH_CHARS:
                    warnings.append(
                        Issue(
                            "warning",
                            "SEC_ZERO_WIDTH_UNICODE",
                            f"Zero-width character U+{cp:04X} in filename",
                            file=rel_name,
                        )
                    )
                    break

            if not entry.is_symlink():
                continue
            try:
                link_target = os.readlink(entry)
                target = (
                    Path(link_target)
                    if os.path.isabs(link_target)
                    else (entry.parent / link_target).resolve(strict=False)
                )
            except OSError as exc:
                errors.append(
                    Issue("error", "SEC_SYMLINK_ESCAPE", f"Unreadable symlink: {exc}", file=rel_name)
                )
                continue
            try:
                target.relative_to(skill_root)
            except ValueError:
                errors.append(
                    Issue(
                        "error",
                        "SEC_SYMLINK_ESCAPE",
                        f"Symlink points outside the skill directory to '{target}'",
                        file=rel_name,
                    )
                )
            else:
                warnings.append(
                    Issue(
                        "warning",
                        "SEC_SYMLINK_PORTABILITY",
                        "Internal symlink may be lost or behave differently when the skill is copied or installed",
                        file=rel_name,
                    )
                )

    for path in sorted(skill_dir.rglob("*")):
        if path.is_symlink() or not path.is_file() or "__pycache__" in path.parts:
            continue
        if path.suffix.lower() not in text_exts and path.name != "SKILL.md":
            continue
        rel = str(path.relative_to(skill_dir))
        try:
            raw = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue

        # Hidden/BiDi/Tag Unicode checks across all skill text files
        for line_no, line in enumerate(raw.splitlines(), start=1):
            for col, ch in enumerate(line):
                cp = ord(ch)
                if ch in BIDI_CHARS:
                    errors.append(
                        Issue(
                            "error",
                            "SEC_BIDI_UNICODE",
                            f"Bidirectional control character U+{cp:04X} detected",
                            file=rel,
                            line=line_no,
                        )
                    )
                    break
                if 0xE0000 <= cp <= 0xE007F:
                    errors.append(
                        Issue(
                            "error",
                            "SEC_TAG_UNICODE",
                            f"Invisible Unicode Tag character U+{cp:05X} detected",
                            file=rel,
                            line=line_no,
                        )
                    )
                    break
                if ch in ZERO_WIDTH_CHARS and not (line_no == 1 and col == 0 and ch == "\ufeff"):
                    warnings.append(
                        Issue(
                            "warning",
                            "SEC_ZERO_WIDTH_UNICODE",
                            f"Zero-width character U+{cp:04X} detected",
                            file=rel,
                            line=line_no,
                        )
                    )
                    break

        is_markdown = path.suffix.lower() in {".md", ".txt"}
        for line_no, line in enumerate(raw.splitlines(), start=1):
            if is_markdown:
                for pat in INJECTION_PATTERNS:
                    if pat.search(line):
                        errors.append(
                            Issue(
                                "error",
                                "SEC_PROMPT_INJECTION",
                                f"Suspicious instruction-override phrase detected: {pat.pattern}",
                                file=rel,
                                line=line_no,
                            )
                        )
                        break
            if PIPE_TO_SHELL_RE.search(line):
                warnings.append(
                    Issue(
                        "warning",
                        "SEC_PIPE_TO_SHELL",
                        "Remote/decoded pipe-to-shell pattern detected; prefer pinned reproducible scripts",
                        file=rel,
                        line=line_no,
                    )
                )
            exfil_match = any(pat.search(line) for pat in EXFIL_PATTERNS)
            order_insensitive_match = bool(
                NETWORK_TOOL_RE.search(line) and SENSITIVE_ARTIFACT_RE.search(line)
            )
            if exfil_match or order_insensitive_match:
                errors.append(
                    Issue(
                        "error",
                        "SEC_CREDENTIAL_EXFIL",
                        "Potential credential exfiltration command detected",
                        file=rel,
                        line=line_no,
                    )
                )

    return errors, warnings


def validate_skill(
    skill_dir: Path,
    *,
    strict: bool = False,
    security: bool = True,
    force_fallback_yaml: bool = False,
) -> SkillReport:
    """Validate a single skill directory."""
    skill_dir = skill_dir.resolve()
    errors: list[Issue] = []
    warnings: list[Issue] = []
    metrics: dict[str, Any] = {}

    if not skill_dir.exists():
        errors.append(Issue("error", "FS_NOT_FOUND", f"Path does not exist: {skill_dir}"))
        return SkillReport(str(skill_dir), None, False, errors, warnings, metrics)
    if not skill_dir.is_dir():
        errors.append(Issue("error", "FS_NOT_DIR", f"Path is not a directory: {skill_dir}"))
        return SkillReport(str(skill_dir), None, False, errors, warnings, metrics)

    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        errors.append(Issue("error", "SPEC_MISSING_SKILL_MD", "Missing required file: SKILL.md"))
        return SkillReport(str(skill_dir), None, False, errors, warnings, metrics)

    try:
        content = skill_md.read_text(encoding="utf-8")
    except Exception as exc:
        errors.append(Issue("error", "FS_READ_ERROR", f"Cannot read SKILL.md: {exc}"))
        return SkillReport(str(skill_dir), None, False, errors, warnings, metrics)

    try:
        metadata, body, body_start_line = parse_frontmatter(
            content, force_fallback=force_fallback_yaml
        )
    except FrontmatterParseError as exc:
        errors.append(Issue("error", "SPEC_FRONTMATTER_PARSE", str(exc)))
        return SkillReport(str(skill_dir), None, False, errors, warnings, metrics)

    skill_name = metadata.get("name") if isinstance(metadata.get("name"), str) else None

    fm_errs, fm_warns = _validate_frontmatter(metadata, skill_dir)
    errors.extend(fm_errs)
    warnings.extend(fm_warns)

    body_lines = len(body.splitlines())
    est_tokens = int(len(body.split()) * 1.3)
    metrics["body_lines"] = body_lines
    metrics["estimated_body_tokens"] = est_tokens
    metrics["description_chars"] = len(metadata["description"]) if isinstance(metadata.get("description"), str) else 0

    if body_lines == 0 or not body.strip():
        errors.append(Issue("error", "SPEC_EMPTY_BODY", "SKILL.md markdown body must not be empty"))
    elif body_lines > RECOMMENDED_MAX_BODY_LINES:
        warnings.append(
            Issue(
                "warning",
                "BUDGET_BODY_LINES",
                f"SKILL.md body has {body_lines} lines (recommended <= {RECOMMENDED_MAX_BODY_LINES}); move details to references/",
            )
        )
    if est_tokens > RECOMMENDED_MAX_BODY_TOKENS:
        warnings.append(
            Issue(
                "warning",
                "BUDGET_BODY_TOKENS",
                f"SKILL.md body is ~{est_tokens} tokens (recommended < {RECOMMENDED_MAX_BODY_TOKENS})",
            )
        )

    link_errs, link_warns = _check_links(skill_dir, body, body_start_line)
    errors.extend(link_errs)
    warnings.extend(link_warns)

    script_errs, script_warns, script_count = _check_scripts(skill_dir)
    errors.extend(script_errs)
    warnings.extend(script_warns)
    metrics["scripts_checked"] = script_count

    if security:
        sec_errs, sec_warns = _check_security(skill_dir)
        errors.extend(sec_errs)
        warnings.extend(sec_warns)

    valid = len(errors) == 0 and (not strict or len(warnings) == 0)
    return SkillReport(
        path=str(skill_dir),
        name=skill_name,
        valid=valid,
        errors=errors,
        warnings=warnings,
        metrics=metrics,
    )


def discover_skill_dirs(targets: list[Path], scan_all: bool) -> list[Path]:
    """Resolve CLI path arguments into skill directories."""
    found: list[Path] = []
    seen: set[Path] = set()
    skip_dirs = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build"}

    for raw_target in targets:
        target = raw_target.resolve()
        if scan_all and target.is_dir():
            if (target / "SKILL.md").is_file() and target not in seen:
                seen.add(target)
                found.append(target)
            for root, dirs, files in os.walk(target):
                dirs[:] = sorted(d for d in dirs if d not in skip_dirs)
                if "SKILL.md" in files:
                    p = Path(root).resolve()
                    if p not in seen:
                        seen.add(p)
                        found.append(p)
        else:
            if target not in seen:
                seen.add(target)
                found.append(target)
    return found


def format_markdown(reports: list[SkillReport]) -> str:
    lines: list[str] = ["# Agent Skills Validation Report", ""]
    passed = sum(1 for r in reports if r.valid)
    lines.append(f"**Summary:** {passed}/{len(reports)} skills passed.")
    lines.append("")
    lines.append("| Skill | Status | Body Lines | Est. Tokens | Scripts | Errors | Warnings |")
    lines.append("| --- | --- | ---: | ---: | ---: | ---: | ---: |")
    for r in reports:
        label = r.name or Path(r.path).name
        status = "PASS" if r.valid else "FAIL"
        lines.append(
            f"| `{label}` | {status} | {r.metrics.get('body_lines', '-')} | "
            f"{r.metrics.get('estimated_body_tokens', '-')} | {r.metrics.get('scripts_checked', 0)} | "
            f"{len(r.errors)} | {len(r.warnings)} |"
        )
    lines.append("")

    for r in reports:
        if not r.errors and not r.warnings:
            continue
        label = r.name or Path(r.path).name
        lines.append(f"## `{label}`")
        for issue in r.errors + r.warnings:
            loc = f"{issue.file}:{issue.line}" if issue.line else issue.file
            lines.append(f"- **[{issue.severity.upper()} {issue.code}]** `{loc}`: {issue.message}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate Agent Skills (SKILL.md) against the agentskills.io specification."
    )
    parser.add_argument(
        "paths",
        nargs="+",
        help="Skill directory path(s), or parent directory path(s) when using --all",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        dest="scan_all",
        help="Recursively discover and validate all skill directories containing SKILL.md",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Treat warnings (e.g., >500 body lines, short description) as failures",
    )
    parser.add_argument(
        "--no-security",
        action="store_true",
        help="Disable third-party skill security checks (hidden Unicode, injection, exfiltration)",
    )
    parser.add_argument(
        "--format",
        choices=("markdown", "json"),
        default="markdown",
        help="Output format (default: markdown)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Shorthand for --format json",
    )
    args = parser.parse_args(argv)

    skill_dirs = discover_skill_dirs([Path(p) for p in args.paths], args.scan_all)
    if not skill_dirs:
        print("Error: no skill directories found.", file=sys.stderr)
        return 2

    reports = [
        validate_skill(d, strict=args.strict, security=not args.no_security)
        for d in skill_dirs
    ]

    output_format = "json" if args.json else args.format
    if output_format == "json":
        payload = {
            "total": len(reports),
            "passed": sum(1 for r in reports if r.valid),
            "failed": sum(1 for r in reports if not r.valid),
            "skills": [asdict(r) for r in reports],
        }
        print(json.dumps(payload, indent=2))
    else:
        print(format_markdown(reports), end="")

    return 0 if all(r.valid for r in reports) else 1


if __name__ == "__main__":
    raise SystemExit(main())
