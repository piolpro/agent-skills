#!/usr/bin/env python3
"""OpenAPI 3.x and JSON Schema structural breaking-change detector.

Accurately distinguishes request (contravariant/input) vs response (covariant/output)
compatibility, resolves local $ref pointers with cycle protection, and supports JSON
and YAML specs with zero mandatory external dependencies (Python 3.9+ stdlib).
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
SEVERITY_ORDER = {"breaking": 0, "warning": 1, "non-breaking": 2}


@dataclass
class Change:
    severity: str  # "breaking" | "warning" | "non-breaking"
    code: str
    location: str
    message: str


# ---------------------------------------------------------------------------
# Zero-dependency YAML subset parser fallback (used when PyYAML is absent)
# ---------------------------------------------------------------------------

def _split_flow_items(text: str) -> list[str]:
    items: list[str] = []
    buf: list[str] = []
    depth = 0
    quote: str | None = None
    escaped = False
    for ch in text:
        if escaped:
            buf.append(ch)
            escaped = False
            continue
        if ch == "\\" and quote == '"':
            buf.append(ch)
            escaped = True
            continue
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
            buf.append(ch)
        elif ch in ("[", "{"):
            depth += 1
            buf.append(ch)
        elif ch in ("]", "}"):
            depth -= 1
            buf.append(ch)
        elif ch == "," and depth == 0:
            items.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
    tail = "".join(buf).strip()
    if tail:
        items.append(tail)
    return items


def _strip_yaml_comment(val: str) -> str:
    quote: str | None = None
    escaped = False
    for idx, ch in enumerate(val):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and quote == '"':
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch == "#" and (idx == 0 or val[idx - 1].isspace()):
            return val[:idx].rstrip()
    return val.rstrip()


def _parse_yaml_scalar(raw: str) -> Any:
    val = _strip_yaml_comment(raw).strip()
    if not val:
        return None
    if val[0] == '"' and len(val) >= 2 and val[-1] == '"':
        try:
            return json.loads(val)
        except Exception:
            return val[1:-1]
    if val[0] == "'" and len(val) >= 2 and val[-1] == "'":
        return val[1:-1].replace("''", "'")
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        return [] if not inner else [_parse_yaml_scalar(x) for x in _split_flow_items(inner)]
    if val.startswith("{") and val.endswith("}"):
        inner = val[1:-1].strip()
        if not inner:
            return {}
        out: dict[str, Any] = {}
        for part in _split_flow_items(inner):
            if ":" in part:
                k, v = part.split(":", 1)
                out[str(_parse_yaml_scalar(k))] = _parse_yaml_scalar(v)
        return out
    low = val.lower()
    if low in ("null", "~"):
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if re.fullmatch(r"[+-]?\d+", val):
        return int(val)
    if re.fullmatch(r"[+-]?\d+\.\d+", val):
        return float(val)
    return val


def _find_mapping_colon(text: str) -> int:
    """Return index of key: value colon outside quotes/brackets, or -1."""
    quote: str | None = None
    depth = 0
    escaped = False
    for idx, ch in enumerate(text):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and quote == '"':
            escaped = True
            continue
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in ('"', "'"):
            quote = ch
        elif ch in ("[", "{"):
            depth += 1
        elif ch in ("]", "}"):
            depth -= 1
        elif ch == ":" and depth == 0:
            if idx + 1 == len(text) or text[idx + 1] in (" ", "\t"):
                return idx
    return -1


def _parse_yaml_fallback(text: str) -> Any:
    """Recursive indentation-based YAML parser for OpenAPI / JSON Schema documents."""
    raw_lines = text.replace("\r\n", "\n").splitlines()
    # Filter blank/comment-only lines while keeping original indentation
    tokens: list[tuple[int, str]] = []
    for raw in raw_lines:
        stripped = raw.strip()
        if not stripped or stripped.startswith("#") or stripped in ("---", "..."):
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        tokens.append((indent, stripped))

    if not tokens:
        return {}

    def parse_node(idx: int, min_indent: int) -> tuple[Any, int]:
        if idx >= len(tokens):
            return None, idx
        cur_indent, cur_text = tokens[idx]
        if cur_indent < min_indent:
            return None, idx
        if cur_text == "-" or cur_text.startswith("- "):
            return parse_seq(idx, cur_indent)
        if _find_mapping_colon(cur_text) != -1:
            return parse_map(idx, cur_indent)
        return _parse_yaml_scalar(cur_text), idx + 1

    def parse_seq(idx: int, seq_indent: int) -> tuple[list[Any], int]:
        items: list[Any] = []
        while idx < len(tokens):
            ind, txt = tokens[idx]
            if ind < seq_indent:
                break
            if ind > seq_indent or not (txt == "-" or txt.startswith("- ")):
                break
            rest = txt[1:].strip()
            idx += 1
            if not rest:
                val, idx = parse_node(idx, seq_indent + 1)
                items.append(val)
                continue
            colon = _find_mapping_colon(rest)
            if colon != -1:
                # Inline first key of a mapping item inside a sequence: "- name: id"
                item_indent = seq_indent + 2
                k = str(_parse_yaml_scalar(rest[:colon]))
                v_raw = rest[colon + 1 :].strip()
                item_map: dict[str, Any] = {}
                if v_raw in ("|", "|-", "|+", ">", ">-", ">+"):
                    val_lines: list[str] = []
                    while idx < len(tokens) and tokens[idx][0] > item_indent:
                        val_lines.append(tokens[idx][1])
                        idx += 1
                    item_map[k] = " ".join(val_lines)
                elif not v_raw or v_raw.startswith("#"):
                    val, idx = parse_node(idx, item_indent + 1)
                    item_map[k] = val
                else:
                    item_map[k] = _parse_yaml_scalar(v_raw)
                # Read remaining keys at item_indent
                if idx < len(tokens) and tokens[idx][0] >= item_indent and not tokens[idx][1].startswith("- "):
                    more, idx = parse_map(idx, tokens[idx][0])
                    if isinstance(more, dict):
                        item_map.update(more)
                items.append(item_map)
            else:
                items.append(_parse_yaml_scalar(rest))
        return items, idx

    def parse_map(idx: int, map_indent: int) -> tuple[dict[str, Any], int]:
        mapping: dict[str, Any] = {}
        while idx < len(tokens):
            ind, txt = tokens[idx]
            if ind < map_indent:
                break
            if ind > map_indent:
                break
            colon = _find_mapping_colon(txt)
            if colon == -1:
                break
            raw_key = txt[:colon].strip()
            key_val = _parse_yaml_scalar(raw_key)
            key = str(key_val) if key_val is not None else raw_key
            rest = txt[colon + 1 :].strip()
            idx += 1
            if rest in ("|", "|-", "|+", ">", ">-", ">+"):
                block_parts: list[str] = []
                while idx < len(tokens) and tokens[idx][0] > map_indent:
                    block_parts.append(tokens[idx][1])
                    idx += 1
                mapping[key] = ("\n" if rest.startswith("|") else " ").join(block_parts)
            elif not rest or rest.startswith("#"):
                if idx < len(tokens) and tokens[idx][0] > map_indent:
                    val, idx = parse_node(idx, tokens[idx][0])
                    mapping[key] = val
                elif idx < len(tokens) and tokens[idx][0] == map_indent and tokens[idx][1].startswith("- "):
                    # YAML allows sequence items at the same indent as parent key
                    val, idx = parse_seq(idx, map_indent)
                    mapping[key] = val
                else:
                    mapping[key] = None
            else:
                mapping[key] = _parse_yaml_scalar(rest)
        return mapping, idx

    result, _ = parse_node(0, 0)
    return result


def load_spec_text(text: str, filename_hint: str, *, force_fallback_yaml: bool = False) -> dict[str, Any]:
    stripped = text.lstrip()
    if filename_hint.lower().endswith(".json") or stripped.startswith("{"):
        parsed = json.loads(text)
    else:
        if not force_fallback_yaml:
            try:
                import yaml  # type: ignore[import-untyped]

                parsed = yaml.safe_load(text)
            except ImportError:
                parsed = _parse_yaml_fallback(text)
        else:
            parsed = _parse_yaml_fallback(text)
    if not isinstance(parsed, dict):
        raise ValueError(f"Expected top-level mapping/object in {filename_hint}")
    return parsed


# ---------------------------------------------------------------------------
# Local JSON Pointer ($ref) resolution with cycle protection
# ---------------------------------------------------------------------------

def resolve_ref(doc: dict[str, Any], obj: Any, seen: frozenset[str] = frozenset()) -> tuple[Any, frozenset[str]]:
    if not isinstance(obj, dict) or "$ref" not in obj:
        return obj, seen
    ref = obj["$ref"]
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return obj, seen
    if ref in seen:
        return {}, seen
    parts = [p.replace("~1", "/").replace("~0", "~") for p in ref[2:].split("/")]
    cur: Any = doc
    for part in parts:
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return obj, seen
    new_seen = seen | {ref}
    if isinstance(cur, dict) and "$ref" in cur:
        return resolve_ref(doc, cur, new_seen)
    return cur, new_seen


def _normalize_types(schema: dict[str, Any]) -> tuple[set[str], bool]:
    """Extract canonical (type_set, nullable) supporting both OpenAPI 3.0 and 3.1/JSON Schema."""
    nullable = bool(schema.get("nullable", False))
    raw_type = schema.get("type")
    types: set[str] = set()
    if isinstance(raw_type, str):
        if raw_type == "null":
            nullable = True
        else:
            types.add(raw_type)
    elif isinstance(raw_type, list):
        for t in raw_type:
            if t == "null":
                nullable = True
            elif isinstance(t, str):
                types.add(t)
    if not types:
        if "properties" in schema:
            types.add("object")
        elif "items" in schema:
            types.add("array")
    return types, nullable


def _types_widen_only(old_types: set[str], new_types: set[str]) -> bool:
    """Return True if every old_type is still accepted by new_types (including integer -> number)."""
    for ot in old_types:
        if ot in new_types:
            continue
        if ot == "integer" and "number" in new_types:
            continue
        return False
    return True


def diff_schemas(
    old_doc: dict[str, Any],
    new_doc: dict[str, Any],
    old_raw: Any,
    new_raw: Any,
    location: str,
    mode: str,  # "request" | "response"
    changes: list[Change],
    old_seen: frozenset[str] = frozenset(),
    new_seen: frozenset[str] = frozenset(),
) -> None:
    old_s, old_seen = resolve_ref(old_doc, old_raw, old_seen)
    new_s, new_seen = resolve_ref(new_doc, new_raw, new_seen)
    if not isinstance(old_s, dict) or not isinstance(new_s, dict):
        return
    if not old_s or not new_s:
        return

    # 1. Type & nullability
    old_types, old_null = _normalize_types(old_s)
    new_types, new_null = _normalize_types(new_s)

    if old_types and new_types and old_types != new_types:
        if mode == "request":
            if _types_widen_only(old_types, new_types):
                changes.append(
                    Change(
                        "non-breaking",
                        "SCHEMA_TYPE_WIDENED",
                        location,
                        f"Accepted input type widened from {sorted(old_types)} to {sorted(new_types)}",
                    )
                )
            else:
                changes.append(
                    Change(
                        "breaking",
                        "SCHEMA_TYPE_CHANGED",
                        location,
                        f"Input type narrowed/changed from {sorted(old_types)} to {sorted(new_types)}",
                    )
                )
        else:
            if _types_widen_only(new_types, old_types):
                changes.append(
                    Change(
                        "non-breaking",
                        "SCHEMA_TYPE_NARROWED",
                        location,
                        f"Output type narrowed safely from {sorted(old_types)} to {sorted(new_types)}",
                    )
                )
            else:
                changes.append(
                    Change(
                        "breaking",
                        "SCHEMA_TYPE_CHANGED",
                        location,
                        f"Output type changed from {sorted(old_types)} to {sorted(new_types)}",
                    )
                )

    if old_null != new_null:
        if mode == "request":
            if old_null and not new_null:
                changes.append(
                    Change("breaking", "SCHEMA_NULLABLE_REMOVED", location, "Input no longer accepts null")
                )
            else:
                changes.append(
                    Change("non-breaking", "SCHEMA_NULLABLE_ADDED", location, "Input now accepts null")
                )
        else:
            if not old_null and new_null:
                changes.append(
                    Change(
                        "breaking",
                        "SCHEMA_NULLABLE_ADDED",
                        location,
                        "Response field may now be null (previously non-nullable)",
                    )
                )
            else:
                changes.append(
                    Change("non-breaking", "SCHEMA_NULLABLE_REMOVED", location, "Response field is now guaranteed non-null")
                )

    # 2. Enums
    old_enum = old_s.get("enum") if isinstance(old_s.get("enum"), list) else None
    new_enum = new_s.get("enum") if isinstance(new_s.get("enum"), list) else None
    if old_enum is not None and new_enum is not None:
        removed_vals = [v for v in old_enum if v not in new_enum]
        added_vals = [v for v in new_enum if v not in old_enum]
        if removed_vals:
            if mode == "request":
                changes.append(
                    Change(
                        "breaking",
                        "SCHEMA_ENUM_REMOVED",
                        location,
                        f"Removed accepted request enum value(s): {removed_vals}",
                    )
                )
            else:
                changes.append(
                    Change(
                        "non-breaking",
                        "SCHEMA_ENUM_REMOVED",
                        location,
                        f"Removed response enum value(s): {removed_vals}",
                    )
                )
        if added_vals:
            if mode == "request":
                changes.append(
                    Change(
                        "non-breaking",
                        "SCHEMA_ENUM_ADDED",
                        location,
                        f"Added accepted request enum value(s): {added_vals}",
                    )
                )
            else:
                changes.append(
                    Change(
                        "warning",
                        "SCHEMA_ENUM_ADDED",
                        location,
                        f"Added new response enum value(s) {added_vals} (strict client parsers may reject unknown values)",
                    )
                )

    # 3. Validation constraints (tightening breaks requests; relaxing warns on responses)
    # Lower bounds: increasing tightens; Upper bounds: decreasing tightens
    for key in ("minLength", "minimum", "minItems"):
        ov, nv = old_s.get(key), new_s.get(key)
        if isinstance(nv, (int, float)) and (ov is None or (isinstance(ov, (int, float)) and nv > ov)):
            if mode == "request":
                changes.append(
                    Change("breaking", "SCHEMA_CONSTRAINT_TIGHTENED", location, f"Input '{key}' tightened ({ov} -> {nv})")
                )
        elif isinstance(ov, (int, float)) and (nv is None or (isinstance(nv, (int, float)) and nv < ov)):
            if mode == "response":
                changes.append(
                    Change("warning", "SCHEMA_CONSTRAINT_RELAXED", location, f"Response '{key}' relaxed ({ov} -> {nv})")
                )

    for key in ("maxLength", "maximum", "maxItems"):
        ov, nv = old_s.get(key), new_s.get(key)
        if isinstance(nv, (int, float)) and (ov is None or (isinstance(ov, (int, float)) and nv < ov)):
            if mode == "request":
                changes.append(
                    Change("breaking", "SCHEMA_CONSTRAINT_TIGHTENED", location, f"Input '{key}' tightened ({ov} -> {nv})")
                )
        elif isinstance(ov, (int, float)) and (nv is None or (isinstance(nv, (int, float)) and nv > ov)):
            if mode == "response":
                changes.append(
                    Change("warning", "SCHEMA_CONSTRAINT_RELAXED", location, f"Response '{key}' relaxed ({ov} -> {nv})")
                )

    for key in ("pattern", "format"):
        ov, nv = old_s.get(key), new_s.get(key)
        if ov != nv:
            if mode == "request" and nv is not None:
                changes.append(
                    Change(
                        "breaking",
                        "SCHEMA_FORMAT_OR_PATTERN_CHANGED",
                        location,
                        f"Input '{key}' changed/added ({ov!r} -> {nv!r})",
                    )
                )
            elif mode == "response" and ov is not None:
                changes.append(
                    Change(
                        "warning",
                        "SCHEMA_FORMAT_OR_PATTERN_CHANGED",
                        location,
                        f"Response '{key}' changed/removed ({ov!r} -> {nv!r})",
                    )
                )

    # 4. Object properties & required fields
    old_props = old_s.get("properties") if isinstance(old_s.get("properties"), dict) else {}
    new_props = new_s.get("properties") if isinstance(new_s.get("properties"), dict) else {}
    old_req = set(old_s.get("required", [])) if isinstance(old_s.get("required"), list) else set()
    new_req = set(new_s.get("required", [])) if isinstance(new_s.get("required"), list) else set()
    forbids_extra = new_s.get("additionalProperties") is False

    for prop in sorted(set(old_props.keys()) | set(new_props.keys())):
        prop_loc = f"{location}.{prop}"
        if prop in old_props and prop not in new_props:
            if mode == "response":
                changes.append(
                    Change("breaking", "SCHEMA_PROP_REMOVED", prop_loc, f"Removed response property '{prop}'")
                )
            else:
                sev = "breaking" if forbids_extra else "warning"
                msg = (
                    f"Removed request property '{prop}' while additionalProperties is false"
                    if forbids_extra
                    else f"Removed request property '{prop}' (older clients may still send it)"
                )
                changes.append(Change(sev, "SCHEMA_PROP_REMOVED", prop_loc, msg))
        elif prop not in old_props and prop in new_props:
            if mode == "request" and prop in new_req:
                changes.append(
                    Change(
                        "breaking",
                        "SCHEMA_REQUIRED_PROP_ADDED",
                        prop_loc,
                        f"Added new required request property '{prop}'",
                    )
                )
            else:
                changes.append(
                    Change(
                        "non-breaking",
                        "SCHEMA_PROP_ADDED",
                        prop_loc,
                        f"Added {'required ' if prop in new_req else 'optional '}property '{prop}'",
                    )
                )
        else:
            # Exists in both
            if mode == "request" and prop not in old_req and prop in new_req:
                changes.append(
                    Change(
                        "breaking",
                        "SCHEMA_PROP_MADE_REQUIRED",
                        prop_loc,
                        f"Optional request property '{prop}' became required",
                    )
                )
            elif mode == "response" and prop in old_req and prop not in new_req:
                changes.append(
                    Change(
                        "breaking",
                        "SCHEMA_PROP_MADE_OPTIONAL",
                        prop_loc,
                        f"Previously required response property '{prop}' became optional",
                    )
                )
            if not old_props[prop].get("deprecated") and new_props[prop].get("deprecated"):
                changes.append(Change("warning", "SCHEMA_PROP_DEPRECATED", prop_loc, f"Property '{prop}' marked deprecated"))
            diff_schemas(
                old_doc, new_doc, old_props[prop], new_props[prop], prop_loc, mode, changes, old_seen, new_seen
            )

    # 5. Array items
    if "items" in old_s and "items" in new_s:
        diff_schemas(
            old_doc, new_doc, old_s["items"], new_s["items"], f"{location}[]", mode, changes, old_seen, new_seen
        )


def _index_params(doc: dict[str, Any], path_item: dict[str, Any], op: dict[str, Any]) -> dict[tuple[str, str], dict[str, Any]]:
    indexed: dict[tuple[str, str], dict[str, Any]] = {}
    for container in (path_item, op):
        params = container.get("parameters")
        if not isinstance(params, list):
            continue
        for raw_p in params:
            p, _ = resolve_ref(doc, raw_p)
            if isinstance(p, dict) and "name" in p and "in" in p:
                indexed[(str(p["name"]), str(p["in"]))] = p
    return indexed


def diff_openapi(old_doc: dict[str, Any], new_doc: dict[str, Any]) -> list[Change]:
    changes: list[Change] = []
    old_paths = old_doc.get("paths") if isinstance(old_doc.get("paths"), dict) else {}
    new_paths = new_doc.get("paths") if isinstance(new_doc.get("paths"), dict) else {}

    for path in sorted(set(old_paths.keys()) | set(new_paths.keys())):
        if path in old_paths and path not in new_paths:
            changes.append(Change("breaking", "API_PATH_REMOVED", path, f"Removed path '{path}'"))
            continue
        if path not in old_paths and path in new_paths:
            changes.append(Change("non-breaking", "API_PATH_ADDED", path, f"Added path '{path}'"))
            continue

        old_item = old_paths[path] if isinstance(old_paths[path], dict) else {}
        new_item = new_paths[path] if isinstance(new_paths[path], dict) else {}

        for method in HTTP_METHODS:
            op_loc = f"{method.upper()} {path}"
            old_op = old_item.get(method)
            new_op = new_item.get(method)
            if old_op is not None and new_op is None:
                changes.append(Change("breaking", "API_OPERATION_REMOVED", op_loc, f"Removed operation {op_loc}"))
                continue
            if old_op is None and new_op is not None:
                changes.append(Change("non-breaking", "API_OPERATION_ADDED", op_loc, f"Added operation {op_loc}"))
                continue
            if not isinstance(old_op, dict) or not isinstance(new_op, dict):
                continue

            if not old_op.get("deprecated") and new_op.get("deprecated"):
                changes.append(Change("warning", "API_OPERATION_DEPRECATED", op_loc, f"Operation {op_loc} marked deprecated"))

            # Parameters
            old_params = _index_params(old_doc, old_item, old_op)
            new_params = _index_params(new_doc, new_item, new_op)
            for key in sorted(set(old_params.keys()) | set(new_params.keys())):
                pname, pin = key
                ploc = f"{op_loc} param({pin}:{pname})"
                if key in old_params and key not in new_params:
                    changes.append(Change("breaking", "API_PARAM_REMOVED", ploc, f"Removed {pin} parameter '{pname}'"))
                elif key not in old_params and key in new_params:
                    if new_params[key].get("required") or pin == "path":
                        changes.append(
                            Change("breaking", "API_PARAM_REQUIRED_ADDED", ploc, f"Added required {pin} parameter '{pname}'")
                        )
                    else:
                        changes.append(
                            Change("non-breaking", "API_PARAM_OPTIONAL_ADDED", ploc, f"Added optional {pin} parameter '{pname}'")
                        )
                else:
                    op_p, np_p = old_params[key], new_params[key]
                    if not op_p.get("required") and np_p.get("required"):
                        changes.append(
                            Change("breaking", "API_PARAM_MADE_REQUIRED", ploc, f"Parameter '{pname}' changed from optional to required")
                        )
                    if "schema" in op_p and "schema" in np_p:
                        diff_schemas(old_doc, new_doc, op_p["schema"], np_p["schema"], ploc, "request", changes)

            # Request body
            old_rb, _ = resolve_ref(old_doc, old_op.get("requestBody"))
            new_rb, _ = resolve_ref(new_doc, new_op.get("requestBody"))
            if isinstance(old_rb, dict) and isinstance(new_rb, dict):
                if not old_rb.get("required") and new_rb.get("required"):
                    changes.append(
                        Change("breaking", "API_REQ_BODY_MADE_REQUIRED", f"{op_loc} requestBody", "Request body became required")
                    )
                old_ct = old_rb.get("content") if isinstance(old_rb.get("content"), dict) else {}
                new_ct = new_rb.get("content") if isinstance(new_rb.get("content"), dict) else {}
                for mt in sorted(set(old_ct.keys()) | set(new_ct.keys())):
                    mloc = f"{op_loc} requestBody[{mt}]"
                    if mt in old_ct and mt not in new_ct:
                        changes.append(Change("breaking", "API_REQ_MEDIA_REMOVED", mloc, f"Removed request media type '{mt}'"))
                    elif mt in old_ct and mt in new_ct:
                        if isinstance(old_ct[mt], dict) and isinstance(new_ct[mt], dict):
                            diff_schemas(
                                old_doc,
                                new_doc,
                                old_ct[mt].get("schema"),
                                new_ct[mt].get("schema"),
                                mloc,
                                "request",
                                changes,
                            )
            elif not isinstance(old_rb, dict) and isinstance(new_rb, dict) and new_rb.get("required"):
                changes.append(
                    Change("breaking", "API_REQ_BODY_REQUIRED_ADDED", f"{op_loc} requestBody", "Added new required requestBody")
                )

            # Responses
            old_resps = old_op.get("responses") if isinstance(old_op.get("responses"), dict) else {}
            new_resps = new_op.get("responses") if isinstance(new_op.get("responses"), dict) else {}
            for code in sorted(set(str(k) for k in old_resps.keys()) | set(str(k) for k in new_resps.keys())):
                rloc = f"{op_loc} response[{code}]"
                old_r_raw = old_resps.get(code)
                new_r_raw = new_resps.get(code)
                if old_r_raw is not None and new_r_raw is None:
                    sev = "breaking" if code.startswith("2") else "warning"
                    changes.append(Change(sev, "API_RESP_STATUS_REMOVED", rloc, f"Removed response status '{code}'"))
                    continue
                if old_r_raw is None and new_r_raw is not None:
                    changes.append(Change("non-breaking", "API_RESP_STATUS_ADDED", rloc, f"Added response status '{code}'"))
                    continue
                old_r, _ = resolve_ref(old_doc, old_r_raw)
                new_r, _ = resolve_ref(new_doc, new_r_raw)
                if not isinstance(old_r, dict) or not isinstance(new_r, dict):
                    continue
                old_ct = old_r.get("content") if isinstance(old_r.get("content"), dict) else {}
                new_ct = new_r.get("content") if isinstance(new_r.get("content"), dict) else {}
                for mt in sorted(set(old_ct.keys()) | set(new_ct.keys())):
                    mloc = f"{rloc}[{mt}]"
                    if mt in old_ct and mt not in new_ct:
                        sev = "breaking" if code.startswith("2") else "warning"
                        changes.append(Change(sev, "API_RESP_MEDIA_REMOVED", mloc, f"Removed response media type '{mt}'"))
                    elif mt in old_ct and mt in new_ct:
                        if isinstance(old_ct[mt], dict) and isinstance(new_ct[mt], dict):
                            diff_schemas(
                                old_doc,
                                new_doc,
                                old_ct[mt].get("schema"),
                                new_ct[mt].get("schema"),
                                mloc,
                                "response",
                                changes,
                            )

    return changes


def compare_contracts(
    old_doc: dict[str, Any],
    new_doc: dict[str, Any],
    *,
    kind: str = "auto",
    direction: str = "input",
) -> dict[str, Any]:
    detected = kind
    if kind == "auto":
        if "openapi" in old_doc or "openapi" in new_doc or "paths" in old_doc or "paths" in new_doc:
            detected = "openapi"
        else:
            detected = "jsonschema"

    changes: list[Change] = []
    if detected == "openapi":
        changes = diff_openapi(old_doc, new_doc)
    else:
        mode = "request" if direction == "input" else "response"
        diff_schemas(old_doc, new_doc, old_doc, new_doc, "$", mode, changes)

    changes.sort(key=lambda c: (SEVERITY_ORDER.get(c.severity, 9), c.location, c.code))
    counts = {
        sev: sum(1 for c in changes if c.severity == sev)
        for sev in ("breaking", "warning", "non-breaking")
    }
    return {
        "kind": detected,
        "summary": {
            "breaking": counts["breaking"],
            "warning": counts["warning"],
            "non_breaking": counts["non-breaking"],
            "compatible": counts["breaking"] == 0,
        },
        "changes": [asdict(c) for c in changes],
    }


def format_markdown(report: dict[str, Any], old_label: str, new_label: str) -> str:
    s = report["summary"]
    verdict = "COMPATIBLE (no breaking changes)" if s["compatible"] else "BREAKING CHANGES DETECTED"
    lines: list[str] = [
        "# API Contract Diff Report",
        "",
        f"- **Kind:** `{report['kind']}`",
        f"- **Comparison:** `{old_label}` -> `{new_label}`",
        f"- **Verdict:** **{verdict}** ({s['breaking']} breaking, {s['warning']} warning, {s['non_breaking']} non-breaking)",
        "",
    ]
    if not report["changes"]:
        lines.append("No structural contract differences detected.\n")
        return "\n".join(lines)

    for sev, title in (("breaking", "Breaking Changes"), ("warning", "Compatibility Warnings"), ("non-breaking", "Non-Breaking Additions")):
        group = [c for c in report["changes"] if c["severity"] == sev]
        if not group:
            continue
        lines.append(f"## {title}")
        for c in group:
            lines.append(f"- **[{c['code']}]** `{c['location']}` — {c['message']}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Detect breaking changes between two OpenAPI 3.x specs or JSON Schemas."
    )
    parser.add_argument("old", nargs="?", help="Path to old/baseline spec file")
    parser.add_argument("new", nargs="?", help="Path to new/updated spec file")
    parser.add_argument("--base", default=None, help="Git base ref to load baseline spec from (requires --file)")
    parser.add_argument("--file", dest="git_file", default=None, help="Repo-relative spec path to diff against --base")
    parser.add_argument("--repo", default=".", help="Git repository path when using --base (default: .)")
    parser.add_argument("--kind", choices=("auto", "openapi", "jsonschema"), default="auto", help="Contract kind")
    parser.add_argument(
        "--direction",
        choices=("input", "output"),
        default="input",
        help="Variance mode for standalone jsonschema diffs (default: input)",
    )
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown", help="Output format")
    parser.add_argument("--json", action="store_true", help="Shorthand for --format json")
    parser.add_argument("--fail-on-breaking", action="store_true", help="Exit 1 if any breaking change is detected")
    args = parser.parse_args(argv)

    try:
        if args.base and args.git_file:
            repo = Path(args.repo).resolve()
            proc = subprocess.run(
                ["git", "-C", str(repo), "show", f"{args.base}:{args.git_file}"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
            if proc.returncode != 0:
                raise RuntimeError(proc.stderr.strip() or f"Could not read {args.base}:{args.git_file}")
            new_path = repo / args.git_file
            if not new_path.is_file():
                raise RuntimeError(f"Current spec file not found: {new_path}")
            old_doc = load_spec_text(proc.stdout, args.git_file)
            new_doc = load_spec_text(new_path.read_text(encoding="utf-8"), args.git_file)
            old_label = f"{args.base}:{args.git_file}"
            new_label = args.git_file
        elif args.old and args.new:
            old_p, new_p = Path(args.old), Path(args.new)
            if not old_p.is_file():
                raise RuntimeError(f"Baseline file not found: {old_p}")
            if not new_p.is_file():
                raise RuntimeError(f"Updated file not found: {new_p}")
            old_doc = load_spec_text(old_p.read_text(encoding="utf-8"), old_p.name)
            new_doc = load_spec_text(new_p.read_text(encoding="utf-8"), new_p.name)
            old_label, new_label = str(old_p), str(new_p)
        else:
            raise RuntimeError("Provide either '<old> <new>' file paths OR '--base <ref> --file <path>'.")
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    report = compare_contracts(old_doc, new_doc, kind=args.kind, direction=args.direction)
    output_format = "json" if args.json else args.format
    if output_format == "json":
        print(json.dumps(report, indent=2))
    else:
        print(format_markdown(report, old_label, new_label), end="")

    if args.fail_on_breaking and not report["summary"]["compatible"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
