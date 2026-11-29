---
name: api-contract-diff
description: Compare two versions of an OpenAPI 3.x specification or JSON Schema to detect breaking API changes, compatibility warnings, and safe additions with request/response asymmetry handled accurately. Use when reviewing API schema changes, evolving REST contracts, checking OpenAPI/JSON Schema PR diffs for client breakage, or planning API versioning. Do not use for GraphQL SDL or Protobuf files unless converted to JSON Schema.
license: MIT
compatibility: Requires Python 3.9+ (PyYAML optional for complex YAML anchors; standard YAML and JSON work out of the box)
metadata:
  author: "piolpro"
  version: "1.0.0"
  category: "api-design"
---

# API Contract Breaking-Change Diff

Deterministically compare OpenAPI 3.x specifications or JSON Schemas to catch breaking API changes before shipping them to clients.

## Available Scripts & References

- `scripts/diff_contracts.py` — Resolves local `$ref` pointers with cycle protection, compares endpoints/parameters/request bodies/responses, handles request vs. response variance, and emits JSON or Markdown reports (optional `--fail-on-breaking` CI gate).
- [Backward-Compatible API Evolution Reference](references/api-evolution.md) — Request vs. response compatibility table and expand-and-contract migration pattern.

## Workflow

1. **Run the deterministic contract comparator:**
   - Compare two files directly:
     ```bash
     python3 scripts/diff_contracts.py old-openapi.yaml new-openapi.yaml --json
     ```
   - Compare a modified spec against a git base branch:
     ```bash
     python3 scripts/diff_contracts.py --base main --file openapi.yaml --json
     ```
   - Compare standalone JSON Schemas (specify `--direction input` for payloads callers send or `--direction output` for payloads consumers read):
     ```bash
     python3 scripts/diff_contracts.py old-schema.json new-schema.json --kind jsonschema --direction output --json
     ```
2. **Verify every `breaking` finding and inspect `warning` items** (especially new response enum values and removed request properties).
3. **Propose backward-compatible alternatives** using [references/api-evolution.md](references/api-evolution.md) — e.g., keeping a new request field optional with a server-side default, or using expand-and-contract instead of renaming a response field in place.
4. **If breaking changes are intentional**, confirm major version bump / URL versioning (`/v2/...`) and draft concrete client migration notes.

## Gotchas

- **Request and response compatibility are opposites.** Making a field `nullable: true` is safe in a request and breaking in a response; making a field `required` is breaking in a request and safe in a response. Never apply identical rules to both.
- **Adding a response `enum` value can still break typed clients.** Go, Rust, Java, and Swift generated SDKs frequently fail deserialization on unknown enum variants unless an explicit fallback variant exists.
- **OpenAPI 3.0 and 3.1 encode nullability differently.** OpenAPI 3.0 uses `nullable: true`, while 3.1 uses `type: ["string", "null"]`; both represent the same semantic contract and should not trigger false diffs when migrating spec versions.
- **Check behavioral changes beyond schema syntax.** Schema diffing cannot catch semantic flips (e.g., changing a `price` integer from dollars to cents or changing sort order) — inspect handler logic and field descriptions whenever touching money, units, timestamps, or pagination.

## Output Template

```markdown
### API Contract Compatibility Review
- **Spec:** `<old>` -> `<new>` (`<kind>`)
- **Verdict:** COMPATIBLE | BREAKING (`<B>` breaking, `<W>` warning, `<N>` non-breaking)

### Breaking Changes
- **[CODE]** `<location>` — exact client failure impact + backward-compatible alternative.

### Warnings & Migration Notes
- Enum additions, deprecations, or semantic risks to highlight in release notes.
```
