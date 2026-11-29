# Code Review Severity Rubric & Language Checklists

Load this reference when classifying findings or reviewing high-risk code zones.

## Severity Classification

| Level | Label | Merge Decision | Criteria |
| --- | --- | --- | --- |
| **P0** | Blocking | Must fix before merge | Security vulnerability (auth bypass, injection, secret leak), data loss/corruption, broken build/migration, deterministic crash in main path. |
| **P1** | High | Fix before merge unless waived | Logic bug on realistic inputs, unhandled error causing partial state/resource leak, breaking public API/schema change without versioning, race condition/TOCTOU, missing tests for critical behavior. |
| **P2** | Medium | Fix or file follow-up | Edge-case fragility, confusing coupling, silent exception swallow, N+1 query on bounded data, unjustified lint/type suppression. |
| **P3** | Nit | Optional | Naming, minor clarity or idiomatic cleanup. Never block a PR on P3 items alone. |

## High-Risk Zone Checklists

### Auth, Permissions & Security
- Every new/modified endpoint enforces both **authentication** and **object-level authorization** (IDOR check).
- Secrets/tokens are never logged, embedded in URLs, or committed as literals.
- User-controlled input never flows unescaped into SQL, shell commands, HTML sinks, file paths (path traversal), or outbound URLs (SSRF).
- Constant-time comparison (`hmac.compare_digest`, `crypto.timingSafeEqual`) is used for tokens/signatures.

### Database & Migrations
- Schema migrations are backward-compatible with currently running app replicas (expand-and-contract: add nullable column -> backfill -> switch reads -> drop old column in a later deploy).
- Large table index additions use non-blocking modes (`CREATE INDEX CONCURRENTLY`) where applicable.
- Multi-step state mutations run inside a transaction with explicit rollback semantics.

### TypeScript / JavaScript
- No unawaited promises (`async` calls missing `await`, unhandled rejections in callbacks).
- External/JSON payloads validated at runtime boundaries instead of trusted via `as Type` casts.
- Equality checks do not conflate `0`, `""`, or `false` with `undefined` (`??` vs `||`).

### Python
- No mutable default arguments (`def f(items=[])`).
- Files/locks/network connections managed with context managers (`with`).
- Broad `except Exception:` blocks log context or re-raise rather than silently returning defaults.

### Go
- Returned `error` values are never ignored; errors wrap context (`fmt.Errorf("...: %w", err)`).
- Goroutines have cancellation bounds (`context.Context`) and cannot leak on early return.
- `defer` inside loops does not accumulate open resources until function exit.

### Rust
- Production paths avoid `.unwrap()` / `.expect()` on fallible external input.
- `unsafe` blocks include a `// SAFETY:` comment proving invariants.
- Lock guards (`MutexGuard`, `RwLockReadGuard`) are not held across `.await` points.
