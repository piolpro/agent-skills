# Edge-Case Design Matrix & Testing Anti-Patterns

Load this reference when designing test cases for untested modules or refactoring weak tests.

## Universal Edge-Case Matrix

For every public behavior or boundary, systematically consider:

| Dimension | Concrete Cases to Probe |
| --- | --- |
| **Empty & Null** | `None`/`null`/`undefined`, empty string `""`, whitespace-only `"   "`, empty list `[]`, empty dict `{}`, 0-byte file. |
| **Boundaries** | `0`, `-1`, `1`, `MAX_INT`, exact limit `N`, `N - 1`, `N + 1`, single-element collection, duplicate keys/elements. |
| **Encoding & Paths** | UTF-8 multibyte/emoji, CRLF (`\r\n`) vs LF (`\n`), spaces in file paths, missing trailing newline, non-UTF8 bytes. |
| **Time & Ordering** | Leap day (`Feb 29`), DST transitions, timezone offsets vs UTC, unsorted input, ties in sort keys. |
| **Error & I/O Paths** | Missing file, permission denied, malformed JSON/YAML, non-zero subprocess exit, network timeout, partial failure/rollback. |
| **Idempotency & Concurrency** | Calling twice with identical input produces same state; concurrent writes do not lose updates. |

## Testing Anti-Patterns to Avoid

1. **Mocking away the system under test:** If a test mocks the exact function whose behavior is being verified, the test passes even when the implementation is completely broken. Mock only true external boundaries (network, clock, external process).
2. **Asserting on private helpers or call counts:** Test observable outputs, return values, files written, or state transitions so internal refactors do not break tests.
3. **Wall-clock sleeps (`time.sleep` / `setTimeout`):** Inject a clock or use deterministic event hooks; sleeps make suites slow and flaky under CI load.
4. **Happy-path-only coverage:** At least half of high-value tests cover invalid inputs, error propagation, and boundary transitions.

## Quick Verification Check

After writing a new test, mentally (or temporarily) invert one branch condition in the production function. If the test still passes, strengthen the assertion until it actually catches the fault.
