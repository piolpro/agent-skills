# Backward-Compatible API Evolution Reference

Load this reference when resolving breaking contract changes or planning API deprecations.

## Request vs. Response Compatibility Asymmetry

Compatibility flips direction between inputs (what clients send) and outputs (what servers return):

| Schema Change | Request (Input) | Response (Output) | Why |
| --- | --- | --- | --- |
| Add optional property | Safe | Safe | Old clients omit it in requests; tolerant readers ignore extra response keys. |
| Add required property | **BREAKING** | Safe | Old clients do not send the new field; clients reading responses benefit from stronger guarantee. |
| Remove property | Warning (**BREAKING** if `additionalProperties: false`) | **BREAKING** | Old clients may depend on reading the response field. |
| Optional -> Required | **BREAKING** | Safe | Existing callers may omit it; response clients now get a stronger guarantee. |
| Required -> Optional | Safe | **BREAKING** | Response clients may assume the field is always present. |
| `nullable: false -> true` | Safe | **BREAKING** | Response clients may crash dereferencing `null`. |
| `nullable: true -> false` | **BREAKING** | Safe | Request callers sending `null` now fail validation. |
| Add `enum` value | Safe | **Warning** | Strict typed SDKs/enums may fail deserializing an unknown response enum value. |
| Remove `enum` value | **BREAKING** | Safe | Callers sending the removed value now get 400 errors. |
| Tighten `maxLength`/`maximum` | **BREAKING** | Safe | Previously valid client inputs now fail validation. |

## Expand-and-Contract Pattern (Zero-Downtime Field Rename or Type Change)

1. **Expand:** Add the new field alongside the old field (`deprecated: true` on the old field); populate both in responses and accept either in requests.
2. **Communicate:** Emit standard HTTP `Deprecation` and `Sunset` (RFC 8594) headers plus a migration guide.
3. **Verify zero usage:** Monitor server telemetry until traffic using the old field drops to zero (or sunset date passes).
4. **Contract:** Remove the deprecated field in the next major API version or scheduled sunset release.
