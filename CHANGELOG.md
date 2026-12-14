# Changelog

All notable changes to `@takos-inc/edge-kit` are documented in this file.

## [0.1.1] - 2026-12-14

### Performance
- Optimized string `minLength`/`maxLength` validation and `codePointLength` in `@takos-inc/edge-kit/mcp` and `@takos-inc/edge-kit/bucket`:
  - Uses O(1) UTF-16 length bounds (`Math.ceil(len / 2) <= codePointLength <= len`) to resolve non-boundary length checks without scanning string contents, while preserving `minLength`-before-`maxLength` check order for fixed schemas.
  - Replaces per-character JS iteration in `codePointLength` with a code-unit surrogate-pair scan and index-based surrogate-pair subtraction, clearing legacy `RegExp.input` after matches so large strings are not retained across calls.
  - In local warmed microbenchmarks on 10 MiB base64 inputs, non-boundary validation dropped to `<0.01 ms` on `workerd`, Node (V8), and Bun (JSC), and exact-boundary `codePointLength` validation dropped from `~62–90 ms` to `<0.01 ms` on V8/`workerd` (flat 1-byte strings) and from `~13–79 ms` to `~2.6–3.7 ms` on Bun (JSC).
- Optimized `hasLoneSurrogate` in `@takos-inc/edge-kit/sqlite` using feature-detected `String.prototype.isWellFormed()` (with a surrogate code-unit scan fallback on ES2022/ES2023 runtimes), preserving exact unpaired high/low surrogate rejection semantics.

### Governance & CI
- Added REUSE-compliant licensing metadata (`.reuse/dep5` and `LICENSES/MIT.txt`, MIT, Copyright 2026 Takos Inc.) and `SECURITY.md` (private vulnerability disclosure via GitHub Security Advisories).
- Hardened `.github/workflows/ci.yml` with 40-character SHA-pinned GitHub Actions, `persist-credentials: false`, `FORCE_JAVASCRIPT_ACTIONS_TO_NODE24: "true"`, concurrency control, explicit job timeout, and `v*` tag CI coverage.

## [0.1.0] - 2026-12-14

### Added
- Initial pure Web Standard TypeScript SDK release for Takoform Edge 1.0.0 (`SQLiteDatabase/1.0.0` + D1, `ObjectBucket/1.0.0` + R2), Takosumi v2.6 Interface OAuth, Streamable-HTTP MCP (`2025-11-25` & `2025-06-18`), HTTP security/bounded-body utilities, and strict conformance mocks (`@takos-inc/edge-kit/testing`).
