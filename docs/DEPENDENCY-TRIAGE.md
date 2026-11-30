# Dependency advisory triage

**Snapshot:** 2026-11-30  
**Evidence:** Enterprise dependency-fix PR #395. RustSec workflow run 46419590691 passed on dependency-lockfile patch commit `5cb183cc9deb2ead17a2f5c27e5909b53544cba0`. Subsequent commits in this PR change only this evidence documentation; the Cargo lockfile and dependency graph are unchanged.

This register separates the patched vulnerability from remaining unmaintained-crate warnings. A successful audit after the patch does not mean the warnings are risk-free.

## Current disposition

| Advisory / crate | Observed version | Classification | Disposition |
|---|---:|---|---|
| RUSTSEC-2026-0620 — `curve25519-dalek` | 5.0.0 before patch | A — vulnerability | Updated to 5.1.0 in PR #395. Keep the patch; do not suppress this advisory. |
| RUSTSEC-2026-0371 — `zbus_names` | 3.0.0 | B candidate — unmaintained | Reverse dependency and target-platform usage review pending. No ignore entry. |
| RUSTSEC-2026-0370 — `zvariant` | 4.2.0 | B candidate — unmaintained | Reverse dependency and feature-use review pending. No ignore entry. |
| RUSTSEC-2026-0372 — `zvariant_derive` | 4.2.0 | B candidate — unmaintained | Reverse dependency and build/runtime usage review pending. No ignore entry. |

The RustSec workflow on the dependency-lockfile patch commit passed after the curve25519-dalek update and reported three allowed unmaintained warnings. Later documentation-only commits do not change that dependency graph. This is not an assertion that those crates are harmless or unreachable.

## Required next evidence

1. Run `cargo tree --locked -i <crate>` against the Enterprise workspace for each warning.
2. Record the complete reverse dependency chain, enabled feature path, target platform and whether the crate is compiled into release artifacts.
3. Review direct source use and the reachable input boundary. Platform-only or build-time-only use must be demonstrated, not assumed.
4. Prefer a compatible upstream patch or narrow dependency removal. Do not blindly upgrade GTK, Tauri, keyring or other platform dependency families.
5. Do not add `cargo audit ignore` entries until the path and exposure review is complete, an owner explicitly accepts residual risk, and an expiry/review date is recorded.

## Audit commands

```sh
cargo audit --file Cargo.lock
cargo tree --locked -i zbus_names
cargo tree --locked -i zvariant
cargo tree --locked -i zvariant_derive
```

Retain the reverse-tree output with the review record. Re-run the audit after any dependency change.

## Release rule

A patched vulnerability is not interchangeable with an unmaintained warning. Any newly reported vulnerability or unsoundness advisory is escalated for review; CI must not be made green by blanket suppression. Pending warning-path analysis remains visible in release evidence.
