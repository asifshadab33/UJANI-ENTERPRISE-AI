# UJANI Enterprise control-plane HTTP adapter

**Status: pre-alpha router library with a read-only operator overview and an optional, injected telemetry-ingress port. Not a deployable server.**

This separate Cargo workspace provides the first HTTP transport adapter around the existing Enterprise operator policy service core.

## Implemented route

- `GET /api/v1/operator/overview`
- Exact route resolution through `operator_http_contract`.
- Exactly one `__Host-ujani_operator_session` cookie; no bearer, query-string or caller-supplied tenant fallback.
- The service adapter requires `RevocableOperatorSessionVerifier` with an `OperatorSessionRevocationStore`.
- Tenant scoping, session signature/expiry/revocation checks, overview validation and audit acknowledgement remain in the existing policy service core.
- Synchronous policy ports execute on Tokio's blocking pool, with a per-router semaphore limiting admitted overview calls to 16; overload is rejected with a generic `503` rather than queued without bound.
- These in-process bounds are defence in depth, not a substitute for host-level request rate limits, connection limits, or deployment-level load shedding. The overview limit applies to synchronous repository/audit work; the separate telemetry limit covers body buffering and the injected service future. Both values are conservative initial ceilings, not benchmark-derived capacity targets; production operators must validate and tune them against measured host latency and resource budgets.
- The 1 MiB overview-response cap bounds the response emitted by this adapter; it cannot bound memory already allocated inside the injected service or repository before the response is returned. A host implementation must therefore enforce database row/page limits and bounded serialization before constructing the response body.
- Query strings and request bodies are rejected; other methods are not routed.
- JSON responses use no-store/no-cache, nosniff, no-referrer and a restrictive content security policy.
- Browser requests with `Sec-Fetch-Site` present are accepted only when its value is `same-origin`; duplicate or other values are rejected. No CORS allow-origin headers are emitted.

The cookie parser validates token shape only. It does not verify cryptography or issue cookies. The trusted host must issue the cookie over HTTPS with `Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, and the `__Host-` prefix.

## Optional device-telemetry ingress

- `POST /api/v1/devices/{device_id}/telemetry` is registered only by `router_with_device_telemetry`; the default `router` remains overview-only.
- The transport adapter resolves the exact versioned route, rejects query strings and cross-site browser requests, requires JSON, caps the body at the existing 1 MiB route limit, and bounds body reading to two seconds.
- It forwards the unchanged raw body and only `x-ujani-device-*` headers to the injected service. This namespace is an opaque transport hand-off, not a newly standardised device-agent wire format. The service must allowlist exact header names, reject duplicates and derive tenant/device/key identity from the verified signature—not from the path or body.
- The service future has a five-second deadline. Timeout drops the future; the host implementation must use cancellation-safe I/O and ensure an uncommitted database transaction rolls back. It must not detach work or commit from an uncancellable blocking task.
- The adapter admits at most eight in-flight telemetry requests per router instance, including bounded body reads and the service future; excess requests receive a generic `503` before body buffering or service dispatch. This is a conservative initial ceiling, not a benchmark-derived capacity target. Hosts must still enforce global connection, concurrency and rate limits across router instances.
- The host service must call `authenticate_device_telemetry_request` with the exact received body, then invoke the generation-bound telemetry SQL function in the same tenant-scoped transaction. That SQL boundary rechecks organisation approval, current owner opt-in, key generation, replay, monotonic generation/sequence, sample freshness and reservation watermark.
- The adapter returns `204 No Content` only after the injected service reports a committed transaction. It does not itself authenticate a device, validate the telemetry schema, persist telemetry, or create a reservation/lease. No worker dispatch or execution is exposed.

The mock service in router tests verifies transport bounds and denial-before-dispatch only; it is not an authentication or database integration test. No production telemetry service implementation is included yet.

## Required host components before deployment

The host composition root must provide and independently validate:

1. An OIDC/SAML or equivalent customer-selected identity adapter with issuer, audience, key-rotation, expiry and claim validation. The host can now bind the verified immutable IdP issuer+subject to an authoritative membership-repository lookup before minting a session; the directory, not the browser or IdP tenant/role claims, supplies the tenant and role. The external IdP subject is retained separately from the tenant-local UJANI subject key. `OsSessionNonceSource` provides an operating-system CSPRNG implementation for session nonces.
2. A durable operator-session revocation store used by `RevocableOperatorSessionVerifier`.
3. A tenant-scoped PostgreSQL repository using a least-privileged runtime role and transaction-local tenant context derived only from verified server-side identity.
4. A durable append-only audit sink and independent anti-rollback protection for critical records.
5. Customer-managed key provisioning and platform credential-manager integration. `ProtectedSessionMacProvider` now adapts the existing purpose-separated `IntegrityKeyProvider` to operator-session signing without exporting key bytes.
6. HTTPS/TLS termination, secure cookie issuance and a configured Origin allowlist (the router rejects non-same-origin `Sec-Fetch-Site` values when present), request timeouts, concurrency/rate limits and operational health/readiness handling.
7. Backup/restore, key rotation/revocation, incident response and customer-lab validation.

The identity-to-session and protected-key bridges are implemented, but the actual OIDC/JWKS verifier, durable membership repository, production key provider configuration and listener composition remain host integrations. There is no `main.rs`, production database adapter, live OIDC implementation, remote worker execution or OS workload isolation. Do not expose the router publicly or describe Enterprise as a deployed fleet manager.

## Local validation

From the repository root:

```sh
cargo fmt --manifest-path apps/control-plane/Cargo.toml --all -- --check
cargo test --manifest-path apps/control-plane/Cargo.toml --locked
cargo clippy --manifest-path apps/control-plane/Cargo.toml --all-targets --locked -- -D warnings
cargo audit --file apps/control-plane/Cargo.lock
```

The workspace is intentionally separate from the policy-library workspace so the HTTP runtime dependencies and lockfile do not contaminate the transport-independent policy crate.


Migration `0021_operator_subject_identity_lookup.sql` adds a partial index for active immutable IdP issuer+subject lookups and tests ambiguity/disabled-membership filtering. It does **not** grant `BYPASSRLS`, create a cross-tenant resolver role, or implement the Rust membership repository. The SQL regression runs as the migration/test owner; it is not evidence that `ujani_runtime` can or should query all tenants before tenant context. A production host must provide a narrowly authorised pre-tenant directory lookup that preserves forced RLS for normal tenant operations, rejects ambiguous active memberships, and cannot expose a tenant list to browser callers.


The database now exposes a bounded SECURITY INVOKER function, `append_operator_overview_audit_event`, for the existing `OperatorAuditSink` contract. It fixes the event type, restricts outcomes to the policy enum, binds tenant ID to transaction-local context, accepts a stable event UUID from the trusted sink for idempotent retry, and relies on the existing append-only hash-chain trigger. It does not create a Rust database client or production sink; the customer-hosted composition root must call this function through its selected database driver and return success only after transaction commit.
