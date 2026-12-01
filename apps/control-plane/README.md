# UJANI Enterprise control-plane HTTP adapter

**Status: pre-alpha, read-only router library. Not a deployable server.**

This separate Cargo workspace provides the first HTTP transport adapter around the existing Enterprise operator policy service core.

## Implemented route

- `GET /api/v1/operator/overview`
- Exact route resolution through `operator_http_contract`.
- Exactly one `__Host-ujani_operator_session` cookie; no bearer, query-string or caller-supplied tenant fallback.
- The service adapter requires `RevocableOperatorSessionVerifier` with an `OperatorSessionRevocationStore`.
- Tenant scoping, session signature/expiry/revocation checks, overview validation and audit acknowledgement remain in the existing policy service core.
- Synchronous policy ports execute on Tokio's blocking pool.
- Query strings and request bodies are rejected; other methods are not routed.
- JSON responses use no-store/no-cache, nosniff, no-referrer and a restrictive content security policy.
- Browser requests with `Sec-Fetch-Site` present are accepted only when its value is `same-origin`; duplicate or other values are rejected. No CORS allow-origin headers are emitted.

The cookie parser validates token shape only. It does not verify cryptography or issue cookies. The trusted host must issue the cookie over HTTPS with `Secure; HttpOnly; SameSite=Strict; Path=/`, no `Domain`, and the `__Host-` prefix.

## Required host components before deployment

The host composition root must provide and independently validate:

1. An OIDC/SAML or equivalent customer-selected identity adapter with issuer, audience, key-rotation, expiry and claim validation.
2. A durable operator-session revocation store used by `RevocableOperatorSessionVerifier`.
3. A tenant-scoped PostgreSQL repository using a least-privileged runtime role and transaction-local tenant context derived only from verified server-side identity.
4. A durable append-only audit sink and independent anti-rollback protection for critical records.
5. Customer-managed key provisioning and platform credential-manager integration.
6. HTTPS/TLS termination, secure cookie issuance and a configured Origin allowlist (the router rejects non-same-origin `Sec-Fetch-Site` values when present), request timeouts, concurrency/rate limits and operational health/readiness handling.
7. Backup/restore, key rotation/revocation, incident response and customer-lab validation.

None of these host components is created by this crate. There is no `main.rs`, listener, production database adapter, OIDC implementation, remote worker execution or OS workload isolation. Do not expose the router publicly or describe Enterprise as a deployed fleet manager.

## Local validation

From the repository root:

```sh
cargo fmt --manifest-path apps/control-plane/Cargo.toml --all -- --check
cargo test --manifest-path apps/control-plane/Cargo.toml --locked
cargo clippy --manifest-path apps/control-plane/Cargo.toml --all-targets --locked -- -D warnings
cargo audit --file apps/control-plane/Cargo.lock
```

The workspace is intentionally separate from the policy-library workspace so the HTTP runtime dependencies and lockfile do not contaminate the transport-independent policy crate.
