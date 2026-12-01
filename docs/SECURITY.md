# Security Policy

## Status

UJANI Enterprise AI is pre-alpha. Do not deploy it to production infrastructure or employee endpoints. The repository contains policy, persistence, cryptographic and transport-independent service foundations; it is not yet a deployed enforcement system or production fleet manager.

A policy decision in application code is not a substitute for OS-enforced security. Do not describe the platform as secure or compliant until the required controls are implemented and independently assessed.

## Reporting

Please do not publish exploitable details in a public issue. Use GitHub private vulnerability reporting if enabled, or a verified private maintainer contact.

Include the affected commit, environment, impact, safe reproduction steps and suggested mitigation.

## Required controls before production

- Explicit device enrolment, strong identity, key rotation and revocation.
- Authenticated transport and server-verified tenant/role identity.
- Tenant isolation enforced by the trusted service and database, with adversarial cross-tenant tests.
- Protected key provisioning, rotation, recovery and revocation.
- Durable append-only audit storage and independent anti-rollback protection for critical state.
- OS-enforced workload isolation and least privilege.
- Strict network egress, filesystem and resource limits.
- No silent employee-device participation; separate administrator and individual owner consent.
- Signed agent updates, dependency provenance and rollback.
- Incident response, backup/restore drills and independent security review.

## Current implementation foundations and their limits

### Policy, telemetry and lease admission

The policy crate contains a file-backed reservation ledger with OS advisory locking and crash-recovery snapshots, token-bound lease renewal/release, persistent replay/challenge controls, signed worker telemetry and administrator scheduling evidence. The verified admission context re-checks device, workload, manifest, freshness and dispatch-challenge bindings. Telemetry signatures authenticate the enrolled key's assertion; they do not prove the physical truth of CPU, memory, thermal or isolation measurements.

These are library-level controls. The file-backed ledger is single-host storage, not a replicated database or distributed transaction service. Signing-key and inventory inputs must be supplied by a trusted enrollment authority. A signed policy decision does not itself create an OS sandbox or authorize receiver-side execution.

### Encrypted snapshots and key custody

The provider-backed persistence path supports a versioned encrypted snapshot envelope around the existing HMAC-authenticated payload. The OS keyring integrity provider uses AES-256-GCM for authenticated encryption, separates MAC and AEAD key material, uses fallible OS randomness for nonces, and stores key material through the platform credential manager:

- Windows Credential Manager.
- macOS Keychain.
- Linux Secret Service.

The adapter has no plaintext-file or environment-variable fallback. Missing or unavailable credential services fail closed. Its credential-manager calls are synchronous; an asynchronous host must run them on a dedicated blocking pool rather than an async worker.

This is OS-protected key custody, not a claim of hardware non-exportability, TPM/HSM protection, a cloud KMS, or independent anti-rollback protection. The adapter exists in the repository but is not yet wired into a deployed authenticated service or production host. No production deployment should therefore be described as having completed key provisioning or encrypted-at-rest integration.

The legacy host-injected-key persistence path remains HMAC-only and is not suitable for production storage of sensitive records. Legacy snapshot migration must be explicit and audited; plaintext or legacy snapshots must not be silently accepted through the provider-backed encrypted opening path. The in-repository test provider is deliberately test-only and is not production cryptography.

Encryption and HMAC do not prevent restoration of an older valid snapshot. Critical trust and lease state still requires a separately protected monotonic anchor or equivalent customer-controlled append-only protection, together with tested recovery procedures.

### Operator service core and database foundations

The policy crate contains a transport-independent authenticated operator service core. It validates short-lived tenant-bound operator sessions, derives tenant scope from the authenticated session, validates overview data, and requires an audit-sink acknowledgement before returning an overview. A read-only HTTP route contract and PostgreSQL migration foundations also exist.

These foundations are not a live HTTP control plane. The repository does not yet provide a deployed Axum listener, production OIDC/SAML identity adapter, durable tenant-isolated service repository, durable production audit backend, or live database adapter for every policy operation. PostgreSQL row-level security using a caller-settable tenant context is not an authentication mechanism: only the trusted service may own runtime database credentials and set transaction-local tenant context after server-side identity verification. Runtime roles must remain least-privileged and must not own tables or bypass row-level security.

## Explicitly unavailable production protections

The following must not be implied by the existence of policy contracts, unit tests, migrations or documentation:

- Hardware measurement attestation or proof that worker-reported sensor values are physically true.
- A production identity provider integration or authenticated network listener.
- Production database-backed tenant repositories and durable audit service.
- Independent anti-rollback anchoring and tested backup/restore recovery.
- Production OS sandboxing, remote worker execution or endpoint-agent enforcement.
- A complete cross-platform deployment, key lifecycle and incident-response process.

## Security validation expectations

Before production use, validate at minimum:

- Tampering of encrypted snapshot ciphertext, nonce, tag, header, purpose, key identifier and associated data.
- Key rotation, old-key retention, revocation, missing-key and unavailable-provider fail-closed behaviour.
- Explicit legacy migration, backup restore and monotonic-anchor rollback handling.
- PostgreSQL runtime-role least privilege, cross-tenant read/write denial, caller-settable tenant-context attacks and connection-pool reuse across tenants.
- HTTP authentication, session expiry/revocation, CSRF, Origin, cookie, HTTPS, request-size and timeout boundaries.
- Audit failure, replay, concurrency, crash recovery and restart behaviour.
- Windows, macOS and Linux keyring operation under the intended service account.
- OS-enforced isolation and receiver-side authorization before any workload execution is enabled.
- Independent security review and controlled customer-lab validation.

Passing unit or CI tests is not a substitute for deployment validation or independent assessment.
