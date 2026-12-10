# Customer-hosted Enterprise control-plane deployment

Status: implementation blueprint plus initial database migration. This is not yet a deployable service. The repository intentionally does not ship a UJANI-operated central server.

## Deployment ownership

Each customer deploys and operates the control plane inside its own approved environment. The customer owns DNS, TLS certificates, identity provider, database, backups, key custody, retention, operator accounts and incident response. UJANI source code provides the service and protocol implementation; it does not receive customer fleet data by default.

Recommended initial topology:
- Rust HTTP service using Axum/Tokio, bound only to the customer-approved private interface or reverse proxy.
- Customer OIDC provider (for example, Keycloak or Microsoft Entra ID) for login, MFA and group/role mapping. No local password database.
- PostgreSQL as the authoritative tenant-scoped repository.
- Customer-selected protected key provider (TPM-backed service, HSM, KMS or OS/enterprise secret manager) for operator-session, device-admin and storage-integrity keys.
- Separately protected monotonic checkpoint/anchor for critical trust and lease state.
- Static read-only operator console served same-origin by the service or customer reverse proxy.

Do not make PostgreSQL, key-provider or management endpoints public. Do not expose a generic command runner. No remote workload dispatch, endpoint containment or firewall writes are enabled by this blueprint.

## Identity and sessions

The identity adapter must validate OIDC issuer, audience, signature, state/nonce, expiry, account status, tenant membership, MFA/conditional access and customer-managed role mapping before constructing trusted identity claims. The browser never chooses a tenant or role.

The service core supports:
- Short-lived, signed sessions (maximum 15 minutes).
- A versioned key-ring token format with an explicit key ID.
- One active signing key plus up to three configured previous keys during a controlled overlap.
- Immediate rejection of tokens signed by a key removed from the configured ring.
- A provider interface that supports customer HSM/KMS/OS-backed MAC signing and verification without exporting key material into the service process; the current software key ring is the tested reference implementation.

The key ring is only a verifier/signer primitive. Production key retrieval, rotation authorization, revocation distribution, secure cookie transport, CSRF, HTTPS and OIDC integration remain responsibilities of the not-yet-built hosting adapter. Do not place keys in environment dumps, logs, browser storage or writable application-data directories.

## Database migration foundation

The PostgreSQL schema starts with migrations/0001_customer_hosted_control_plane.sql, followed by `0002_task_contract_replay_storage.sql` for tenant-scoped task nonce claims and separate monotonic task-status/execution-receipt sequence streams, `0003_monotonic_device_telemetry.sql` for privacy-minimised device capacity/participation samples and monotonic telemetry checkpoints, `0004_audit_event_hash_chain.sql` for a transactionally serialized tenant audit chain, and `0005_operator_session_revocations.sql` for tenant-scoped, insert-only session revocation tombstones. Migration `0021_operator_subject_identity_lookup.sql` adds a partial covering index for the pre-tenant lookup by immutable IdP issuer+subject; it intentionally permits a subject to appear in multiple tenants, so the membership repository must detect more than one active row and fail closed instead of selecting an arbitrary tenant. Its PostgreSQL regression verifies that ambiguity is visible to the resolver and disabled memberships are excluded. Migration `0005` stores only the session nonce and minimal revocation metadata and applies RLS. The deployment must grant the runtime role only SELECT and INSERT on this table; UPDATE/DELETE and expired-row cleanup belong to a separately privileged maintenance role. Migration `0004_audit_event_hash_chain.sql` adds a per-tenant serialized BEFORE INSERT trigger that derives `sequence_id` from that tenant's last committed tip (`COALESCE(previous_sequence, 0) + 1`), links the previous digest and computes the event SHA-256 digest inside the database transaction. It uses the transaction-local tenant context and rejects a tenant mismatch. A stale `REPEATABLE READ`/`SERIALIZABLE` snapshot cannot silently fork the chain: the composite `(tenant_id, sequence_id)` primary key makes the stale append fail closed, and the caller must retry in a fresh transaction. The database CI test verifies sequential linkage, distinct digests, cross-tenant denial, the existing UPDATE/DELETE prohibition, an observed advisory-lock wait, stale-snapshot conflict and successful retry. The telemetry admission function is `SECURITY INVOKER`, tenant-scoped and transactionally updates device sequence state plus the sample row; the caller must verify the signed device request and set tenant context from authenticated identity. It is not a signature verifier, device agent, HTTP endpoint or live scheduler. These migrations establish database primitives only; they do not constitute a deployable service.

Tenant-owned tables enforce row-level security using the transaction-local setting ujani.tenant_id. Every request must:
1. Authenticate the operator/device before opening the business transaction.
2. Begin a database transaction.
3. Set ujani.tenant_id with SET LOCAL from the authenticated principal, never from request JSON.
4. Perform all tenant reads/writes through that transaction.
5. Commit audit event and state mutation together.
6. Roll back on any failure.

The application database role must not own the schema/tables, must not have BYPASSRLS, and must not be superuser. Migration credentials are separate from runtime credentials. The audit append path is enforced by migration 0004: inserts are serialized per tenant, sequence IDs are derived from each tenant's latest committed sequence, previous digests are linked and event digests are computed in the same transaction. A stale snapshot that attempts to reuse a tenant sequence fails on the composite primary key rather than creating a fork; callers must retry with a fresh transaction. The trigger prevents invalid tenant context and the existing append-only trigger prevents UPDATE/DELETE. This detects ordinary row mutation and chain discontinuity, but it is not cryptographic tamper evidence against a database administrator or a rollback anchor; export signed checkpoints to the external monotonic anchor.

**RLS threat boundary:** the transaction-local custom setting is writable by SQL executed under the same database role; it is not authentication. Migration 0020 therefore requires `ujani_runtime` to be `NOLOGIN` and permits only the dedicated `ujani_service` login role to assume it. Service credentials must remain exclusively in the customer-hosted server and must never be issued to browsers, enrolled devices or end users. The service must `SET LOCAL ROLE ujani_runtime` inside each transaction, derive tenant context from verified OIDC/device identity, set the transaction-local tenant context itself, use parameterized queries and expose no user-controlled SQL path. This prevents direct login through the runtime role, but it does not make a compromised service credential safe: the trusted host remains responsible for authenticating the principal and never trusting caller-supplied tenant IDs. The PostgreSQL CI test validates policy behavior for correctly set context; it is not a SQL-injection or compromised-role test.

The migrations are foundations only: they do not yet provide SQLx repository code, transaction wrappers, connection-pool tenant context, an authenticated device agent/service adapter or a production audit writer. CI applies the migrations to a disposable PostgreSQL 16 service and tests cross-tenant read/write isolation, tenant-registry privilege restrictions, replay/sequence invariants, monotonic telemetry admission, rollback, concurrent telemetry serialization and the database-enforced audit hash chain. These tests validate database boundaries, not a production Rust repository or deployable service.

## Transactional lease lifecycle foundation (migration 0015)

Migration `0015_transactional_lease_lifecycle.sql` adds tenant-scoped PostgreSQL functions for device-authenticated lease renewal and release plus bounded per-device expiry reconciliation. Renewal rechecks the current enrolled key generation, current owner-consent generation and active owner binding, approved workload, and unexpired approval; its replay claim, expiry extension and audit receipt commit together. Renewal does not advance the reservation watermark because the CPU/RAM reservation is unchanged. Release is allowed to relinquish an owned reservation without requiring current owner opt-in; it advances the device reservation revision and writes its replay claim, state change and audit receipt atomically. Expiry accepts no caller clock or state, processes at most 100 due leases per device call, serializes on the tenant audit lock and device row, advances the reservation revision once per expired lease, and writes one audit receipt per transition. Repeated expiry calls are idempotent.

These functions are database primitives, not HTTP endpoints. Before migration 0015, provision a non-login runtime role and a separate service login role (set the service credential through the customer's secret manager):

```sql
CREATE ROLE ujani_runtime NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE ujani_service LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
GRANT ujani_runtime TO ujani_service;
```

Only the authenticated customer-hosted service may hold `ujani_service` credentials. Migration 0020 enforces that `ujani_runtime` cannot log in, `ujani_service` is its only member, the service role cannot inherit runtime privileges, and direct grants to the service role are removed. For each database transaction, the host must `SET LOCAL ROLE ujani_runtime`, authenticate the exact signed device request, derive tenant/device identity from the verified principal, set transaction-local tenant context and pass only verified claims. Transaction end resets the role and tenant context before pool reuse. The CI regression verifies direct runtime login is disabled and an untrusted role cannot invoke consent routines or read consent tables even after setting a caller-writable tenant GUC. The migration does not provide the missing HTTP/identity-provider host, a production SQLx repository, protected key adapters or external rollback anchor; it does not enable dispatch or execution.

## Ordered implementation gates

1. OIDC adapter and role mapping; no browser-supplied tenant or role.
2. PostgreSQL repository using per-transaction tenant context and RLS, with integration tests for cross-tenant reads/writes.
3. Atomic idempotency/replay + device trust + lease + audit transaction; no split commit across independent stores.
4. Durable hash-chained audit writer and signed external checkpoints.
5. Protected key-provider interface and rotation/revocation workflows; wire the policy verifier to the PostgreSQL revocation repository in one tenant-scoped transaction.
6. Axum HTTPS adapter with bounded bodies/timeouts, rate limits, secure cookies, CSRF/origin checks, security headers and health/readiness.
7. Read-only console integration against the real service; no fabricated/demo fleet state.
8. Independent security review and controlled lab tests.

Remote dispatch remains disabled until all trust, isolation, lease, audit, consent and independent-review gates are complete.


## Pending consent checkpoint coordinator

The customer-hosted adapter now contains a coordinator that accepts a verified operator-session token (production must inject the revocable session verifier) and enforces the ordering between local pending consent evidence and the independently administered monotonic anchor:

1. The injected revocation-aware session verifier authenticates the operator token; only an unexpired administrator session can load the tenant's pending checkpoint from the durable local store.
2. The coordinator validates tenant binding and predecessor sequence/digest.
3. The external anchor performs atomic compare-and-append using the checkpoint idempotency key.
4. The receipt must exactly bind tenant, sequence and chain digest and pass the configured cryptographic receipt verifier.
5. Only then may the local store mark that exact pending checkpoint anchored in a tenant-scoped committing transaction that rechecks session nonce revocation and expiry against the database clock, compares the exact pending checkpoint tuple, and persists the verified receipt atomically.

If the anchor is unavailable, the receipt is invalid, or the local commit is ambiguous/fails, local consent authority remains pending. A retry must use the same checkpoint and idempotency key. This coordinator deliberately does not implement the external provider, its signing trust store, PostgreSQL pending-checkpoint repository or snapshot-restore drill; those remain customer-hosted integration and operational evidence gates.

## Authenticated telemetry v3 (migration 0016)

Migration `0016_authenticated_device_telemetry_v3.sql` adds the host-facing, tenant-scoped PostgreSQL admission primitive `ujani_control.accept_authenticated_device_telemetry_v3`. The telemetry body is schema version 2 and includes `reservation_revision` in the exact bytes authenticated by the enrolled device signature. The policy parser rejects v1 payloads and validates that generation, sequence, reservation revision and timestamp values fit the database/I-JSON bounds.

The host must call `authenticate_device_telemetry_request` with the raw origin-form `/api/v1/devices/{device_id}/telemetry` path, signed request and exact raw body. It then maps only the returned authenticated principal and parsed sample into the SQL function, sets transaction-local tenant context from the authenticated tenant, and uses the authenticated request ID plus exact-body digest. The SQL function rechecks active key ID/generation, enrolled trust, administrator approval, active owner binding, enabled owner and current owner-consent grant under the audit-lock/device-row lock order. It rejects replay, stale/future or regressed samples and reservation watermarks outside the server revision, then writes replay, sample, device watermark and a digest-only audit receipt atomically.

The runtime role receives only EXECUTE on the new function in addition to the narrow table/column privileges established by migration 0015. The function is `SECURITY INVOKER`, requires no replay-row DELETE privilege, does not verify signatures itself, and never dispatches work. The host must not trust caller-supplied tenant/device/key identity or infer the signed reservation watermark from a database read.

This is a database admission milestone only. A deployable Axum/Tokio listener, OIDC/RBAC identity adapter, SQLx repository/transaction wrapper, production protected-key adapters and external monotonic-anchor integration remain unfinished. Do not enable worker dispatch.


## Verified identity to tenant session bridge

The customer-hosted adapter now provides a strict composition seam in `apps/control-plane/src/authenticated_principal.rs`:

- The injected identity verifier validates the assertion's signature/issuer/audience, expiry, account state and required MFA/conditional-access result.
- The verified immutable IdP issuer+subject is resolved against `ujani_control.operator_subjects` through an injected `OperatorMembershipRepository`. Tenant and role are taken from the active directory membership record; the IdP tenant/role claims and all browser-supplied values are not authority.
- `OsSessionNonceSource` uses the operating-system CSPRNG through the locked `getrandom` dependency; custom `SessionNonceSource` implementations must provide equivalent OS-backed cryptographic randomness. A zero nonce, missing/ambiguous membership, inactive account, stale assertion or directory outage fails closed.
- The resulting short-lived session is signed through `OperatorSessionProviderVerifier`. `ProtectedSessionMacProvider` bridges the existing purpose-separated `IntegrityKeyProvider::OperatorSession` namespace to that signer without exposing key bytes.

This closes the identity/session composition gap at the provider boundary, but it is **not** an OIDC/JWKS implementation or a PostgreSQL membership repository. A production host must implement the verifier and membership query against the customer's IdP and authoritative directory, configure the protected key provider (prefer customer KMS/HSM where available), and test issuer/audience/JWKS rotation, multi-tenant membership ambiguity, disabled users, MFA policy, revocation and session key rotation. The OS keyring adapter is not a claim of hardware non-exportability or external rollback protection.


**Important RLS boundary:** migration 0021 is an index plus regression fixture only. It does not bypass forced RLS or make a pre-tenant global query available to the general runtime role. The test reads the cross-tenant directory as the migration/test owner. Production still needs a separately reviewed, least-privileged identity lookup adapter and role/tenant mapping that cannot expose membership data to browser requests. Do not infer a working PostgreSQL membership repository from the index or SQL fixture.


### Identity key mapping

The identity bridge distinguishes the verified external IdP subject from the tenant-local UJANI operator key. `operator_subjects.idp_issuer + idp_subject` is the lookup key; `operator_subjects.tenant_id + subject_id` identifies the internal tenant membership and is the value placed in the short-lived operator session and audit actor reference. The membership adapter must return both values and verify exact IdP-subject equality. Tenant-local identifiers follow the database's 128-byte bound; the opaque IdP subject is separately bounded to 512 bytes. IdP tenant/role claims are not authorization authority.


## Customer-selected OIDC and pre-tenant membership resolution

The recommended customer identity profile is OIDC Authorization Code Flow with PKCE S256 using a confidential server-side client. Keycloak, Microsoft Entra ID and other conforming providers use the same provider-neutral contract. Do not use implicit/password grants or trust browser-supplied tenant/role claims. Pin the exact HTTPS issuer, client/audience and redirect URI; validate discovery issuer, ID-token signature/algorithm, issuer, audience/azp, nonce, state, expiry, issued-at and customer-required authentication assurance. Unknown JWKS keys permit one bounded refresh only; provider outage or continued unknown key fails closed.

Migration 0021 adds the exact issuer+subject lookup index. Migration 0024 adds the narrow pre-tenant resolver required before RLS tenant context exists. A dedicated NOLOGIN/non-inheriting/non-BYPASSRLS function-owner role owns one fixed SECURITY DEFINER function with a fixed search_path and only SELECT on operator_subjects. The trusted service login receives EXECUTE on that function, not direct cross-tenant SELECT. The function returns only not_found, unique or ambiguous; ambiguous identities never select an arbitrary tenant. The dedicated resolver function-owner role must have no memberships and no login credential.

See [OIDC login and authoritative membership](OIDC-LOGIN-AND-AUTHORITATIVE-MEMBERSHIP.md) for the full protocol sequence and remaining implementation gates.

**Important:** migration 0024 does not implement OIDC discovery/JWKS verification, authorization-code callback, PKCE/state/nonce storage, concrete PostgreSQL repository code, session cookie endpoints or a deployable listener. Those remain explicit P0 implementation tasks.

## Operator overview audit append boundary

Migration 0022 adds a bounded SECURITY INVOKER function for the policy crate's operator overview audit event. It binds the supplied tenant to the transaction-local tenant context, accepts only viewer/operator/administrator roles and the three policy outcomes, fixes the event type, accepts a stable event UUID from the trusted sink so an uncertain commit can be retried without a duplicate, and uses the existing database-computed append-only hash chain. The regression runs as `ujani_runtime` and checks chain continuity, idempotent retry, conflicting event IDs, invalid/cross-tenant input and update/delete rejection. This provides a safe SQL call target, but the Rust `OperatorAuditSink` still needs to be implemented by the customer-hosted database driver and must return success only after the enclosing transaction commits.

## Operational evidence manifest and pilot gate

The repository uses `scripts/customer_lab_readiness.py` and `tests/test_customer_lab_readiness.py` as the single customer-lab readiness authority. Each required control has a separate manifest record with an opaque artifact reference, SHA-256 digest, observation/expiry times, verifier identity and verification method.

The required controls include customer-controlled deployment, OIDC/JWKS and authoritative tenant membership, PostgreSQL tenant isolation and transaction rollback, durable audit and independent monotonic anchor, protected key custody and rotation, dual consent, authenticated telemetry and lease lifecycle, TLS/secrets, backup/restore, monitoring, incident response, cross-platform CI, independent review and customer sign-off. Additional explicit controls cover secure HTTP session/CSRF/origin/security headers, tenant-context cleanup before pooled connection reuse, consent-withdrawal lease revocation, operational rollback recovery, resource admission/owner opt-out, and device identity/revocation.

The validator rejects duplicate/unknown controls, malformed hashes, stale/future evidence, invalid verifier identity and incomplete evidence. Its operational readiness function requires an injected trusted artifact verifier and fails closed if the verifier is absent, rejects an artifact or errors. Structural validation does not authenticate evidence by itself; independent customer/reviewer verification remains mandatory. The empty example manifest cannot pass readiness.

Engineering CI and synthetic fixtures do not satisfy production OIDC, KMS/HSM, external anchor, customer deployment, backup/restore or customer sign-off. No production deployment, remote execution or Collective Defence enablement is implied.
