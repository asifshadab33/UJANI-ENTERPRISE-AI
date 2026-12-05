# Enterprise Operator Control Plane — service contract and production gates

## Scope implemented in the current preview

The policy crate now contains `operator_control_plane`, a transport-independent application service core that:

- validates and authenticates HMAC-SHA256 signed, short-lived operator sessions;
- binds every session to a tenant, subject and role;
- caps session lifetime at 15 minutes and rejects future-issued, expired, malformed and tampered tokens;
- calls a repository with the authenticated tenant identifier (never a tenant supplied by the browser);
- rejects a repository response whose tenant does not match the authenticated session;
- validates overview schema, freshness, record limits, unique device IDs and non-contradictory fleet counts;
- requires an append-only audit sink to acknowledge each successful or denied overview read before returning a response (fail closed when audit is unavailable);
- exposes an authenticated, tenant-scoped, read-only model-to-task match service method that uses the existing evidence-qualified inventory matcher and only considers an installed model on the selected device. Matching is advisory and does not allocate or dispatch work.

The console reads the versioned `GET /api/v1/operator/overview` response and exposes an explicitly selected, read-only `POST /api/v1/operator/model-task-match` check for models present in the current authenticated installed-model inventory. The UI submits only the selected device/model reference and bounded task requirements; the server-side policy service remains the sole authority. The client validates response schema, device/model binding, snapshot freshness, evidence confidence and reason codes, and never treats reported, estimated or unknown evidence as compatible. The task-match operation does not select a model, install or start a runtime, reserve capacity, create leases, admit work or dispatch execution. The route remains absent from the default HTTP router and must be explicitly injected by a trusted host. The repository still does **not** contain a production OIDC/SAML adapter, production database-backed overview repository, durable production audit sink, protected production key/consent providers or a deployed endpoint. The application is therefore not production-ready.

Model matching reads the authenticated tenant overview and permits only a selected device whose current view is enrolled, schedulable and freshly seen; the repository must derive schedulability only while administrator approval and current owner consent are both valid. Revoked, paused, disabled, offline, future-dated or stale devices are unavailable even if an old inventory row remains. The service validates the selected device inventory and calls `match_model_to_task`. Unknown or stale evidence stays unknown; estimated memory fit is not promoted to verified compatibility. The result is informational only and cannot admit workloads, reserve resources, install models or dispatch work.

## Identity and session boundary

The hosting identity adapter must verify the identity provider's signature, issuer, audience, nonce/state, tenant membership, account status, MFA/conditional-access policy and role mapping before calling `mint_after_identity_verification`. Never expose that method as a browser-callable route or accept tenant/role claims directly from a request.

The resulting token is opaque to the browser application but signed, not encrypted. It contains only subject ID, tenant ID, role, issue/expiry timestamps and a random nonce. Use a cryptographically secure random source for the nonce and a per-deployment signing key from a KMS/HSM/OS secret provider. Key material must not be stored beside application data. The current implementation has one active signing key; rotating it invalidates outstanding sessions. The policy core now exposes a fail-closed per-session revocation verifier contract. Migration `0005_operator_session_revocations.sql` supplies the tenant-scoped PostgreSQL tombstone schema; the hosting adapter must check it on every authenticated request and insert revocations in the same tenant context. The current policy wrapper maps user-initiated revocation to the database's default `logout` reason; actor-aware administrative/security-incident reasons require a future host API extension. The database migration and policy interface are foundations, not a completed SQL repository or HTTP logout route. Grant the runtime database role SELECT and INSERT only; keep UPDATE/DELETE and expired-row cleanup under a separately privileged maintenance identity.

The HTTP adapter must set the token only in a cookie with `Secure; HttpOnly; SameSite=Strict; Path=/` and a `__Host-` prefix, never in local storage, query parameters or JavaScript-readable storage. Enforce HTTPS, HSTS, CSRF protections on every future state-changing route, strict response headers, origin checks and request/body limits. The overview route is GET-only and read-only. The policy crate now exposes `operator_cookie::extract_operator_session_cookie` for bounded extraction of exactly one `__Host-ujani_operator_session` value; duplicate, malformed, oversized or control-character-bearing cookie headers are rejected. This helper checks token shape only: the host must still verify the MAC/signing key, expiry, durable revocation and tenant/role claims through the existing session verifier. It does not issue cookies, implement login or replace the OIDC adapter.

## Repository and tenant isolation

Implement `OperatorOverviewRepository` against a durable database or service with tenant filtering in the query itself. Do not fetch all tenants and filter in the browser. The authenticated tenant must be part of every device, workload, approval, telemetry and lease query. Return only the minimum operational data needed by an operator; never expose prompts, model inputs, file paths, employee activity, secrets, raw device logs or provider credentials.

The service validates that the returned tenant matches the session. This is a second boundary, not a substitute for database row-level security and server-side authorization.

The inventory must keep separate counts for:
- registered devices;
- trusted devices with both individual owner consent and administrator approval;
- online devices with fresh authenticated telemetry;
- devices that pass policy and resource admission now.

A registered device is not automatically trusted, online or schedulable. Sleeping/offline/stale devices must not be counted as schedulable. Remaining RAM and CPU must already account for OS reserve and active leases exactly once. Fleet-wide RAM must never be represented as one pooled memory allocation for a single model.

## Database tenant-context trust boundary

PostgreSQL row-level security that compares a row's tenant ID with a custom setting such as `current_setting('ujani.tenant_id', true)` is a tenant-selection mechanism, **not an authentication credential**. A database client that can execute arbitrary SQL in a session may be able to set that custom setting itself. Do not treat RLS based only on a caller-settable custom GUC as proof of tenant identity.

The production hosting adapter must therefore enforce all of the following before any tenant-scoped query or consent/lease mutation:

- End users, browsers, desktop clients and enrolled devices receive no PostgreSQL credentials and no direct database network path. Only the trusted service owns the runtime database credential.
- Derive tenant identity from a verified server-side OIDC/session or device-authentication result; never from request headers, JSON fields, URL parameters or a browser-selected tenant.
- Set tenant context transaction-locally inside the service-owned transaction, then execute the tenant-scoped query and clear/reset pooled connection state before reuse. Never allow a caller to supply raw SQL or connection/session setup.
- Keep migration/owner/superuser credentials separate from the runtime service role. The runtime role must have only the minimum required privileges and must not be a table owner, superuser or RLS-bypass role.
- Add adversarial PostgreSQL tests that connect using the runtime role, attempt to set another tenant's custom GUC, invoke every granted SECURITY DEFINER routine, and read/write cross-tenant rows. Separately add deployment/configuration checks for secret-manager ACLs and network policy proving that only the service identity can obtain the runtime credential and reach PostgreSQL. SQL-level RLS tests alone cannot prove that deployment boundary.
- Test connection-pool reuse across alternating tenants, transaction rollback, cancellation and connection errors to prove tenant context cannot leak between requests.

Until the authenticated service and these adversarial tests exist, consent writes, lease authority changes and remote execution remain disabled. This document records the required boundary; it does not claim that a production adapter or direct-database isolation has been implemented.

## Audit and operational controls

Implement `OperatorAuditSink` using an append-only, durable, tamper-evident audit store. Each event should include authenticated tenant, subject, role, time and outcome. Do not include prompt content, tokens, secret values or raw telemetry. The current service fails closed if the audit sink cannot acknowledge the event.

Before production, add:
1. OIDC/SAML integration and administrator-managed tenant/role provisioning.
2. A durable, transactionally consistent multi-tenant inventory/telemetry/workload/approval repository.
3. An external monotonic anchor or equivalent rollback protection for critical trust and lease state; local HMAC files alone do not provide rollback resistance.
4. Production protected-provider loading, rotation authorization and revocation distribution. A versioned operator-session key ring with explicit key IDs and bounded overlap is now implemented in the policy core.
5. Key rotation, revocation and recovery procedures for device keys and storage integrity keys.
6. Rate limits, request-size/time limits, structured security logging, metrics, health/readiness endpoints and backup/restore drills.
7. Browser integration tests for unauthenticated, expired, revoked, cross-tenant, stale-snapshot and audit-unavailable cases.
8. Independent security review and controlled lab validation.

## Explicitly out of scope for this milestone

No remote command execution, workload dispatch, endpoint containment, firewall writes, employee monitoring or automatic cloud fallback is enabled. Approval screens must remain read-only until durable approval workflows, role separation, CSRF protection and audit transactions are implemented and reviewed.

## Local validation

The policy crate's unit tests exercise token integrity/expiry, tenant-boundary rejection, overview consistency and fail-closed audit behavior. Hosted CI additionally runs the workspace tests on Linux, Windows and macOS. These tests do not prove a production identity-provider integration, durable repository, live HTTP service, browser deployment or real device connectivity.

## Customer-hosted deployment foundation

The recommended customer-owned topology, initial PostgreSQL tenant/RLS migration, audit-event schema and implementation gates are documented in [Customer-hosted Control Plane Deployment](CUSTOMER-HOSTED-CONTROL-PLANE-DEPLOYMENT.md). The migration is a schema foundation, not a live database adapter; the operator console remains unavailable until a real authenticated service is deployed.


## Model inventory v2 projection boundary

The authenticated model-inventory v2 preflight and persistence path validates the shared descriptor, owner consent, organisation authorisation, device reference, freshness and privacy flags. The current operator overview and task matcher still consume the bounded v1 `OperatorModelInventoryView` projection. They do not yet preserve v2 per-capability evidence, tool/vision/embedding evidence, platform/accelerator compatibility or all resource estimates. Until a production repository adapter and versioned operator-view projection expose those fields, task matching must use only the v1 facts present in the overview and must not infer v2-only capabilities or placement compatibility. A v2 operator projection and its schema/console tests remain required before v2 metadata can drive placement decisions.


## First customer-hosted HTTP adapter slice

The separate `apps/control-plane` workspace contains a read-only Axum router library for `GET /api/v1/operator/overview`. It reuses the versioned operator HTTP route contract, extracts exactly one `__Host-ujani_operator_session` cookie using the bounded policy-crate parser, and delegates signature, expiry, durable revocation, tenant scoping, response validation and audit acknowledgement to the existing `OperatorControlPlane` service core. The adapter only implements the service bridge for a `RevocableOperatorSessionVerifier` wrapper backed by an `OperatorSessionRevocationStore`.

The overview route rejects query strings and request bodies, accepts no tenant identifier from the request, runs synchronous policy/repository calls on Tokio's blocking pool, and applies no-store, no-cache, nosniff, no-referrer and restrictive JSON response headers. It has no CORS allowlist and does not issue cookies.

### Optional bounded device telemetry ingress port

The router can additionally register `POST /api/v1/devices/{device_id}/telemetry` when the host explicitly supplies a `DeviceTelemetryIngestService` through `router_with_device_telemetry`. The default `router` remains overview-only. The transport adapter rejects query strings and cross-site browser requests, requires JSON, caps the body at the existing 1 MiB route limit, bounds body reads to two seconds and applies a five-second deadline to the injected asynchronous service. It forwards the exact raw body and only the `x-ujani-device-*` header namespace; that namespace is an opaque hand-off, not a newly standardised device-agent wire format.

The injected service—not the HTTP router—must parse an explicit header allowlist, verify the enrolled-device signature with `authenticate_device_telemetry_request`, pass the exact raw bytes, and execute `accept_authenticated_device_telemetry_v3` inside one tenant-scoped transaction. The database function rechecks current key generation, organisation approval, active owner binding and current owner opt-in, replay identity, monotonic generation/sequence, sample freshness and reservation watermark. The service may return success only after the telemetry sample and minimal audit event commit together. Its future must be cancellation-safe so timeout drops pending I/O and rolls back an uncommitted transaction. The endpoint returns `204 No Content` only after that service reports commit.

The route does not itself authenticate devices, validate the telemetry body schema, persist samples, create reservations/leases, or enable workload execution. The tests use a mock service to verify transport bounds and denial-before-dispatch; they are not cryptographic or database integration tests. No production telemetry-service implementation or device-agent HTTP serialization is included.

**This remains an HTTP router library, not a live or deployable control-plane service.** It has no listener or executable composition root, production OIDC/SAML adapter, production PostgreSQL repository, durable audit backend, TLS termination, key-provisioning service, rate limiter or deployment configuration. The router rejects browser requests whose `Sec-Fetch-Site` is present and not `same-origin`; the host must still enforce the expected Origin, HTTPS/TLS, and use customer-managed credentials before exposing the router. Do not mark Enterprise integration-verified or release-ready on the strength of this route adapter or its unit tests alone.


### Optional read-only model task-match route

The customer-hosted Axum adapter also offers an opt-in `POST /api/v1/operator/model-task-match` handler. `router_with_model_task_match` (or the combined telemetry + matcher builder) must receive an explicitly trusted service implementation; the default router does not register the route. The handler enforces strict JSON decoding, an 8 KiB request/response ceiling, a two-second body-read timeout, same-origin browser checks, bounded concurrency and session-cookie extraction. The service must derive tenant and role from the verified, revocable session, read only that tenant's fresh inventory and durably audit the result. The console sends no tenant or role claim and performs no local compatibility heuristic. This handler is an adapter seam; it is not a deployed identity, inventory, audit or key provider.
