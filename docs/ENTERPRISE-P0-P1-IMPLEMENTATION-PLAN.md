# Enterprise P0/P1 implementation execution plan

- **Status:** Engineering plan and safety boundary; not a production implementation or approval to enable dispatch.
- **Date:** 2 December 2026
- **Scope:** UJANI Enterprise only. Public AI remains independently usable; shared contracts are unchanged.
- **Baseline:** `main` at `e3acca06123c2e4dbf0429d210859a8f917bd453`.
- **Related:** #353 authenticated tenant/service boundary; #356 external monotonic anchor; #391 operator authentication; #401 resource tenant resolution; #406 bounded HTTP ingress.

## 1. Non-duplication and architectural boundary

Preserve the existing separation:

- `crates/ujani-enterprise-policy` remains transport-, database-pool-, and identity-provider-independent.
- `apps/control-plane` is the existing Axum/Tokio HTTP adapter workspace. Extend it only after the independent security-review and provider-compatibility gates in ADR `0001-self-hosted-control-plane-host-proposal.md` are accepted.
- Reuse the existing operator session verifier/revocation contracts, authenticated principal, resource-tenant resolver, telemetry ingress port, device telemetry signature verification, v3 telemetry acceptance contract, PostgreSQL migrations, consent hash chain, and operator overview service. Do not add competing versions of these abstractions.
- Keep #353 and #356 separate issues but one ordered security dependency: #353 establishes caller identity and transaction ownership; #356 protects committed state against rollback. An anchor is not authentication.
- Do not change Public AI schemas, the shared contract manifest, device wire protocol, or workload manifest as part of this work. Coordinate any future shared-contract change with the integration workstream.

No end-user, browser, desktop or enrolled-device process receives PostgreSQL credentials. No worker dispatch, remote execution, model download, firewall mutation, containment or collective-defence action is enabled by this plan.

## 2. P0 — OIDC relying-party boundary (#353)

### Standards-based library evaluation

The existing host ADR calls for a maintained OIDC client, Authorization Code flow with PKCE S256, state and nonce. The current candidate for a focused evaluation is Rust crate `openidconnect` 4.1.0 (OIDC Core typed interfaces; published 31 October 2026; documented MSRV 1.88). Its documented security warning requires the HTTP client not to follow redirects automatically, to avoid SSRF through provider-controlled endpoints. The separate async crate `openid` 0.26.0 is another candidate but must be compared against the same conformance and security tests. Do not add both.

Before selecting or adding a dependency:
1. Compare current upstream maintenance, release history, advisories, license/NOTICE obligations, transitive dependency tree, MSRV against the repository toolchain, and async HTTP integration.
2. Pin an exact compatible version and update the relevant lockfile in one isolated PR. Do not upgrade unrelated cryptography or random-number dependencies in that PR.
3. Use a dedicated outbound HTTP client with redirect following disabled, HTTPS-only issuer and endpoint policy, DNS/IP egress controls against loopback/link-local/private metadata endpoints where applicable, bounded connect/read/total timeouts, response-size caps and JWKS cache bounds.
4. Configure a tenant/organisation allowlist of issuer, client ID, redirect URI and allowed algorithms. Never accept issuer, JWKS URL, audience, role, or tenant from a browser request.
5. Implement Authorization Code + PKCE S256; bind state, nonce and verifier to a short-lived server-side one-time transaction; consume it exactly once. Validate signature, issuer, audience, authorized party when applicable, expiry/not-before, nonce, code verifier, account status, tenant membership and customer-required MFA/conditional-access evidence. Reject algorithm confusion and unsigned tokens.
6. Map verified provider subject and tenant membership to the existing operator principal and role policy. Do not infer tenant membership from email domain or user-supplied claims without an administrator-controlled mapping.

The crate version is a candidate, not an approved dependency. The customer must choose its IdP and membership/role source. Until that choice and independent review exist, use a disposable test IdP and synthetic users only; no production login route.

### Session and browser boundary

Reuse the existing short-lived revocable operator session and cookie parser. Never expose session minting to browser routes. Set a `__Host-` Secure, HttpOnly, Path=/ cookie without Domain; select SameSite only after testing the actual OIDC response mode and CSRF/Origin protections. Do not store credentials in localStorage, URL parameters or JavaScript-readable state. Enforce HTTPS, HSTS, strict Origin checks, CSRF tokens for state-changing routes, no state-changing GETs, request IDs, bounded bodies, rate limits and redacted structured errors.

## 3. P0 — PostgreSQL transaction identity boundary (#353)

Use one service-owned transaction per tenant operation. The verified principal is constructed only after OIDC/device authentication; a caller-provided tenant, role, custom header, URL parameter, JSON field, or PostgreSQL custom GUC is never identity proof.

Required transaction sequence:

1. Authenticate and authorize the request before opening tenant data access. Resolve resource ownership from authoritative server-side state using the existing resolver where the route is resource-scoped.
2. Begin a transaction from the service-only pool. Runtime DB role is neither superuser nor table owner and has no `BYPASSRLS`; end users/devices cannot connect to PostgreSQL.
3. Set tenant and least-privilege role context transaction-locally (for example, parameterized `set_config('ujani.tenant_id', $1, true)` and the approved role context) inside that transaction. Never use session-scoped `SET`, interpolate SQL, or allow callers to set arbitrary context.
4. Execute every tenant-scoped read/write, replay claim, capacity/reservation mutation and audit insert through that same transaction handle. Avoid helper APIs that silently acquire a second pooled connection.
5. Commit only after all required writes and durable audit receipt succeed. On any error, timeout, cancellation, panic or dropped request, rollback; if rollback/connection state is uncertain, discard the connection rather than return it to the pool.
6. Do not report success before commit acknowledgement. Resolve ambiguous commit outcomes through idempotency keys and read-after-reconnect reconciliation, never blind duplicate writes.

The GUC is defense-in-depth for RLS, not a credential. Database grants must prevent application users from connecting directly or invoking arbitrary SECURITY DEFINER routines. Review every SECURITY DEFINER function's owner, fixed safe search_path, argument validation and grants. Avoid granting execution to PUBLIC.

Required tests: forged tenant/role ignored; resource tenant mismatch; cross-tenant SELECT/INSERT/UPDATE denied; missing context denied; unauthorized role assumption denied; every granted SECURITY DEFINER routine tested; concurrent alternating tenants on pooled connections; commit/rollback/cancel/panic/connection-loss reset; duplicate idempotency; audit failure rollback; revoked identity/key denied. SQL tests cannot prove deployment secret ACLs or network isolation: validate those separately in customer deployment tests.

## 4. P0 — authenticated telemetry transaction (#353)

Reuse #406's bounded optional route and existing policy functions. Implement its injected service only in the approved host composition root. Parse an explicit allowlist of device headers; verify the enrolled-device signature against the exact raw body; resolve device-to-tenant from trusted enrollment state; and run current key generation, organisation approval, owner opt-in, replay/generation/sequence, freshness and watermark checks inside the same tenant transaction that persists the sample and minimal audit receipt.

Reject duplicate, stale, future, out-of-order and revoked samples at the service/database boundary. Do not log raw body, prompts, model contents, file paths, secrets or unnecessary user activity. A telemetry HTTP 204 is permitted only after transaction commit. Timeouts must cancel provider I/O and roll back uncommitted DB work; do not detach a blocking commit task. The existing bounded ingress port and mock tests are not proof of this service.

## 5. P0 — reservation and lease transaction

Reuse existing migrations and policy contracts; do not create a parallel reservation ledger. The single transaction must:
- lock/update the authoritative capacity row using a consistent lock order;
- recheck trust, organisation approval AND individual owner consent, current generation, freshness, power/thermal/interactive-use policy, quotas and existing reservations;
- atomically reserve capacity and create the lease with unique idempotency identity and bounded expiry;
- append the required audit event before commit;
- make renew/release/expiry/reconciliation idempotent and safe under concurrent retries;
- never admit pending-anchor or revoked consent generations.

Test simultaneous admission at capacity, two competing renewals/releases, expiry/reconciliation races, rollback at every statement boundary, crash/restart, duplicate retries, stale generation, consent withdrawal during admission, and capacity accounting exactly once. No dispatch until isolation and result verification are independently proven.

## 6. P0 — external monotonic anchor (#356)

Implement the anchor adapter in the customer-hosted host, not in the policy crate and not as another table in the same PostgreSQL restore domain. The interface is asynchronous and deadline-aware, with explicit cancellation and typed outcomes: committed receipt, exact idempotent replay, compare conflict/fork, unavailable/timeout, invalid receipt and unknown outcome. Do not collapse an unknown outcome into success or retry with a new idempotency key.

The separately administered service must supply atomic compare-and-append and independently verifiable receipts. A KMS/HSM may protect signing keys but is not itself assumed to supply monotonic CAS. The receipt binds tenant, schema version, sequence, previous checkpoint version/digest, exact audit-chain head digest, idempotency key and trusted anchor commit time. Verify signatures against pinned/rotatable trust metadata and preserve historical verification across key rotation.

Use a durable outbox/state machine:
- DB transaction writes the audit event and a pending authority generation/outbox item. Pending is never authoritative.
- An idempotent worker submits the exact canonical checkpoint with compare-and-append.
- A second DB transaction marks only the matching generation/digest/receipt anchored.
- On crash after anchor append but before DB acknowledgement, query/verify the same idempotency key and complete only the exact pending record.
- On fork, stale predecessor, database-behind-anchor, digest mismatch, timeout/unknown outcome or unavailable provider, keep the authority pending and deny security-sensitive use. Read-only diagnostics may be labelled unverified.

Test duplicate retry, same sequence/different digest, lower sequence, stale predecessor, fork, anchor rollback, unavailable, bounded timeout/cancellation, crash before DB commit, after DB commit/before append, after append/before acknowledgement, during reconciliation, snapshot restore, tenant isolation, historical key rotation and operator recovery. Customer selects the provider, ownership, credentials, retention and recovery SLA. Until then, a fake provider is test-only and cannot make consent/leases production-authoritative.

## 7. P1 — operator console and model/runtime visibility

Keep the existing read-only overview API contract and Vite console. Build on the existing service core, not a second UI API. The first live integration is limited to authenticated read-only service data: trusted devices, separate counts for enrolled/trusted/online/schedulable, CPU/RAM/storage/GPU/NPU headroom, thermal/power/interactive state, reservation/lease summaries, approval/denial status, freshness, health/failure and audit receipt references.

For model/runtime inventory, preserve the shared v1/v2 contracts. Add a versioned operator projection only after a durable tenant repository exists. Show installed runtime/model identifiers, versions, capabilities, hardware fit and evidence freshness; distinguish verified, stale, unknown and unsupported. Do not expose prompts, model contents, personal files, paths, employee activity or raw logs. Administrators can configure permitted model families and workload policy; the device owner retains local model choice within those policies. No model downloads or dispatch.

Every screen must label demo/simulated data as such. Do not render empty/unknown data as zero or verified. Every action shown as available must be backed by a service route, authorization, durable audit and tested state transition; otherwise present it as read-only or disabled.

## 8. P1 — ledger operations and observability

Implement encryption/keyed integrity using the existing provider boundary and customer deployment-appropriate custody (OS-protected local provider where suitable; optional KMS/HSM). Do not create a home-grown trust root. Add versioned schema migrations, explicit retention and compaction that preserve anchored history, encrypted backup/restore, crash/power-loss recovery and key-rotation rehearsal. Use structured metrics and traces with tenant-safe pseudonymous identifiers; never emit raw telemetry, prompts, secrets, session tokens or device payloads.

## 9. Gate and release discipline

- ADR 0001's independent security-review/provider-compatibility gate remains mandatory before production host implementation. A checklist or CI run is not independent approval.
- After acceptance, implement one vertical slice per PR with exact-head formatting, Clippy, unit, PostgreSQL integration, dependency audit and cross-platform CI. Re-run checks after every head/base change.
- Merge only if required exact-head checks pass, mergeability is true, the base is current and no unresolved critical/high finding remains. Never bypass protection or delete unmerged branches.
- Record implementation, unit-tested, exact-head CI-verified, integration-verified, device-verified and release-ready as distinct statuses.
- No production service, external anchor, real OIDC, fleet integration, worker dispatch or release readiness is claimed by this plan.
