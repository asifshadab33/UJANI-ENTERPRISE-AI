# Customer-hosted control-plane security review gates

- Status: Draft review checklist; **not an approval** of ADR 0001.
- Date: 29 November 2026
- Applies to: UJANI Enterprise AI only.
- Related: ADR 0001, issue #353, issue #90, PR #391.
- Change policy: this document does not authorize a listener, OIDC callback, database mutation, device admission, lease dispatch or remote execution.

## 1. Review decision required before host implementation

ADR 0001 explicitly requires an independent security review and provider-compatibility checklist before implementation. Record each decision with reviewer, date, evidence and accepted residual risk. A checked box without linked evidence is not approval.

| Gate | Required evidence | Decision |
|---|---|---|
| Threat model | Assets, trust boundaries, attacker capabilities, abuse cases, data flows and residual risks | Pending independent review |
| OIDC provider compatibility | Maintained library, supported flows, issuer/audience rules, key rotation, JWKS refresh, tenant membership and MFA/conditional-access claims | Pending provider selection and review |
| Session/key custody | OS-protected local provider; optional organisation KMS/HSM; rotation, overlap, revocation, recovery and key-loss behavior | Pending provider compatibility review |
| PostgreSQL boundary | Dedicated service login, NOLOGIN runtime role, transaction-local tenant context, pool reuse and cancellation behavior | SQL foundations exist; host integration pending |
| Audit durability | Append-only decision record, idempotency, retention, storage outage and recovery behavior | Pending implementation design review |
| Browser boundary | Cookie flags, CSRF, Origin, callback correlation, CSP, HSTS and proxy trust | Pending browser/security review |
| Operations | TLS proxy assumptions, bind address, secrets, health/readiness, backup/restore, metrics and incident recovery | Pending deployment review |

## 2. Identity-provider acceptance checklist

The host must use a maintained standards-based OIDC client and Authorization Code flow with PKCE S256. Do not implement JWT/OIDC cryptography locally.

- [ ] Pin issuer configuration to an administrator-configured HTTPS issuer.
- [ ] Validate issuer, audience, signature, expiry, not-before and authorised-party where applicable.
- [ ] Validate state and nonce with one-time, bounded correlation state.
- [ ] Use PKCE S256 and reject downgrade or missing verifier.
- [ ] Resolve tenant membership from a trusted provider/admin directory integration; ignore browser-supplied tenant and role values.
- [ ] Enforce account-active status and configured role mapping.
- [ ] Define and validate MFA/conditional-access evidence according to the selected provider; fail closed when policy requires evidence and it is absent.
- [ ] Define JWKS refresh, key rollover, issuer outage, clock-skew and cache-staleness behavior.
- [ ] Reject unsupported response modes and ambiguous callback parameters.
- [ ] Add negative tests for wrong issuer/audience, invalid signature, expired/not-yet-valid tokens, nonce/state mismatch, missing membership, disabled account and insufficient role.

Provider selection must document crate version, license, MSRV, maintenance activity, security advisories, supported claims and integration-test strategy. No provider is selected by this checklist.

## 3. Session and browser acceptance checklist

- [ ] Browser receives only an opaque `__Host-` session cookie: Secure, HttpOnly, Path=/ and no Domain attribute.
- [ ] No credential in localStorage, sessionStorage, URL, fragment or JavaScript-readable state.
- [ ] Correlation-cookie SameSite behavior is tested against the selected OIDC callback response mode; do not assume Strict works for cross-site callbacks.
- [ ] Rotate correlation/session identifiers after successful authentication.
- [ ] Enforce CSRF token and strict Origin checks for state-changing requests; no state-changing GET.
- [ ] Revalidate durable session revocation on every sensitive request through the token-bound authorization boundary.
- [ ] Bound session TTL and implement logout/revocation and key-rotation behavior.
- [ ] Apply restrictive CSP, HSTS at the trusted TLS boundary, no-store on sensitive responses and generic error bodies.
- [ ] Test cookie flags, callback replay, CSRF, Origin mismatch, logout, expiry and revocation.

## 4. Database transaction acceptance checklist

The service alone owns the PostgreSQL pool and credentials. Browser clients and enrolled devices never receive database credentials.

- [ ] Authenticate and authorize before acquiring a database connection.
- [ ] Resolve tenant and role only from the verified server-side principal and server-side membership state.
- [ ] Begin a bounded transaction; set the runtime role and tenant context transaction-locally.
- [ ] Never trust a request header, URL, JSON field or caller-settable GUC as identity.
- [ ] Keep tenant-scoped repository methods typed and prevent unscoped fallback queries.
- [ ] On success, commit only after the required audit record is durably accepted.
- [ ] On error, timeout, panic or cancellation, rollback before returning the connection to the pool.
- [ ] Verify context is cleared after commit, rollback and cancellation on reused connections.
- [ ] Test concurrent alternating tenants, forged tenant fields, role escalation, SECURITY DEFINER exposure and repository failure.
- [ ] Verify service login can assume only the restricted NOLOGIN runtime role and cannot bypass schema ownership/privilege policy.

## 5. Audit and privacy acceptance checklist

- [ ] Record successful and denied operator reads before returning a response.
- [ ] Fail closed if the required audit write cannot be durably committed.
- [ ] Use server-generated correlation IDs and trusted server timestamps.
- [ ] Record tenant, actor, route, decision and minimal reason code.
- [ ] Exclude prompts, model contents, file paths, personal files, raw device logs, secrets, tokens and unnecessary telemetry.
- [ ] Define append-only integrity, idempotency, retention, export, backup and restore.
- [ ] Test audit-store outage, duplicate request, transaction rollback and crash recovery.

## 6. Initial HTTP scope and explicit exclusions

The first service milestone is read-only:

- `GET /healthz` with no sensitive diagnostics.
- Authenticated `GET /api/v1/operator/overview`.
- Authenticated, bounded advisory model/task-match read only after its data source is verified.

The first milestone must not expose device enrollment, telemetry mutation, owner-consent mutation, approval mutation, lease create/renew/release, worker dispatch, remote execution, endpoint containment or firewall mutation. Existing route contracts describing future routes are not permission to expose them.

HTTP requirements:

- [ ] Bind to loopback/private interface by default; document TLS-terminating proxy boundary.
- [ ] Trust forwarded headers only from explicitly configured proxy addresses.
- [ ] Enforce request/header/body limits, per-route timeouts, cancellation and rate limits.
- [ ] Use generic client errors; redact credentials, tenant internals and database details.
- [ ] Apply strict method/path allowlists and reject ambiguous encoded paths.
- [ ] Add request IDs and structured, privacy-minimised observability.

## 7. Required verification before pilot

- [ ] Disposable OIDC provider integration tests.
- [ ] Disposable PostgreSQL integration tests using production-equivalent role grants.
- [ ] Pool concurrency/reuse and cancellation tests.
- [ ] Audit durability and crash-recovery tests.
- [ ] Malformed/oversized/slow request and timeout tests.
- [ ] Linux, Windows and macOS CI where supported.
- [ ] Browser end-to-end tests for login, callback, cookie, CSRF and logout.
- [ ] Independent security review with findings dispositioned.
- [ ] Customer deployment guide and backup/restore runbook reviewed.
- [ ] Exact immutable commit SHAs and workflow evidence recorded.

## 8. Release and execution boundary

No device becomes schedulable merely because it is enrolled or visible. Admission requires verified trust, current signed telemetry, organisation policy, individual device-owner opt-in, resource headroom after OS reserves and active leases, power/thermal/interactive-use policy, quotas and durable audit.

No worker dispatch or remote execution is authorized until receiver-side isolation, authenticated leases, replay protection, result verification, revocation, rollback and recovery have all been independently proven end to end.

**Current decision: implementation gate remains closed pending independent review and provider-compatibility acceptance.** This checklist prepares that review; it does not satisfy or waive it.
