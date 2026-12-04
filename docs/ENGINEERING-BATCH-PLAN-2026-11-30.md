# UJANI Enterprise AI — engineering batch register (30 November 2026)

> Historical sequencing snapshot (30 November 2026). For current cross-repository feature status, PR inventory, merge evidence and release blockers, see the [canonical UJANI Engineering Audit & Implementation Register](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/blob/main/docs/ENGINEERING-AUDIT-REGISTER.md).

Status: engineering coordination record. This file is not a production deployment or release-readiness declaration.

## Product and trust invariants

- Customer-hosted/self-managed control plane; no dependency on a UJANI-operated central service.
- Only explicitly enrolled, authorised devices may ever become eligible. Device owner consent and administrator policy are separate controls.
- Never wake sleeping/off devices. Respect interactive use, power, thermal state, resource quotas and data locality.
- The operator console remains read-only until authenticated service, durable tenant-scoped repositories and durable audit storage are integrated.
- No remote dispatch, worker execution, automated containment or endpoint mutation until all security gates pass and receive independent review.

## Active engineering batches

| Batch | Existing work | Next action | Exit evidence |
|---|---|---|---|
| E0-A — tenant identity/service boundary | Issue #353; merged PR #391 supplies transport-independent authenticated-principal and route-authorization primitives, not a production OIDC/HTTPS host adapter | Implement a separate customer-hosted HTTPS/OIDC adapter. Validate issuer, audience, signature, state/nonce and expiry; derive tenant/role only from verified server-side identity and resource resolution. | Real test IdP + PostgreSQL deployment tests; forged tenant/header/body, revoked identity, role escalation and unauthorized SECURITY DEFINER tests fail closed. |
| E0-B — transaction-bound tenant isolation | Existing migrations and SQL tests; issue #353 | Bind authenticated principal to one bounded service-owned transaction; set transaction-local tenant/role context; rollback/close on error and cancellation. Exercise pooled connection reuse and concurrent tenant switching. | Adversarial multi-tenant integration tests on the customer-hosted database and least-privilege grants. |
| E0-C — independent anti-rollback anchor | Issue #356; merged PR #383 supplies the design ADR only, not an external anchor provider or checkpoint transaction | Specify and implement a separately administered monotonic checkpoint authority with compare-and-append, verification and recovery. Do not substitute a second ordinary table or encryption alone. | Fork, stale, replay, rollback, outage and recovery tests; fail closed on missing/conflicting anchor evidence. |
| E0-D — protected key custody | Existing provider/AEAD and OS credential-manager foundations | Wire an approved customer-selected protected provider into the host service; document provisioning, rotation, backup/recovery and access boundaries. | Platform/provider-specific key lifecycle and failure tests; no plaintext/environment fallback. |
| E0-E — read-only control plane | Existing transport-neutral service core and operator-console prototype | Build only after E0-A/E0-B: authenticated read-only routes, durable tenant-isolated repositories and append-only audit sink. Keep fixtures visibly labelled. | Real OIDC + DB + browser integration tests; stale/offline/untrusted states; no mutating endpoints. |
| E1-A — resource and model inventory | Existing telemetry/admission primitives; implementation register E1-1/E1-3 | Implement authenticated freshness/provenance-labelled descriptors and close model-inventory schema v1/v2 compatibility gap without exposing personal content. | Unknown/stale/revoked/malformed and resource-mismatch tests; advisory matching only, no implicit reservation or dispatch. |
| E1-B — OS isolation and enforcement | Release gates | Select supported platform-specific isolation mechanisms and resource controls; keep admission fail-closed where unavailable. | Independent platform review, escape/stress/egress tests, and enforceable CPU/memory/storage/time/network boundaries. |

## Sequencing and change-control

1. Resolve #353 before exposing tenant-mutating service routes or wiring live tenant data into the console.
2. Advance #356 as a separate trust authority; encryption/HMAC is not anti-rollback.
3. Keep the first live control-plane milestone read-only.
4. Do not add a second competing ledger or duplicate identity/consent authority; extend the existing versioned contracts and migrations.
5. Keep remote dispatch and automated containment disabled until identity, transaction coupling, revocation, replay, consent, durable audit, key custody, anti-rollback, OS isolation, resource enforcement and recovery are proven end-to-end.
6. Re-check existing PR/file overlap and exact branch heads before each change or merge.

## Current limitations / release holds (snapshot date: 30 November 2026)

- The repository remains a pre-alpha policy/control-plane prototype, not a deployed fleet manager or endpoint agent.
- No production OIDC/HTTPS host adapter, complete durable tenant service, or live operator data path is claimed.
- No production KMS/HSM/TPM integration or independent monotonic anchor is claimed.
- No OS-enforced workload isolation or remote worker execution is available.
- Signed telemetry authenticates a device assertion; it does not prove the physical truth of sensor readings.

## Auditor evidence checklist

For each claim, record repository, PR, exact commit SHA, workflow/run URL, identity provider/database/platform, test command, result, and evidence level (unit, CI, integration, deployment, device, independent review). Missing evidence must be marked NOT RUN or BLOCKED, never PASS.
