# Enterprise AI implementation register — 25 November 2026

This register is an execution aid, not a production-readiness claim. It preserves incomplete implementation slices for later integration into the Enterprise foundation. Update statuses only with linked evidence and exact commit SHA.

## Evidence labels

- **Implemented**: code exists; no test claim implied.
- **Unit-tested**: relevant focused tests pass locally or in a named workflow.
- **CI-verified**: exact current commit SHA has passing required hosted checks.
- **Integration-verified**: complete cross-component workflow has passed.
- **Device-verified**: real enrolled endpoint and protected host have passed.
- **Blocked**: identity, key provider, platform capability, infrastructure or independent review is missing.
- **Release-ready**: all applicable gates have evidence; not currently asserted.

## Current baseline

- Default branch: `main`
- Baseline SHA at register creation: `adfb12f04083026dd0652185784d98eec3a937a5`
- Product status: pre-alpha policy/control-plane prototype.
- Public AI remains independently usable; Enterprise must not become its runtime dependency.
- Remote worker execution, endpoint containment and autonomous response remain disabled.

## Ordered implementation batches

| Order | Work slice | Existing tracking | Current evidence/status | Acceptance evidence still required |
|---|---|---|---|---|
| E0-1 | Device enrollment, identity/key lifecycle and revocation | #20 | Signed enrollment/proof/rotation/revocation primitives and durable registry exist | Production protected key provider, tenant/IdP binding, rotation/revocation drill, device loss/recovery |
| E0-2 | Dual consent and withdrawal | #39 | Persisted owner opt-in/opt-out and administrator schedule checks exist; recent admission/withdrawal concurrency fix is in main | Real owner device agent, authenticated consent API, revocation propagation and race/failure tests across service boundary |
| E0-3 | Authenticated HTTP/OIDC service and tenant RBAC | #90 | Transport-independent authenticated service core exists; no production listener/IdP/database repository | HTTPS listener, OIDC validation, tenant membership/role provisioning, CSRF/rate limits, tenant isolation and audit integration |
| E0-4 | Transactional replay/telemetry/lease/audit admission | #20, #90 | PostgreSQL migrations and local durable primitives exist; file registry and ledger remain separate stores | One authoritative transaction for replay, monotonic telemetry, lease and audit; multi-host concurrency and failure-injection tests |
| E0-5 | Protected key custody and anti-rollback | #20 | Provider interfaces and encrypted envelope foundations exist; no production KMS/HSM/TPM provider or external monotonic anchor | Real protected provider, purpose separation, rotation/recovery, anchor outage/rollback tests |
| E0-6 | OS isolation and resource enforcement | #20, release gates | Policy admission checks include consent, freshness, activity, power, thermal and resource constraints | OS-enforced CPU/memory/storage/time/network/filesystem isolation and platform escape/stress review |
| E1-1 | Authenticated resource inventory and capacity admission | #21, #23 | Resource/capacity policy and telemetry evidence primitives exist | Real agent data, freshness/confidence labels, OS reserve/active lease accounting, concurrent reservations and recovery |
| E1-2 | Operator Control Plane service-backed overview | #21, #90 | Tenant-bound read-only service core and overview contract exist; no live HTTP/DB/OIDC deployment | Production repository, durable audit sink, live route and UI, clear stale/offline/untrusted states |
| E1-3 | Model/runtime intelligence for enrolled devices | #257 | Typed v2 projection, strict schema-validated-value constructor, bounded ingest/preflight and SQL admission migration exist alongside legacy v1; register's earlier v1-only gap statement is stale | Complete production service composition: authenticate enrolled device, validate full v2 JSON Schema, recheck trust/key generation and dual consent, atomically claim replay revision and persist inventory plus audit; connect read-only operator projection |
| E1-4 | Model-to-task operator workflow | #21, #257 | Advisory match service method exists; route/UI not wired end-to-end | Authenticated API route, selected device/model display, resource-fit explanation; no implicit reservation/dispatch |
| E2-1 | Read-only endpoint security sensor | #38 | Importer/health probe foundations exist; no authenticated production agent ingestion | Minimal sensor, signed bounded events, tenant/device binding, replay/freshness/revocation and privacy tests |
| E2-2 | Collective Defence correlation | #35 | Design/policy foundations only | Explicit organisation AND participant opt-in, bounded event sharing, false-positive review, response approval and audit |
| E2-3 | Security Centre integrations | #50 | Not a complete live product workflow | Customer-selected AV/firewall/IDS adapters, least privilege, read-only first, no autonomous writes |
| E2-4 | Infrastructure Shield profiles | #65 | Design-level scope | Customer-selected deployment profiles, clear support/liability boundaries and reproducible installation |
| E2-5 | Enterprise Planner and notifications | #53, #95 | Not complete | Consent-based calendar/task integrations, tenant controls, event provenance and verified delivery |
| E2-6 | Tenant-isolated cache | #26 | Not complete | Tenant-keyed storage, retention/expiry, deletion and cross-tenant isolation tests |

## Execution rules

1. Keep remote execution disabled until identity, dual consent, replay, transactional lease, key custody, isolation, receipts and failure recovery pass end-to-end.
2. Never treat a signed device measurement as proof of physical truth; label source and confidence.
3. Never pool RAM across devices as if it were one machine. A model must fit on one selected device unless a separately reviewed sharding runtime is introduced.
4. Device inventory exposes only privacy-minimised operational metadata. Never expose prompts, file paths, personal content, employee activity or raw logs to the operator.
5. A registered device is not automatically trusted, online or schedulable. Require fresh authenticated telemetry and both consent authorities.
6. Missing, stale, estimated or contradictory evidence fails closed for admission.
7. Keep operator model matching advisory. It must not install a model, reserve resources or dispatch a workload.
8. Use real service data in the Control Plane; label all fixtures and simulations.

## Next implementation owner/order

1. Complete E0-1/E0-2 service boundary and define revocation behavior before exposing enrollment UI.
2. Implement E0-4 transaction coupling using the existing PostgreSQL migration path; do not add another independent ledger.
3. In parallel, advance E1-1 real resource inventory and E1-3 model descriptor provenance without exposing sensitive data.
4. Wire E1-2 read-only operator overview only after the authenticated repository and durable audit sink are available.
5. Keep endpoint sensing read-only until event authentication and tenant isolation are verified.

## Current safety decision

**Not production-ready for remote worker execution.** No job dispatch, remote execution, autonomous containment or endpoint-control actions are authorized by this register.


## Evidence update — 20 December 2026

- Current Enterprise `main`: `d2c663a194e3843cc6f2f2c4d2a88ca0158dab98`.
- The earlier E1-3 statement that only v1 typed inventory exists is superseded. `crates/ujani-enterprise-policy/src/model_inventory_v2.rs` provides a strict typed v2 projection; `model_inventory_v2_ingest.rs` provides bounded authenticated intake primitives; `model_inventory_v2_preflight.rs` enforces freshness, privacy and consent-context preflight. This is not a complete production ingestion service.
- PR #508 carries the current-main telemetry HTTP header allowlist and missing-device-signature negative regression. Initial exact-head CI at `c37ac6d7b9d084a18ad511fc1c456ca14b9002e7` failed only at `cargo fmt --check`; the workflow log identified the test's chained `headers_mut().remove(...)` formatting. Follow-up commits `0ebc4c593456fc97ea7d5dd5f28867c1d625f809` and `9fa9dd538de0d544e5adeee30476fcf7afa292b4` applied the formatter's required layout. Current PR head is `9fa9dd538de0d544e5adeee30476fcf7afa292b4`; no fresh workflow run has yet appeared for this head, so tests/Clippy remain unverified. Local Rust tooling and GitHub network access are unavailable in this environment.
- Keep PR #507's header allowlist transport fix and #508's missing-signature regression separate from cryptographic signature verification, tenant resolution, replay, dual-consent transaction and durable audit. Those remain P0 service work.
- No remote execution or worker dispatch is enabled; no physical device or customer OIDC/PostgreSQL integration verification is claimed.


## Exact-head regression correction — 21 December 2026

- The first hosted run for PR #508's prior head `77f619168fa420e7ee290b4591d22daacadf9ce5` completed the dependency audit but failed the control-plane test job at `cargo fmt --check`. The job log identified one remaining formatter-only diff: `DEVICE_AUTH_HEADER_ALLOWLIST` must wrap its array assignment across two lines. Because formatting failed first, the HTTP tests and Clippy were skipped; no behavioral failure was observed and no behavioral pass was obtained.
- Corrected that exact formatter diff in source commit `994c6922446491f323e57af9ad611a8db5c15c2b`. The correction is not yet verified: fresh exact-head workflow results must run on this commit before claiming tests, Clippy or formatting pass.
- The prior run's dependency-audit, SBOM and security-watch successes are tied to the predecessor head and are not carried forward as exact-head evidence.


## Duplicate authentication-field regression expansion — 21 December 2026

- Extended the telemetry HTTP regression to exercise duplicate `x-ujani-device-key-id` and duplicate `x-ujani-device-signature` independently. Both cases require HTTP 400 and zero calls to the trusted telemetry service.
- Source commit: `61de422ae9cd634b9e9e448a025e0bdcbe51c5e9`. The subsequent register commit records this evidence; the resulting PR head must be used for all new CI conclusions.
- Together with the existing missing-key, missing-signature, unknown-device-header, caller tenant/role-hint stripping and missing-envelope tests, this covers both duplicate authentication fields at the transport boundary. It still does not verify cryptographic signatures or establish device/tenant identity, consent, replay protection or durable persistence.


## Exact-head formatter correction — 22 December 2026

- On PR #508 head `5904038c775a61116cc632adf72037d2c69fede2`, Enterprise CI run `50817396528` completed with the Windows and Linux policy tests and PostgreSQL 16/17 tenant-isolation jobs passing; the macOS policy job was cancelled. The customer-hosted HTTP adapter run `50817396637` failed at `cargo fmt --check`; the HTTP tests and Clippy were skipped. Its formatter diff was limited to two chained test expressions in `apps/control-plane/src/lib.rs`.
- Applied only the rustfmt-requested layout in commit `87c487b3a6edf99226fce74e56bc33e32afe53e1` and read the updated source back from the PR branch (blob `9ed10bebe23066f21ba7bf08198db43898994c8f`). No behavior or policy was changed.
- The connected workflow-run lookup returned no runs for this new commit at the time of this register update. Formatting, HTTP tests, Clippy, and all other checks remain unverified on the corrected head until fresh exact-head workflows complete. Keep the PR open and draft; do not reuse predecessor results.
