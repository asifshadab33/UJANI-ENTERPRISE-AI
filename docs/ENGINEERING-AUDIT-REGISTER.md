# UJANI Enterprise AI — Engineering Audit Register

The canonical cross-chat **UJANI Engineering Audit & Implementation Register** is maintained in the Public AI repository:

[Open the canonical Engineering Audit & Implementation Register](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/blob/main/docs/ENGINEERING-AUDIT-REGISTER.md)

This register covers both UJANI Public AI and UJANI Enterprise AI. It records agreed product decisions, feature-by-feature implementation status, what each tracked PR actually changes, open blockers, dependency/release gates and the cross-chat operating procedure.

## Enterprise-specific source documents

The canonical register is supplemented by the following versioned Enterprise documents:

- [Programme Implementation Register (25 November 2026)](PROGRAMME-IMPLEMENTATION-REGISTER-2026-11-25.md)
- [Operator Control Plane](OPERATOR-CONTROL-PLANE.md)
- [Device Trust Service Integration](DEVICE-TRUST-SERVICE-INTEGRATION.md)
- [Release Gates](RELEASE-GATES.md)
- [Collective Defence Consent](COLLECTIVE-DEFENCE-CONSENT.md)
- [Collective Defence Durable Authority](COLLECTIVE-DEFENCE-DURABLE-AUTHORITY.md)
- [Key Custody and Encrypted Ledger](KEY-CUSTODY-AND-ENCRYPTED-LEDGER.md)

## Update rule

Whenever an Enterprise feature, issue, PR, migration, test result or release gate changes, update the canonical register in the Public AI repository in the same engineering batch or immediately after the evidence is available. Keep Enterprise-specific technical details in this repository's supporting documents and link them from the canonical register.

A merged PR is not automatically a completed feature. Distinguish code present, unit-tested, exact-head CI-verified, integration-verified, device-verified and release-ready. Do not represent synthetic operator data as live. Remote worker execution and Collective Defence remain disabled until the authenticated tenant service, dual consent, independent rollback anchor, transactional lease/replay, protected key custody, OS isolation, recovery and independent review gates pass.


## Continued implementation evidence — 14 December 2026
- Fresh-main base remains `4496efea2ef2cf932e85302bf4208a124e6ad649`.
- PR #488 (`fix/inventory-preflight-clock-bounds-20261214`, head `27409e50e8a5589fb15aa3e216ea3954a7ddde7c`) adds a fail-closed check for zero and above-safe-integer server clocks before inventory freshness arithmetic, plus a regression test. This closes a narrow invalid-clock edge case only; it does not implement the service-owned authenticated persistence transaction or authorize execution.
- PR #488 exact-head CI, CodeQL, SBOM, Rust dependency audit, customer-hosted HTTP adapter and security-change watch were queued at the time of this register update. No pass is claimed. No local Rust build/test was run.
- PR #485 exact head `f09d15599c13c44c847f2f93b2fa63e8dbb08e3c` passed Enterprise CI (including PostgreSQL 16/17 tenant-isolation jobs), CodeQL, Rust dependency audit, SBOM and security-change watch. It remains draft/unmerged and has no submitted review. Unknown-field rejection is structural validation only; artifact signature/provenance verification remains injected and externally supplied.
- Issues #90 and #353 remain open. The customer-hosted Axum/OIDC/JWKS adapter, authoritative tenant membership, SQLx transaction wrapper deriving tenant/role only from verified principal, durable multi-tenant persistence, production key provider, external monotonic anchor and customer deployment/recovery evidence are still absent.
- Model inventory v2 authentication/preflight is a narrow intake boundary. It deliberately does not consume replay state or persist inventory; the hosting service must atomically re-check device/key generation, owner-consent generation, administrator authorisation and replay state during durable acceptance.
- Keep remote worker execution and Collective Defence disabled. No production IdP, production PostgreSQL service, protected key custody, external anchor, physical device, backup/restore or customer lab validation was run.


### PR #488 exact-head workflow update — 14 December 2026
- On head `27409e50e8a5589fb15aa3e216ea3954a7ddde7c`, Enterprise policy tests passed on Ubuntu, macOS and Windows, and PostgreSQL 17 tenant-isolation passed. PostgreSQL 16 remained in progress at the latest check.
- Security-change watch and SBOM passed. CodeQL, Rust dependency audit and the customer-hosted control-plane HTTP adapter workflow remained in progress. No full CI pass is claimed until every required job completes.
- PR #488 remains draft/unmerged with no submitted review. No production OIDC/JWKS, production PostgreSQL service adapter, key custody, external rollback anchor, or customer-lab deployment evidence is implied by the unit/tenant-isolation jobs.


### Continued implementation evidence — 14 December 2026
- PR #488 latest head `27409e50e8a5589fb15aa3e216ea3954a7ddde7c` has all six reported exact-head workflows successful: Enterprise CI, CodeQL, Rust dependency audit, SBOM, security-sensitive change watch and customer-hosted HTTP adapter tests.
- PR #488 remains draft/unmerged and has no submitted review. Its invalid server-clock preflight is a narrow input/freshness hardening, not authenticated persistence or execution authorization.
- PR #486 register branch was refreshed after the latest live inspection; Public's canonical cross-project register records the same evidence.
- Issues #90/#353 remain open for production OIDC/JWKS identity, authoritative tenant membership, service-owned PostgreSQL transaction composition, durable audit and persistence, protected key custody, external monotonic anchor, deployment and recovery evidence. Keep remote execution and Collective Defence disabled.
- Dependabot alerts could not be listed through the connected GitHub interface; no zero-alert assertion is made. No customer IdP, production PostgreSQL, KMS/HSM, external anchor or customer recovery drill was run.



## Live engineering continuation — 14 December 2026 (afternoon)

This addendum records exact repository and workflow evidence inspected after the preceding register update. It does not promote test adapters to production identity or persistence.

### Enterprise repository baseline and control-plane work
- Enterprise `main` remains `4496efea2ef2cf932e85302bf4208a124e6ad649`.
- Draft PR [#489](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/489), head `16b4d3aac3fbdb4f9798561dc1bcec50b6dce7eb`, adds a typed composition helper joining an injected verified-principal verifier and tenant transaction factory to the async read-only overview router. Its six exact-head workflows passed: Enterprise CI, CodeQL, SBOM, Rust dependency audit, security-change watch and customer-hosted HTTP adapter tests. It remains draft/unmerged and does not supply OIDC/JWKS, PostgreSQL pool/driver, durable audit, protected key custody or a production listener.
- Draft PR [#490](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/490) originally failed one customer-hosted HTTP adapter test: the adversarial test expected HTTP 200 for a query-bearing URL, while the router intentionally rejects every query string with HTTP 404 before authentication or transaction work. The corrected test now separately asserts query-string rejection with zero transaction events, then verifies that forged tenant/role headers do not change the principal-bound tenant on a query-free request.
- The correction is commit `88fe034842acc679f2d4f7e51d0ac65b29fa2e81` on the same PR #490 branch. The new exact-head CI, CodeQL, SBOM, RustSec and customer-hosted HTTP adapter workflows were in progress at inspection; security-change watch passed. The earlier failed test run is not current-head evidence. Keep PR #490 draft/unmerged until every exact-head workflow completes and the test is reviewed.
- Draft PR [#488](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/488), head `27409e50e8a5589fb15aa3e216ea3954a7ddde7c`, rejects invalid server-clock values before freshness arithmetic. All six applicable exact-head workflows passed. This is narrow freshness-input hardening, not authentication, durable inventory persistence or execution authorization.
- PR #479's operator-console filter/page preservation change is merged on main via `0e269e62e84e7670b8db8a3d0fd02462194d602f`. It improves read-only console usability; it does not create a live fleet-management service or enable actions.

### Enterprise production boundary and external dependencies
- Issue [#353](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/issues/353) remains open. The verified-principal and same-transaction overview flow remains provider-neutral and depends on customer-supplied identity and transaction adapters.
- Production acceptance still requires a customer-selected OIDC/JWKS verifier and issuer/audience policy, authoritative membership/revocation, a service-owned PostgreSQL transaction/pool adapter with transaction-local tenant context, durable audit, protected production key custody, an independently administered rollback anchor, customer deployment/TLS and recovery evidence.
- No production identity provider, customer PostgreSQL deployment, KMS/HSM, external monotonic anchor, deployment or recovery drill was run. Remote worker execution, lease dispatch and Collective Defence remain disabled.

### Verification limitations
- Exact-head CI on PR #490 is still pending; the 404 assertion correction has been committed but is not yet CI-verified.
- Dependabot alert listing remains unavailable through the connected GitHub interface; alert count is unknown, not zero.
- Enterprise remains below the 7/10 human-testing threshold. No human testing or release claim is made.



### PR #490 exact-head correction — 14 December 2026 (later refresh)
- PR #490's first correction at `88fe034842acc679f2d4f7e51d0ac65b29fa2e81` separated query-string rejection from forged-header handling, but its customer-hosted adapter workflow then exposed a Rust source-escaping typo in the new JSON substring assertion. The formatter could not parse the test file.
- Corrected the assertion and read it back from the PR branch at `39a9fffc5168fbce3f1cff2e6058ca2ad221bb5d`. The source now uses a valid Rust string literal to match the serialized tenant JSON field.
- Fresh exact-head Enterprise CI, security-change watch, Rust dependency audit, SBOM, customer-hosted HTTP adapter and CodeQL workflows were queued/pending on `39a9fffc...` at this refresh. No pass is claimed. The prior exact-head failure remains in workflow history and is not the current-head result.
- PR #490 remains draft/open/unmerged. Do not merge until every applicable check passes and the adversarial test is reviewed.



### PR #490 adversarial role-elevation coverage — 14 December 2026
- Latest head: `98462e3655b0c883e6970479e995a95a328ea197`.
- Strengthened the tenant/header spoof test with a dedicated fake Viewer principal while the caller supplies `x-operator-role: administrator`. The test asserts the transaction audit records `PolicyRole::Viewer`; forged role metadata therefore cannot elevate the verified principal in this service path. The query-string 404/zero-side-effect assertion remains separate.
- Exact-head CI, customer-hosted HTTP adapter tests, CodeQL, RustSec, SBOM and security-change watch were queued/pending or in progress at refresh. No pass is claimed. This is fake-verifier/fake-transaction test evidence only.


## Live cross-repository engineering continuation — 15 December 2026

### Repository baseline and exact-head evidence
- Enterprise `main`: `15bc729cf4fbe7e5fed61054310a74f7fe8c7393`. Main push workflows passed: Enterprise CI, CodeQL, SBOM, Rust dependency audit and customer-hosted HTTP adapter.
- Public `main`: `8049197557e5e0ea23995c8c553565735146d605`. Main push UJANI CI, CodeQL and SBOM passed.
- Enterprise PR #494 remains draft/open/unmerged at `6c4fe459b68911c14724cc8376bffc2b7b8b3717`; all six reported exact-head workflows passed (Enterprise CI, CodeQL, SBOM, Rust dependency audit, customer-hosted HTTP adapter and security-sensitive change watch). It composes async operator overview and opt-in telemetry routes using injected service ports only.
- PR #489 (verified-principal/tenant-transaction router helper) and #490 (forged tenant/role hint rejection) remain separate drafts. Preserve their distinct scope; do not duplicate them in #494. Fake identity/transaction tests are not production OIDC/JWKS or PostgreSQL deployment evidence.

### Production P0 remains open
- Issue #90 remains open. Missing acceptance evidence includes customer-selected OIDC/JWKS verifier and issuer/audience policy, authoritative tenant membership/revocation, service-owned PostgreSQL pool/transaction adapter with transaction-local tenant context, durable replay/telemetry/inventory persistence, durable audit, protected KMS/HSM key custody and rotation/recovery, independent monotonic rollback anchor, HTTPS/TLS deployment, backup/restore and customer end-to-end recovery tests.
- Keep remote worker execution, lease dispatch, endpoint containment and Collective Defence disabled. No schedulable worker is implied by model inventory or telemetry route composition.
- Enterprise model inventory v2 remains an authenticated/preflight contract boundary only until the host service atomically validates device/key generation, owner consent, administrator approval, freshness and replay state while persisting/auditing the accepted report.

### Cross-repository compatibility
- Continue using the existing mirrored task-contract v1 and model/runtime inventory v2 artifacts. No third repository, new schema family or cross-product runtime dependency is warranted.
- Matching schema/vector hashes establish source-level contract parity only. Live transport, dual-consent state transitions, replay/lease atomicity, durable receipt ingestion and real model-inventory projection remain integration work.
- Public remains responsible for personal-device discovery and explicit user model selection. Enterprise remains responsible for privacy-minimised inventory from enrolled/authorised devices. Do not transmit prompts or private content.

### Register and verification discipline
- The current register PR #486 branch is based on Enterprise main `4496efea2ef2cf932e85302bf4208a124e6ad649`, which is behind current main `15bc729cf4fbe7e5fed61054310a74f7fe8c7393`. Treat this documentation PR as stale-base and rebase before merge; no merge is made here.
- Dependabot alert listing and branch-protection configuration were not established by the connected GitHub fetch results. Alert count/settings remain unknown, not zero/verified.
- No local build, physical-device test, production IdP, production PostgreSQL, KMS/HSM, external rollback anchor or customer deployment/recovery drill was performed in this run.
- Next sequence: advance issue #90's authenticated host/service transaction boundary only where a real provider-neutral safety test can be added without inventing customer infrastructure; preserve remote execution disabled; add shared task-envelope/receipt conformance vectors and stale/revoked model inventory cases; reconcile this register onto current main before merge.


### Scheduled workflow evidence — 15 December 2026
- Enterprise scheduled CI run `49302137605`, scheduled SBOM run `49378884134`, and scheduled Rust dependency audit run `49370596620` completed successfully on the current Enterprise main baseline. The latest main-push CodeQL and customer-hosted adapter checks also passed as recorded above.
- These are automated repository checks; they do not supply customer IdP, production PostgreSQL, KMS/HSM, physical-device, deployment or recovery evidence.
