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
