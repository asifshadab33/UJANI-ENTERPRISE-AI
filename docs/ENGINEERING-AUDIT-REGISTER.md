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


## Enterprise implementation note — 13 December 2026

- Current main at cycle start: `4496efea2ef2cf932e85302bf4208a124e6ad649`.
- [PR #485](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/485) ports the strict customer-lab evidence manifest parser from stale-base #482 onto current main. Unknown top-level and per-record fields fail closed before artifact verification; negative tests cover both. This is structural validation only, not evidence authentication or production readiness. Exact-head CI was in progress at the pre-register head `6b20f125d60b14ac2ce664ee079110377f58bc96`; the register update triggers a new exact-head run.
- [PR #482](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/482) is closed as superseded by #485; do not merge the old branch.
- [PR #484](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/484) remains open/draft and independently rejects whitespace-only OIDC audience configuration. Six exact-head workflows passed at `ff4092290af952d0a5025d50001d3dd54621d5b0`; no review or merge is recorded.
- Issue [#90](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/issues/90) remains the major production blocker: no production OIDC/JWKS adapter, durable PostgreSQL composition, protected production key custody, external monotonic anchor or customer deployment/recovery evidence. Keep remote execution disabled.
- Dependabot alert endpoint access remains unavailable; no zero-alert claim. No production IdP, PostgreSQL, key custody or physical-device validation was run.


## Exact-head verification update — 13 December 2026

- Draft PR #485 head `1d5114cd348e248ee36dc115fe96de1dbe489473` completed the observed Enterprise CI, CodeQL, SBOM, Rust dependency audit and security-sensitive change-watch workflows successfully.
- Draft PR #484 head `ff4092290af952d0a5025d50001d3dd54621d5b0` completed all six observed workflows successfully, including the customer-hosted HTTP adapter workflow.
- Neither PR has a recorded review or merge. These workflow results validate the branch snapshots and their automated checks; they do not provide a production OIDC/JWKS provider, SQLx/PostgreSQL transaction implementation, protected production key custody, TLS deployment or recovery evidence. Issue #90 remains open and remote execution stays disabled.
