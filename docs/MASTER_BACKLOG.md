# UJANI Consolidated Master Backlog — Enterprise AI

**Live reconciliation:** 6 December 2026 (follow-up architecture review). Default branch `main` at `da1f994843d650d61aaa6059852da7fc2dfcb453`. This is an implementation/evidence snapshot, not a production-readiness claim.

## Product boundary

- Enterprise is standalone; Public AI is not a runtime dependency.
- Primary purpose is authorised organisation resource utilisation, reducing avoidable dependence on central AI data centres.
- Inventory is limited to enrolled/authorised devices and privacy-minimised capability/resource metadata. No prompts, file contents, paths, credentials, history or employee activity.
- Owner consent and organisation policy are separate. Inventory consent is not compute consent.
- Remote dispatch/execution, model distribution and automated containment remain disabled.

## P0 — complete before any worker pilot

1. Production authenticated OIDC/HTTP control plane, tenant isolation and authenticated device agent.
2. One atomic admission path binding device trust, owner + administrator consent, exact task digest/privacy class/capabilities, bounded CPU/RAM/time/output, expiry and replay claim to a durable lease and audit record.
3. Protected customer-selected key custody, rotation/recovery and independent monotonic anti-rollback anchoring. Do not require cloud KMS for every deployment.
4. Receiver-side authorization and OS-enforced process/filesystem/network isolation, quotas, cancellation and revocation.
5. Signed, verifiable receipts bound to exact task/input/output bytes; monotonic task states and crash/partition/lease recovery.
6. Customer-hosted deployment, backup/restore and independent security review.

## P1 — useful work continues without remote execution

1. Wire authenticated model-inventory v2 intake and PostgreSQL admission to a full-schema-validating host adapter and tenant-scoped repository.
2. Implement the bounded v2 operator read projection/API/GUI. The current `apps/operator-console` is a static HTML/CSS/JavaScript read-only preview, not a Vite app and not connected to a production service. Migrate it to Vite/TypeScript with a committed lockfile and CI build only after the authenticated HTTP host and typed live API exist. Preserve evidence source/confidence/freshness/unknown states; never expose prompts or infer execution authority.
3. Keep model/task matching advisory; improve catalogue parity, fresh resource evidence and measured CPU/RAM/GPU/NPU/energy views.
4. Continue read-only Security Centre provider freshness and consented event ingestion; no automated remediation.
5. Continue operator accessibility, deployment, setup and troubleshooting.

## P2 — after foundations

1. Multi-site scheduling, fairness, priorities and energy-aware optimisation.
2. Optional customer-selected IDS/network/security integrations with controlled-lab validation.

## Live evidence — 27 November 2026

### Repository baselines

- Enterprise `main`: `da1f994843d650d61aaa6059852da7fc2dfcb453`.
- Public AI `main`: `cd0ed2736a90df491f6762acaff92ee17b509086`.
- The Public and Enterprise workstreams retain independent product/runtime boundaries. Their RFC copies have different product-specific compatibility/status snapshots, but the normative `Proposed language-neutral v1 message set` section (8,443 bytes) and `Normative security and compatibility rules` section (6,186 bytes) are byte-identical. The RFC text is not the wire authority; the following current-main schema and test artifacts are the pinned compatibility evidence:

| Shared artifact | Git blob SHA on both current main branches |
|---|---|
| Personal-to-Enterprise task-contract v1 schema | `566a0d72babd58636a3ef40e55b5c44168776522` |
| Model/runtime inventory v2 schema | `6f1d5a6dd3b70a4b5e78203a20a67b71ed35a489` |
| Consent-binding v1 test vector | `593348db1bfc1d7d03844aa6e2de826f0852c39b` |
| Model/runtime inventory v2 shared test vector | `7d3bc7b6990d0572547e2312a97032f5486539a8` |
| Personal-to-Enterprise task-contract validator | `d24164e6a69912f7504043440116b2f18a2a0f0c` |

The native Rust adapters remain independently maintained in each product. Do not introduce a third runtime dependency or change shared wire contracts without coordinated cross-repository review.

### Enterprise PR evidence

- PR [#362](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/362) merged at `dd3b8f9806130b9f910f94e671a64010f6c59228`. It binds authenticated device identity and the exact signed telemetry sample in a private-field envelope. It is a type-safety boundary only; it does not implement the HTTP host, SQLx repository, transaction wrapper or OIDC.
- PR [#361](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/361) merged at `fecc8d65ee30d5c90b53f026e4e3da3d89dbaa05`. It adds a schema-aligned, tenant-authorized read-only model-task-match response with inventory/match timestamps, bounded unique reasons, safe integer checks and verified-only positive compatibility. Reported/estimated evidence cannot produce a positive compatibility claim.
- PR [#342](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/342) is closed as superseded by merged #369. PR [#343](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/343) was superseded by [#376](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/376), merged at `8e484c10f0ae922953cba48c8798a6912d1eedde`. The OS keyring adapter uses Windows Credential Manager, macOS Keychain or Linux Secret Service with no plaintext/environment fallback; separates MAC/AEAD subkeys; zeroizes key material; and serializes lifecycle operations with a process mutex plus an OS file lock. Exact-head Ubuntu, Windows and macOS policy tests, PostgreSQL tenant isolation, CodeQL, RustSec and security-watch all passed. Deployment still requires one private shared lock path per service identity, Windows ACL configuration, and a persistent Linux Secret Service for headless service accounts. This is not an HSM/KMS or independent anti-rollback anchor. PR [#344](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/344) is closed as superseded by merged #370.
- Merged Enterprise PRs #357–#360 are included in `main` at the baseline above.

- PR [#364](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/364) merged at `3c6cf99679277eee21935ae7e080f4b848bf8e55`. It adds PostgreSQL regressions for tenant-context reset after rollback/commit and tenant A-to-B switching on a reused backend connection. This validates transaction-local context lifecycle; a caller-settable custom GUC is still not authentication.
- PR [#363](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/363) merged at `78c54b7dd1822e42d68666a0670507d72639bbe2` and reconciles the master backlog.
- PR [#366](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/366) merged at `b26b701b79879e284da00a123c92cdc2eb0f180b`; PR [#368](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/368) merged at `855deb4c0234341d03056e89f363ae6bfe3cbaa1` and refactored the request decoder to reuse the crate-wide recursive strict JSON parser. The 8 KiB decoder rejects duplicate keys, unknown fields, malformed/trailing bodies and oversize payloads. This is transport-neutral request validation, not an HTTP listener or authentication boundary.

- PR [#369](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/369) merged at `76092417f3df1046c2e544df13384c3fe31d20c4`. Migration `0018` persists organisation + individual/device Collective Defence consent, generation/CAS, revocation, idempotency and append-only audit. Database persistence assumes the authenticated host verifies signed consent and binds identity before calling the SQL functions.
- PR [#370](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/370) merged at `01c13c492fe16f42e60c08bafde4d064156157ba`. Migration `0019` revokes active leases/reservations immediately when device trust, owner binding, dual consent, approval or key generation changes; PostgreSQL 16, cross-platform, CodeQL and RustSec checks passed. Database revocation does not stop a remote process by itself.
### P0 authenticated-service boundary

The next implementation owner is the authenticated service/database boundary tracked by [#90](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/issues/90) and [#353](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/issues/353).

Existing foundations:
- Transport-independent operator session/service core and tenant-scoped read projection.
- Device-signed telemetry intake preflight, monotonic generation/sequence checks and exact-body binding.
- PostgreSQL migrations `0001`–`0019`, including transactional telemetry, lease lifecycle, lock-order correction, durable dual-party consent and device-authority lease revocation.
- Existing PostgreSQL CI tests cover RLS with correctly set tenant context, unset-context denial, cross-tenant row filtering, append-only audit, and transaction-local context reset on a reused session.

Still missing:
- Production OIDC/device-authenticated HTTP host and trusted identity-to-tenant binding.
- A production PostgreSQL repository/transaction wrapper; current GUC context is still supplied by SQL session state and is not an independent authentication credential.
- Pool reuse under concurrent alternating tenants, rollback, cancellation and connection failure through the actual repository.
- Adversarial tests and deployment controls proving only the trusted service can obtain the runtime DB credential and reach PostgreSQL. SQL-level RLS tests alone cannot prove this.
- Durable audit writer connected to service transactions, production key-provider integration and independent monotonic rollback anchor.

**Security interpretation:** PostgreSQL `current_setting('ujani.tenant_id', true)` is a tenant selector, not an authentication factor. The current `ujani_runtime` test role can set session context; the production boundary must therefore prevent untrusted clients from possessing runtime DB credentials or a direct DB network path, and must only set transaction-local context from verified server-side identity. Do not claim that RLS alone resists arbitrary SQL executed with the runtime role.

### Public AI / shared-protocol status

Public `main` is `cd0ed2736a90df491f6762acaff92ee17b509086`. PR [#461](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/pull/461) (late task progress listener cleanup) merged at `380585bb496975d39204a61c318897f7cbe499ab`; PR [#462](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/pull/462) (updater-feed first-publication handling) merged at `46c281bb8d5082a860ccb1bc3432fde7ac577fed`. PR [#469](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/pull/469) merged at `b21f37b6967f466ae9c3fad29fba16091c7990e5` with native-confirmation denial-before-side-effect tests; PR [#470](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/pull/470) merged at `e6ca323fec61a947c382886a5c0d0607ebb689f0`, adding fresh post-picker capability revalidation before selected-folder traversal.

PR [#473](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/pull/473) merged at `a0d2dd5e15983eb967e4f91928fc066e20ba2467` (head `b8c94bc5557d4d40063a99bc7e0f8be42f1b7d5c`). It moves synchronous host-memory probes onto Tokio's blocking pool, checks cancellation after the probe, and maps worker panics to errors. Exact-head CI `46022728312`, Android compatibility `46022728230`, CodeQL `46022728245`, installer-size audit `46022728240` and security watch `46022728286` passed; unsigned preview installers were skipped by design.

PR [#472](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/pull/472) is closed unmerged as superseded by PR [#474](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/pull/474). PR #474 merged at `cd0ed2736a90df491f6762acaff92ee17b509086` (exact head `c19dec2402f86e29ddece95432bc412abac9d208`). It adds a first-layer native IPC origin/window gate, explicit command-policy classification and CI parity checking between Tauri's registered command names and the policy registry. Exact-head CI `46023154586`, Android compatibility `46023154540`, CodeQL `46023154665`, installer-size audit `46023154551` and security watch `46023154589` passed; unsigned preview installers were skipped by design. The policy labels do not replace handler-level consent, capability, path-scope or external-transfer enforcement, and the native-origin gate does not complete the entire IPC authorization matrix.

Post-merge Public main CI `46034270356` and CodeQL `46034270571` were still queued/running at this snapshot on `cd0ed2736a90df491f6762acaff92ee17b509086`; do not treat the new main head as post-merge verified until those exact-head runs finish. No shared schema change is proposed by this integration pass.
## Evidence labels and completion rules

- **Implemented:** code exists; no test claim implied.
- **Unit-tested:** focused tests pass locally or in a named workflow.
- **CI-verified:** all required hosted checks pass on the exact current commit SHA.
- **Integration-verified:** complete cross-component workflow passes.
- **Device-verified:** real enrolled endpoint and protected host pass.
- **Blocked:** identity, key provider, platform capability, infrastructure or independent review is missing.
- **Release-ready:** all applicable gates have evidence; not currently asserted.

1. Keep remote execution disabled until identity, dual consent, replay, transactional lease, key custody, isolation, receipts and failure recovery pass end-to-end.
2. Never treat a signed device measurement as proof of physical truth; label source and confidence.
3. Never pool RAM across devices as if it were one machine.
4. Missing, stale, estimated or contradictory evidence fails closed for admission.
5. Keep model matching advisory; it must not install a model, reserve resources or dispatch a workload.
6. Use real service data in the Control Plane; label fixtures and simulations.

**Current safety decision:** UJANI Enterprise remains a pre-alpha policy/control-plane prototype, not production-ready for remote worker execution. No job dispatch, remote execution, autonomous containment or endpoint-control actions are enabled.


## Live reconciliation — 6 December 2026

**Enterprise main at review:** `f008dbb45f2d0138cc64872cb883aac32b58fa71`.  
**Public main at review:** `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c`.

### Status corrections from live PR/CI review
- Enterprise migration-number collision recorded on 5 Dec is now sequenced in the active branches: #447 owns migration `0022_operator_overview_audit_append.sql`; #449 now owns `0023_runtime_role_no_admin_option.sql`. Both remain unmerged. Validate the combined chain with #447 before merging #449; do not treat branch-local CI as combined-chain evidence.
- Enterprise #448 is now async/cancellation-aware at the membership interface and re-samples trusted time after lookup. Exact head `6d81c39d8a59a364c985dda5b730a5ce327f3f84` has passing CI, HTTP adapter, security watch, SBOM, RustSec and CodeQL workflows. This is still an interface and fake-backed regression suite, not a production OIDC/JWKS verifier or PostgreSQL membership repository.
- Public #591 is the active IPC denial-before-handler branch at `44a832bc3719ae1d044013a0c7f7fe7ec1dd51c4`; its CI, CodeQL, Android compatibility, SBOM, IPC manifest parity, installer-size and security-watch checks passed; unsigned installers were skipped. It remains draft/unmerged.
- The shared model/runtime inventory v2 schema remains byte-identical on both current main branches (blob `6f1d5a6dd3b70a4b5e78203a20a67b71ed35a489`). Do not change this wire contract independently. Enterprise's v2 intake preflight and operator projection schema/validator exist, but authenticated tenant-scoped durable inventory storage and a live operator projection/API remain unimplemented.

### P0 — external provider timeout/cancellation
- Selected next safe P0: bound customer-operated monotonic consent-anchor calls. The prior `append_and_verify_anchor` awaited provider I/O without a deadline.
- Draft PR [#450](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/450), branch `fix/anchor-provider-timeout-cancellation-20261206`, initial implementation commit `661b1d6bdce0c47a102fe7ede800c109437f9ef5`.
- Adds a five-second provider deadline, maps timeout to fail-closed `AnchorError::Unavailable`, drops the timed-out future, and adds a cancellation regression test. Because a timeout is an ambiguous remote outcome, retries must use the identical tenant/idempotency key/checkpoint; no consent transition may be granted on timeout.
- Exact-head validation completed successfully on `27403039b2fb6b81ab2ae4cd4e880a6b9c1cb818`: Enterprise AI CI, Rust dependency security audit, CodeQL, customer-hosted control-plane HTTP adapter, SBOM and security-sensitive change watch all passed. This verifies the bounded timeout/cancellation code on the PR head, not a live production provider. Provider implementations must still make their I/O cancellation-safe. This is not a production anchor implementation.

### Remaining P0 ownership/order
1. Authenticated customer-hosted HTTP/OIDC and device identity-to-tenant composition; credentials and customer IdP selection remain external.
2. Concrete PostgreSQL membership repository and one transaction boundary that commits telemetry/model inventory, replay claims, trust/dual-consent checks, capacity/reservation and audit together.
3. Production separately administered monotonic anchor provider and cryptographic receipt verification; five-second client timeout is only the caller-side bound.
4. Protected key provisioning/rotation and deployment-specific OS key storage or optional organisation KMS/HSM, plus recovery.
5. Prove every admission path enforces both current organisation authorisation and individual device-owner consent; remote worker dispatch remains disabled until all lifecycle and OS-isolation gates pass.

### P1 model intelligence/operator inventory
- Existing shared model/runtime inventory v2 contract, authenticated device-signature/preflight boundary, full-schema validators, typed task matcher and bounded operator projection schema/fixture are implemented.
- Still missing: authenticated tenant-scoped PostgreSQL ingestion and durable freshness/replay/consent transaction; live read projection/API; operator-console feed showing evidence quality, stale/unknown state, hardware fit and reservation impact. Keep local model choice under device-owner control. Do not collect prompts, model contents, personal files or user activity.
- Do not download models or dispatch work.

### Evidence labels
- **Implemented:** PR #450 source change exists on its feature branch only.
- **Unit-tested:** timeout/cancellation regression included in the passing Enterprise AI CI workflow on the exact PR head.
- **CI-verified:** PR #450 exact head `27403039b2fb6b81ab2ae4cd4e880a6b9c1cb818`; six required workflow categories passed (Enterprise CI, Rust dependency audit, CodeQL, customer-hosted HTTP adapter, SBOM, security watch).
- **Integration-verified / Device-verified / Release-ready:** not established.


## Live follow-up — 6 December 2026, 20:10 IST

### Current exact-head evidence
- PR #450 current code head `d34e35728799ca75276faa4df0bd5d18b3725acc`: all six returned workflow runs completed successfully (Enterprise CI, customer-hosted HTTP adapter, Rust dependency audit, CodeQL, SBOM and security watch). It remains draft/unmerged; no production anchor provider, deployment, key custody or customer rollback drill is configured.
- PR #447 code head `d85c1a729e49fd720d96f4db6526bae382e48271`: all eight returned workflow entries succeeded, with security watch appearing twice. Independent SQL/RLS/idempotency review is still required.
- PR #448 code head `6d81c39d8a59a364c985dda5b730a5ce327f3f84`: six workflow runs succeeded. This remains an async membership interface/fake-backed test foundation, not a production OIDC/JWKS verifier or PostgreSQL membership repository.
- PR #449 has been renumbered to migration 0023 after #447 took ownership of 0022. The PR description reports checks running on the updated branch; prior-head checks are not evidence for the new commit. Merge only after #447 is merged/reviewed and the combined PostgreSQL 16/17 migration chain passes on the resulting main history.

### Transaction-boundary architecture inspection
- The current customer-hosted router workspace has Axum, Tokio and getrandom dependencies but no PostgreSQL driver/pool. It is a router library, not a deployable server: there is no listener/composition root.
- The current HTTP service port is synchronous. In the policy crate, `OperatorOverviewRepository::load_tenant_overview` and `OperatorAuditSink::append` are synchronous. `OperatorControlPlane` verifies the session, loads the tenant overview, validates it and then appends a separate audit event. The current interface does not let one transaction own tenant-context setup, repository operation and audit append.
- Do not bolt on a standalone SQL audit sink and call it a production transaction boundary. That would not atomically bind the service decision and audit record and could block the async HTTP runtime. A real adapter needs a transaction-scoped async service/repository contract, a verified-principal-derived tenant context, commit-before-success semantics, cancellation-safe rollback and pool-reuse isolation tests.
- Required adversarial tests before enabling the production adapter: alternating tenant A/B on reused pooled connections; unset/invalid tenant context; rollback after partial work; cancellation during query/append; connection loss before commit; retry/idempotency after ambiguous commit; audit append failure; and proof untrusted clients cannot obtain the runtime DB credential or direct database network access.
- The next code-owned slice is the async transaction contract and service composition design. A concrete SQLx/customer pool adapter must follow only when the target database/runtime configuration and migration/test environment are specified. Until then this is an explicitly recorded architecture blocker, not an implementation claimed complete.

### Safety decision
The five-second anchor timeout is a caller-side bound only. Consent and remote-execution authority remain fail-closed. Do not mark PostgreSQL transaction integration, independent rollback anchoring, production identity, key custody, deployment or device validation complete.


## P0 follow-up — async tenant-scoped audit transaction contract — 6 December 2026

Draft PR [#451](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/451), current head `9109cfd74fefacd57f25b80687bac56df42b7aa2`, adds a provider-neutral async transaction factory and tenant overview transaction port. The trusted factory receives a `VerifiedPrincipal`; transaction tenant equality is checked before query. The overview read and audit append use the same transaction, and a successful overview is returned only after commit. Repository failure is audited in that same transaction before returning an error. Audit failure, tenant mismatch and commit ambiguity fail closed.

Fake-backed tests cover commit-before-return, repository failure audit, audit-failure rollback, cancellation-triggered rollback and tenant-context mismatch. The policy crate now exposes its bounded overview validator for this host boundary.

**Exact-head CI snapshot:** Ubuntu/macOS/Windows policy tests, PostgreSQL 16/17, HTTP adapter formatting/tests/Clippy, Enterprise CI, SBOM and security watch passed. Rust dependency audit and CodeQL were still running at the latest check. Recheck the exact head before marking all CI complete. PR remains draft/unmerged; no independent review submission exists.

**Important limitation:** This is not the production PostgreSQL implementation. No SQL driver/pool, listener/composition root or runtime wiring was added, and the current synchronous `OperatorControlPlane` remains unchanged. The next step is a customer-configured async PostgreSQL adapter implementing transaction-local tenant context and cancellation-safe rollback/connection reuse, then adversarial pool, rollback, commit-ambiguity and audit-failure tests. Remote execution remains disabled.
