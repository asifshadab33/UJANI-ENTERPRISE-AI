# UJANI Consolidated Master Backlog — Enterprise AI

**Live reconciliation:** 27 November 2026. Default branch `main` at `da1f994843d650d61aaa6059852da7fc2dfcb453`. This is an implementation/evidence snapshot, not a production-readiness claim.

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
   - **Compatibility blocker confirmed 10 Dec:** the v2 JSON Schema blob is byte-identical in Public and Enterprise (`6f1d5a6dd3b70a4b5e78203a20a67b71ed35a489`), but Enterprise `crates/ujani-enterprise-policy/src/model_inventory.rs` still declares `MODEL_RUNTIME_INVENTORY_SCHEMA_VERSION = 1` and its typed `ModelRuntimeInventory` omits the v2 `collection_context` contract; its regression fixture explicitly rejects a v2-shaped payload. The v2 wire contract is therefore shared, but Enterprise's typed matcher is not yet a v2 consumer. Do not connect v2 device reports to the v1 matcher or claim end-to-end model inventory. Next safe implementation is a parallel, separately validated v2 typed model/projection plus compatibility tests, then authenticated tenant-scoped persistence; preserve the v1 API until coordinated migration.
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


## Live engineering reconciliation — 10 December 2026 (afternoon)

**Enterprise main at reconciliation:** `1d686bb0edf25c2091cbbf1e60258cc0b52b5119`.

### Merged implementation

- **PR #451** merged at `0a208447f121de7c785bde2bfe08471314944eb1`: async tenant-scoped audit transaction boundary. This is an injected transaction/repository contract, not a production PostgreSQL service composition.
- **PR #455** merged at `c5ba8056d1aee7160c74d1fbcd72ec84fcf3ec8a`: least-privilege OIDC membership resolver contract. It is not live customer OIDC/JWKS deployment or authoritative production membership storage.
- **PR #453** merged at `36a7250b7a04459cf68b61ef8063eef82398f8b6`: inventory evidence freshness ceiling.
- **PR #460** merged at `ecf3c407ea59fa922f999887dbaa54c6af00493e`: rollback behavior under audit/commit cancellation.
- **PR #466** merged at `1d686bb0edf25c2091cbbf1e60258cc0b52b5119`: ordered audit/runtime-role migration chain restored on current main.
- The anti-rollback provider timeout/cancellation implementation from the closed unmerged #462 is present on current main (`apps/control-plane/src/consent_anchor.rs` contains `await_anchor_provider` and `ANCHOR_PROVIDER_TIMEOUT`). The provider remains an injected contract; no selected customer trust provider or production independent anchor is claimed.

### Current draft PRs and exact-head evidence

- **PR #468** remains draft/open, current head `034a880bee862129860a918bca039deb311b4966`, six commits ahead of main and zero behind. It ports the customer-lab evidence manifest validator onto post-migration main, carries the invalid-clock fail-closed guard, and now caps evidence records at the number of required controls before verifier calls. The new cap has a negative regression test. Security watch passed; CodeQL, SBOM, Rust dependency audit and Enterprise CI were running/queued on this exact head at the latest poll. Earlier green checks on the previous head do not validate the new record-cap commit.
- **PR #469** is the fresh-main replacement for stale draft #463. Current head `ce9b586d224fb8c3f68245370728fc0245e2f5b3`, based directly on main. It adds coverage for response headers on success, unauthenticated, not-found and service-error routes, and documents that HSTS must be configured by the trusted TLS terminator. Its Enterprise CI, HTTP adapter tests, Clippy/dependency audit, CodeQL and SBOM were running; security watch passed. Do not merge until exact-head checks complete.
- **PR #463** remains open but its branch is two commits ahead/four behind current main. Its unique test/comment changes were ported to #469; keep it out of integration and close as superseded after #469 passes.
- **PR #464** and **#462** are closed unmerged. #464's invalid-clock guard was carried into #468; #462's provider timeout implementation is present on current main as noted above.

### Remaining blockers and safety boundary

- Issue #353 remains open: production customer-selected OIDC/JWKS configuration, live issuer/audience/claim validation, authoritative membership lookup, service-owned PostgreSQL pool/transaction adapter, verified-principal-derived transaction-local tenant context, and real-provider adversarial pool-reuse/cancellation tests remain required.
- Issue #356 remains open: customer-administered independent monotonic trust service, durable pending/anchored checkpoint state, protected signer/key custody and rotation/revocation, replay/fork/rollback and outage recovery tests remain required. A local hash/HMAC chain or same-host database is not an independent anchor.
- A real HTTPS composition root, TLS termination, secret/key lifecycle, production audit sink that reports success only after commit, backup/restore, monitoring, incident response, independent penetration review and customer lab sign-off remain external/integration work.
- Remote worker execution, lease dispatch, autonomous containment and Collective Defence mutation remain disabled.

### Current state and next execution order

- Current GitHub search snapshot: **10 open Enterprise PRs**; this is not a merge-ready count.
- Finish exact-head CI for #468 and #469; investigate any failures. Close #463 only after #469 is green. Review the manifest verifier contract and the response middleware against current main before merge.
- Then implement the production database/audit adapter only against an explicit customer deployment/provider decision; continue the independent anchor and key-custody design without enabling remote execution.
- Enterprise remains pre-alpha and is not production-ready for remote execution or a worker pilot.


### CI follow-up after register branch creation

- Enterprise #468 head `034a880bee862129860a918bca039deb311b4966` exposed two failing readiness tests on macOS and Windows. The new record-count cap caused duplicate/unknown-control fixtures to exceed the maximum before reaching their intended assertions. Test fixtures were corrected to keep those cases within the maximum while preserving a separate oversized-manifest test. Corrected head: `dcc5a4a04d918e728b188730fa92813199e93ef6`; exact-head CI has not yet reported runs at this SHA. Previous failures remain recorded; no green claim is made.
- Enterprise #469's first current-main head failed only rustfmt because of two extra blank lines at EOF. Corrected head: `7ce0a82019b873d1a16736f58ce01180d5b257d9`. Its fresh exact-head workflow set is pending/queued; the prior HTTP test job passed but its formatting step failed on the superseded SHA.


### Latest exact-head status — Enterprise #468 and #469

- #468 current head `dcc5a4a04d918e728b188730fa92813199e93ef6`: Enterprise CI (including Windows/macOS/Linux policy tests and PostgreSQL 16/17 tenant isolation) passed; SBOM and security watch passed. CodeQL and Rust dependency audit remained in progress.
- #469 current head `7ce0a82019b873d1a16736f58ce01180d5b257d9`: Enterprise CI across Windows/macOS/Linux and PostgreSQL 16/17 passed; customer-hosted HTTP adapter tests and SBOM passed; security watch passed. CodeQL and Rust dependency audit remained in progress.
- Both PRs remain drafts pending those final security checks and review. No merge has occurred.


### Enterprise review-readiness transition

- PR #468 is now **ready for review** at `dcc5a4a04d918e728b188730fa92813199e93ef6`. Exact-head Enterprise CI (Windows/macOS/Linux policy suites and PostgreSQL 16/17 isolation), CodeQL, Rust dependency audit, SBOM and security-sensitive change watch all passed.
- PR #469 is now **ready for review** at `7ce0a82019b873d1a16736f58ce01180d5b257d9`. Exact-head Enterprise CI, PostgreSQL 16/17 tenant isolation, customer-hosted HTTP adapter tests, CodeQL, Rust dependency audit, SBOM and security-sensitive change watch all passed.
- Stale draft PR #463 was closed unmerged as superseded by #469; it was two commits ahead/four behind current main and its only unique response-header test/comment changes are in #469.
- Neither PR was merged. They are small, independently scoped review candidates; no production deployment is implied.


### Verified Enterprise integration — 10 December 2026

- **PR #469 merged** at `344de4b33e45932c9566bc61f90cc97950ecd44a` after all exact-head checks passed: Enterprise CI on Windows/macOS/Linux, PostgreSQL 16/17 tenant isolation, customer-hosted HTTP adapter tests, CodeQL, Rust dependency audit, SBOM and security watch.
- **PR #468 merged** at `3f1664d0e7aba7bbe8a42d5ca7270f16e3bd4ad9` after all exact-head checks passed: Enterprise CI on Windows/macOS/Linux, PostgreSQL 16/17 tenant isolation, CodeQL, Rust dependency audit, SBOM and security watch. The earlier macOS/Windows readiness fixture failures were corrected before the passing head.
- Stale PR #463 remains closed unmerged as superseded by #469. No production listener, customer identity provider, production PostgreSQL adapter, or independent anchor was added by these merges.
- The merge commits did not expose a separate post-merge push workflow/status in the connector snapshot; the recorded green evidence is the exact PR-head CI immediately before merge. Continue mainline integration checks on the next code batch.
