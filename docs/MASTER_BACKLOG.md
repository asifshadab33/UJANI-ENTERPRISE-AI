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

## Live evidence refresh — 9 December 2026 (late run)

This update supersedes the 27 November snapshot above where the live repository has advanced. It is evidence tracking, not a production-readiness declaration.

### Current baseline

- Enterprise main: c5ba8056d1aee7160c74d1fbcd72ec84fcf3ec8a.
- Public AI main: 0b6307ec8c9a80da4cabc4b501c31bd71ca4f02a.
- Enterprise main push CI, customer-hosted HTTP adapter, SBOM, CodeQL and RustSec passed on the exact main SHA. Public main push CI, SBOM, IPC policy/manifest parity and CodeQL passed on its exact main SHA.
- Shared task-contract v1 and model/runtime inventory v2 remain byte-identical across both main branches (see canonical Public docs/ENGINEERING-AUDIT-REGISTER.md); no shared schema change is required by this refresh.

### Enterprise PR status

| PR | Exact head | Evidence / disposition |
|---|---|---|
| #453 | ad0ef205684d55ae341f2b48bd6b2d2593a4741d | Base matches current main and GitHub reports mergeable; exact-head CI could not be retrieved in this refresh. Not marked CI-verified here. |
| #458 | e7d808de205906b0eccaae337ca6916d6aa77fcd | Enterprise CI, customer-hosted HTTP adapter, SBOM, CodeQL, RustSec and security watch passed on this head. Base is stale versus current main; rebase/revalidate. |
| #460 | 40126b589ef114a8438d409cc54b9098eca8a9cc | Added audit-append and commit-cancellation rollback regressions in apps/control-plane/src/tenant_transaction.rs. HTTP adapter, SBOM, CodeQL, RustSec and security watch passed. The first Enterprise CI attempt had its macOS policy-test job cancelled. Failed-job rerun attempt 2 completed successfully: macOS, Ubuntu, Windows and PostgreSQL 16/17 jobs all passed. HTTP adapter, SBOM, CodeQL, RustSec and security watch also passed on this exact head. Marked ready for independent review; no submitted review recorded. |

PR #451 is closed/merged; its tenant-scoped async transaction boundary is provider-neutral. It does not supply a live PostgreSQL pool/transaction adapter or production service composition. PR #455's membership resolver is merged, but does not prove a complete OIDC discovery/JWKS/login/session lifecycle.

### Remaining P0/P1 — ordered

1. P0 #353: implement a production customer-hosted identity adapter and service composition that derives tenant/role only from verified server-side identity, then binds the principal to one service-owned PostgreSQL transaction. Customer IdP selection and deployment configuration are external inputs; use a disposable test IdP for automated conformance only.
2. P0 #356: implement an independently administered monotonic compare-and-append checkpoint provider, receipt verification and rollback/recovery tests. A local hash chain or KMS/HSM alone is not an independent anti-rollback anchor.
3. P0 admission/leases: integrate authenticated device trust, individual owner consent AND administrator approval, replay-resistant telemetry, capacity reservation, lease lifecycle, expiry/revocation, cancellation and durable receipts atomically. Preserve fail-closed behavior.
4. P1 model inventory: complete authenticated enrolled-device-only v2 intake and tenant-scoped operator read projection; expose only privacy-minimised metadata with evidence source/confidence/freshness. No prompts, private files or employee activity.
5. P1 operations: customer-hosted migrations, backup/restore, crash/power-loss recovery, observability and operator UI backed by live service data. Continue labeling demos/simulations honestly.

### Safety and status

- Remote worker execution, model distribution and Collective Defence actions remain disabled.
- No production OIDC provider, independently administered anchor, production key custody, OS worker isolation or customer deployment/recovery test is verified.
- CI evidence is exact-head only. No PR merge, branch deletion or release publication occurred in this refresh.



## 10 December 2026 — daily Enterprise integration and regression pass

### Current baseline

- Enterprise `main`: `c5ba8056d1aee7160c74d1fbcd72ec84fcf3ec8a`.
- Public `main`: `0b6307ec8c9a80da4cabc4b501c31bd71ca4f02a`.
- Shared task-contract v1 is byte-identical on both current main branches (blob `566a0d72babd58636a3ef40e55b5c44168776522`). The existing schema is the correct integration point; no new shared schema or repository is required.
- The previous Enterprise and integration automation results were reviewed before this pass. #460 cancellation rollback tests and #453 freshness-ceiling fix already exist; no duplicate code was created.

### Exact-head Enterprise PR status

| PR | Head | Exact-head workflow evidence | Decision |
|---|---|---|---|
| #453 | `ad0ef205684d55ae341f2b48bd6b2d2593a4741d` | Enterprise CI, customer-hosted HTTP adapter, PostgreSQL policy tests, CodeQL, SBOM, RustSec and security watch passed. | Current-main base and mergeable; no submitted independent review. Await review. |
| #450 | `842a5c5b7b1234f088fc58c1474e1f528b2540e8` | Enterprise CI, HTTP adapter, CodeQL, SBOM, RustSec and security watch passed. | Stale base and draft; rebase/review required. |
| #458 | `e7d808de205906b0eccaae337ca6916d6aa77fcd` | Enterprise CI, HTTP adapter, CodeQL, SBOM, RustSec and security watch passed. | Stale base and draft; rebase/review required. |
| #460 | `3c0c17a660b2b10ccad49bc59d22119e8b5f3eca` | Adds rollback regressions for audit-append/commit cancellation plus new begin-timeout and caller-cancellation tests proving the pending factory future is dropped. Latest exact-head state: security watch passed; HTTP adapter, RustSec, CodeQL and SBOM are in progress; Enterprise CI is queued. The predecessor `40126b5…` passed all exact-head workflows but does not validate the new tests. | Current-main base; mergeability is recalculating after the head update; no submitted independent review. |
| #461 | `242cdf78a207c6f38a03a3e208a68ed381f2f372` | Enterprise CI, CodeQL, SBOM, RustSec and security watch passed. | Documentation-only register PR; still draft. |

### Enterprise implementation boundaries

- PR #453 adds a hard maximum freshness policy so callers can tighten but not widen the inventory trust ceiling. It includes exact-boundary acceptance and widened-window rejection tests. No independent review is recorded; keep open.
- PR #460 now also tests timeout and caller cancellation during transaction begin, proving the service boundary drops the pending factory future. Adapter-specific connection rollback remains a provider contract and cannot be proven without the production PostgreSQL adapter. The earlier `40126b5…` head passed, but the new `3c0c17a…` head is queued for fresh CI. This is not a production database adapter or deployed service.
- The main-branch identity boundary still uses injected verifier and membership interfaces. No customer-selected OIDC discovery/JWKS/login implementation or customer production identity deployment is present.
- Issue #353 remains open: production authenticated service composition and DB pool/transaction boundary are not established.
- Issue #356 remains open: no separately administered monotonic compare-and-append trust provider or restore/rollback drill is established.

### Ordered Enterprise P0/P1

1. P0 #353: implement customer-selected OIDC/JWKS adapter and service composition only with a real issuer/configuration; keep tenant and role derived exclusively from verified server identity and bind to a service-owned PostgreSQL transaction.
2. P0 #356: implement independent monotonic checkpoint provider in a separate trust domain; add fork/replay/restore/recovery tests. Requires provider/customer deployment choice and credentials for production validation.
3. P0 lease/admission: bind enrolled-device identity, owner consent AND admin approval, replay-resistant telemetry, capacity reservation, expiry/revocation, cancellation and durable receipt into one transaction.
4. P1 inventory: authenticated enrolled-device-only v2 ingestion and tenant-scoped read projection, with source/confidence/freshness distinctions and no private prompts/files.
5. P1 operations: production migrations, service health/observability, backup/restore and customer-hosted deployment evidence.

### Safety status

Remote worker execution, model distribution and Collective Defence mutations remain disabled. No PR was merged in this pass. No customer OIDC, production PostgreSQL service, KMS/HSM, independent anchor, OS worker isolation or customer deployment was validated. Enterprise remains pre-alpha and not production-ready for remote execution.


## 10 December 2026 — exact-head cancellation review follow-up

- Enterprise PR [#460](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/460) advanced to head `29207890c2a52f891b4d3f6986fdebf0021de91f`. The CodeRabbit finding on cancellation tests was addressed: all spawned-task abort paths now assert the JoinError is cancelled, and the audit/commit/begin cancellation tests use a 60-second operation timeout while the test controls and observes the pending stage before aborting. The deliberately stalled-begin timeout test retains its 1-second timeout.
- On this exact head, the security-sensitive change watch passed; Enterprise CI, HTTP adapter, RustSec, CodeQL and SBOM were pending at the latest refresh. Predecessor head `3c0c17a...` green results do not validate `29207890...`.
- PR #460 still needs fresh exact-head workflows and independent review. Tests cover the provider-neutral transaction contract only; no production PostgreSQL pool/connection adapter or customer deployment is proven.
- PR #453 remains current-main based with green exact-head checks but no independent review. Keep it open pending review.
- Issues #353 and #356 remain P0 blockers: customer-selected authenticated OIDC/service composition and independently administered monotonic checkpoint provider are not available in this environment. Keep remote execution, model distribution and Collective Defence mutations disabled.
- No merge, branch deletion, customer credential use or remote-execution enablement occurred.


## 10 December 2026 — Enterprise P0/P1 continuation

- PR [#460](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/460) latest head is `03b7f4d9d27cd2f2701ae5c304fadf6210a9ba95`. Its prior head `29207890...` failed HTTP-adapter test workflow: four cancellation tests did not reliably prove cancellation because the attempted timeout extension accidentally passed `60_000` as the trusted server clock, and one load test aborted after only one scheduler yield. Corrected by introducing a private timeout-injected transaction-flow seam, propagating the explicit test timeout through begin/load/audit/commit, keeping test clock at 1,000, and waiting for the pending load/audit/commit stage before abort. All four abort paths assert the JoinError is cancelled. Fresh exact-head workflows for `03b7f4d...` were not yet reported at this refresh; do not carry forward earlier results.
- Fresh-main PR [#462](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/462), head `f51df11b490b493170f95b5061c310848683fbe9`, ports a five-second fail-closed timeout for customer-operated consent-anchor compare-and-append; SBOM and security watch passed, while Enterprise CI, HTTP adapter, RustSec and CodeQL were pending/in progress at latest refresh. This is not a provider implementation; remote commit ambiguity still requires same-key/same-checkpoint idempotent retry and verified receipt.
- Fresh-main PR [#463](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/463), head `72b4751e3955a9a2dbec53c656a272ad800e8a65`, adds response-header coverage for success, 401, 404 and service-error responses and documents HSTS at the trusted TLS terminator; SBOM and security watch passed, HTTP adapter and RustSec were in progress, Enterprise CI and CodeQL queued at latest refresh.
- #460, #462 and #463 remain unmerged and require exact-head green checks plus independent review. Stale predecessors #450 and #458 are not merge candidates; no duplicate changes are to be merged.
- Issues #353/#356 remain externally blocked on customer-selected OIDC/authenticated service composition, production transaction adapter, independently administered monotonic anchor provider and restore/rollback drill. Remote execution and other mutating fleet actions remain disabled.


## 10 December 2026 — register correction after new PR runs

- Enterprise #460 exact head `03b7f4d9d27cd2f2701ae5c304fadf6210a9ba95`: fresh workflows were queued/in progress after correcting the prior head's cancellation-test failure. No exact-head pass is claimed yet. Test seam now preserves production timeout and allows tests to hold begin/load/audit/commit pending with a valid server clock.
- Enterprise #462 exact head `f51df11b490b493170f95b5061c310848683fbe9` passed all six workflows and is ready for independent review; automated full review requested. No human independent review or merge recorded.
- Enterprise #463 latest head `176266b49032281da4d4691823b4a31d5894666d` is a formatting-only correction after the previous head failed `cargo fmt --check`; fresh exact-head workflows are queued/pending. No predecessor results carried forward.
- Enterprise backlog refresh PR #461 carries these updates on its docs branch; its own checks were queued/in progress. The default-branch backlog has not changed until this documentation PR is reviewed and merged.


## 10 December 2026 — latest Enterprise CI snapshot

- PR #460 latest head `7153c72698d9d7774b220d92f42fa234daa1a6f8`: RustSec and SBOM were in progress; Enterprise CI, HTTP adapter, CodeQL and security watch queued at latest refresh. Predecessor `03b7f4d...` failed only rustfmt; `29207890...` had the previously documented four cancellation-test failures. No exact-head pass claimed yet.
- PR #462 head `f51df11b490b493170f95b5061c310848683fbe9`: all six exact-head workflows passed, including the post-ready security-watch rerun. Ready for independent review; CodeRabbit review quota reached and no independent review/merge recorded.
- PR #463 head `176266b49032281da4d4691823b4a31d5894666d`: HTTP adapter, RustSec, SBOM and security watch passed; CodeQL in progress; Enterprise CI queued. Draft/unmerged.
- PR #461 is the live backlog update branch; its own workflows remain queued/in progress. Default-branch backlog remains unchanged until review/merge.


## 10 December 2026 — transaction cancellation regression formatting correction

- Enterprise PR #460 head `e3c9b4c55937ce37853a91b5cf26ec921a011f2c` fixes the exact `cargo fmt --check` differences reported on predecessor `7153c726...` in `tenant_transaction.rs` (timeout expression and audit append formatting). Predecessor's Enterprise CI, HTTP adapter, CodeQL, SBOM, RustSec and security-watch status had passed except the HTTP adapter formatting gate. Fresh exact-head CI is required; no pass yet.
- The earlier cancellation tests' behavioral failures on `29207890...` remain corrected by the private timeout-injected test seam and deterministic pending-future drop probes. The latest head still needs passing test execution.


### Follow-up exact-head CI progress — 10 December 2026, 09:15 IST

- Enterprise #460 head `e3c9b4c55937ce37853a91b5cf26ec921a011f2c`: HTTP adapter formatting/test job passed; its dependency audit remained in progress. In Enterprise CI, macOS and Windows policy test jobs passed; Ubuntu and PostgreSQL 16/17 tenant-isolation jobs remained in progress. SBOM, CodeQL and RustSec were in progress/queued; security watch passed. No full pass claimed.


## Additional implementation evidence — 10 December 2026

- PR #460 transaction cancellation/rollback tests: exact head `e3c9b4c55937ce37853a91b5cf26ec921a011f2c`; all returned exact-head workflows completed successfully, including Enterprise CI, HTTP adapter, Rust dependency audit, SBOM, CodeQL and security watch. The tests prove the provider-neutral cancellation/rollback contract, not a production PostgreSQL pool adapter.
- PR #463 HTTP response security-header regression: exact head `176266b49032281da4d4691823b4a31d5894666d`; all six returned exact-head workflows completed successfully (Enterprise CI, HTTP adapter, Rust dependency audit, SBOM, CodeQL and security watch). HSTS remains a trusted TLS-terminator responsibility.
- PR #464 hardens the canonical customer-lab evidence validator: reject invalid clock inputs (including bool/float/string/zero/negative) and fail closed without raising; regression tests added. It is stacked on PR #452's branch `feat/canonical-customer-lab-evidence-20261207` to avoid duplicating that not-yet-merged feature. Head `593288c5a182f1c35c13738ccf3d34505476ca9b`; exact-head workflows had not yet appeared at this register update.
- No production OIDC/JWKS adapter, PostgreSQL repository/pool integration, protected key custody, external monotonic anchor or customer deployment is claimed. Remote execution and Collective Defence remain disabled.


## 10 December 2026 — late exact-head integration and dependency audit

Snapshot: GitHub open-PR search returned 17 Enterprise open PRs. This is an open-PR inventory, not a merge-ready count.

### Merged foundations confirmed

- Enterprise PR [#451](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/451) merged at `0a208447f121de7c785bde2bfe08471314944eb1`. It adds the asynchronous tenant-scoped operator overview transaction boundary, bounded transaction phases and fake-backed cancellation/rollback/audit/commit-outcome tests. It remains an interface/reference composition, not a production PostgreSQL repository, pool or customer-hosted service.
- Enterprise PR [#455](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/455) merged at `c5ba8056d1aee7160c74d1fbcd72ec84fcf3ec8a`. It adds the least-privilege OIDC membership resolver and asynchronous membership repository contract with SQL/RLS regressions. It does not supply OIDC discovery/JWKS verification, callback/state/nonce/PKCE persistence, session endpoints, concrete PostgreSQL repository/pool, deployable service composition or live customer IdP integration.

### Exact-head open PR evidence

- PR [#460](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/460), head `e3c9b4c55937ce37853a91b5cf26ec921a011f2c`: Enterprise CI, HTTP adapter, Rust dependency audit, CodeQL, SBOM and security-sensitive change watch passed. Adds deterministic cancellation/rollback tests for audit append and transaction commit. Open, non-draft; independent review and combined-current-main validation still required.
- PR [#462](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/462), head `f51df11b490b493170f95b5061c310848683fbe9`: Enterprise CI, HTTP adapter, Rust dependency audit, CodeQL, SBOM and security-sensitive change watch passed. Bounds anti-rollback provider wait to five seconds and fails closed on timeout. Timeout cannot determine whether a remote provider committed before response loss; retry must use the same idempotency key and identical checkpoint. No production anchor provider is supplied.
- PR [#453](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/453), head `ad0ef205684d55ae341f2b48bd6b2d2593a4741d`: Enterprise CI, PostgreSQL/HTTP adapter checks, Rust dependency audit, CodeQL, SBOM and security-sensitive change watch passed. Prevents callers widening the model-inventory freshness ceiling.
- PR [#463](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/463), head `176266b49032281da4d4691823b4a31d5894666d`: Enterprise CI, HTTP adapter, Rust dependency audit, CodeQL, SBOM and security-sensitive change watch passed. Draft response-header regression on current base. Older PR #458 has overlapping HTTP header tests; reconcile the patch and base relationship before retaining both.
- PR [#464](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/464), head `593288c5a182f1c35c13738ccf3d34505476ca9b`: adds positive-integer clock validation and regression tests for invalid readiness clocks. No pull_request or push workflow runs were found for this exact head at audit time; treat as implemented but not CI-verified.
- PR [#461](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/461), head `60f48ae2c0a6c41cf6e38b0e597fc29a09f3073d`: backlog refresh CI, CodeQL, SBOM, Rust dependency audit and security watch passed. This addendum is recorded on the documentation PR branch, not yet Enterprise main.

### Enterprise blockers and integration sequence

- Issue #353 remains open: customer-hosted HTTPS/OIDC service composition, verified server-side identity-to-tenant binding, concrete service-owned PostgreSQL pool/repository, cancellation-safe transaction cleanup, concurrent tenant pool reuse tests and real customer IdP/PostgreSQL deployment evidence remain absent.
- Issue #356 remains open: separately administered monotonic compare-and-append provider, independently verifiable receipts, durable pending/anchored checkpoints, rollback/fork/outage/recovery drills and key rotation remain absent. #462 bounds wait time but does not implement the provider.
- #460, #462 and #453 touch independent code areas and each has green exact-head hosted checks, but do not merge without independent review and current-main combined validation. Keep remote execution, lease dispatch and Collective Defence actions disabled.
- #458/#463 HTTP security-header tests and #447/#449 older transaction/role branches require base reconciliation after #451/#455 merges. Avoid carrying stale duplicate implementations forward.


### Enterprise late duplicate and stacked-branch reconciliation

- Duplicate cleanup: Enterprise PR [#458](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/458) was closed unmerged as superseded by [#463](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/463). Comparing both heads against current main showed the only remaining #458 delta was the same response-security-header test in `apps/control-plane/src/lib.rs`; #463 carries it on current main and its exact-head six-workflow set passed. Older #458 lockfile/schema changes are already in current main after identity integration. No code merge occurred.
- Open-PR inventory after duplicate cleanup: 16 Enterprise PRs and 32 Public PRs. Counts are search snapshots, not merge-ready counts.
- PR [#464](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/464) is based on draft PR #452's branch `feat/canonical-customer-lab-evidence-20261207`, not main. The CI workflow's pull_request target branches do not include this stacked branch, so no exact-head workflow or combined status was found for #464. Parent PR #452 head `94b6474868d155e53ca07fe4f7282f3ec86a4ba3` passed six workflows, but its branch is 3 commits behind and diverged from current main `c5ba8056d1aee7160c74d1fbcd72ec84fcf3ec8a` (8 commits ahead, 3 behind). Keep #452/#464 draft and unverified as a combined current-main candidate until the parent is reconciled and the clock fix is validated on a CI-triggering base.


### Fresh-main customer-lab readiness port

- Draft PR [#465](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/465), head `2708694a679c54c1daf981755558c0fd7c216bc6`, ports the customer evidence-manifest validator, tests, example manifest and pilot-gate docs onto current `main`. It preserves the current main OIDC/tenant deployment section, carries forward #464's invalid-clock fail-closed guard, and omits lockfile changes because both lockfiles were byte-identical to current main.
- Exact-head validation has started; at first poll CodeQL and Rust dependency audit were queued. No CI pass is claimed yet. Keep #465 draft pending full exact-head CI and independent review.
- PRs #452 and #464 remain open temporarily until #465's current-main validation is complete. If #465 fully preserves their unique changes and passes, close the stale/stacked branches as superseded; do not merge them separately.


### Current-main ordered migration integration candidate

- Draft PR [#466](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/466), head `db3007d8146f7a9cdedaf9e256584e7bf2ec380f`, ports migrations 0022 and 0023 from the stale #447/#449 branches onto current main, preserves the already-merged 0024 resolver, updates CI to apply 0021 → 0022 → 0023 → 0024, and adds static validator checks for SQL invariants and step order. Exact-head CI, CodeQL, SBOM, dependency audit, HTTP adapter and security-watch workflows were queued at first poll. GitHub reports the branch mergeable against main; this is not a merge approval.
- PRs #447 and #449 remain open until #466's exact-head PostgreSQL 16/17 CI and SQL/security review pass. Their older exact-head workflow sets passed, but they were three commits behind and diverged from current main. Do not merge either stale branch.
- Draft PR #465 is the current-main customer-lab evidence-manifest port. Its exact-head CodeQL, dependency audit, SBOM, security watch and CI are being checked; #452/#464 remain open until the fresh-main port passes.


### Additional verified Enterprise merges and anchor rebase

- PR [#453](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/453) merged at `36a7250b7a04459cf68b61ef8063eef82398f8b6`: callers cannot widen the model-inventory freshness ceiling; exact-head CI/CodeQL/SBOM/dependency audit/adapter checks passed.
- PR [#460](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/460) merged at `ecf3c407ea59fa922f999887dbaa54c6af00493e`: adds deterministic timeout/cancellation rollback tests around transaction begin/load/audit/commit boundaries. Production PostgreSQL transaction adapter remains unimplemented.
- PR [#462](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/462) was not merged after the main base advanced; it is two commits behind. Its only remaining delta was `apps/control-plane/src/consent_anchor.rs`, now ported to fresh-main draft PR [#467](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/467), head `4fec4ed4c5d2e7d0b92e6021f6fcff115dccf5ed`. Exact-head workflows were not yet visible at first poll. Keep #462 open until #467 passes and then close it as superseded.

- PR #466 first CI run exposed a validator-fixture mismatch, not a SQL or PostgreSQL failure: the validator expected the phrase `trusted service cannot assume ujani_runtime`, while the existing SQL regression correctly emits `trusted service cannot assume runtime role`. Corrected the validator marker at `b3776e1f0e0c205101c7ebbd0debcaf42c3f36a2`; this exact head is awaiting its rerun. Earlier PostgreSQL 16 and 17 migration jobs both passed; the Ubuntu policy job stopped at the static validator before later steps.


### Exact-head status refresh — 10 December, later poll

- PR #465 predecessor head `2708694a679c54c1daf981755558c0fd7c216bc6` completed Enterprise CI, PostgreSQL 16/17 tenant-isolation jobs, CodeQL, Rust dependency audit, SBOM and security-sensitive change watch successfully. It is still based on the older `c5ba8056...` main snapshot and currently reports non-mergeable after main advanced; it will be re-ported after #466's migration/doc integration to avoid overlapping deployment-document edits.
- PR #466 corrected head `b3776e1f0e0c205101c7ebbd0debcaf42c3f36a2` has a fresh exact-head workflow set. The predecessor head's PostgreSQL 16/17 jobs passed; its Ubuntu static validator failed only because the expected error string did not match the SQL test's existing message. The validator marker was corrected. The corrected head's CI/CodeQL/dependency/SBOM/adapter checks are queued or running; no green claim for this corrected head yet.
- PR #467 head `4fec4ed4c5d2e7d0b92e6021f6fcff115dccf5ed`: CodeQL and SBOM passed, security watch passed, Rust dependency audit is in progress and Enterprise CI/HTTP adapter are queued. It remains draft.


### Anchor-timeout current-main validation complete

- Draft PR [#467](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/467), head `4fec4ed4c5d2e7d0b92e6021f6fcff115dccf5ed`, passed exact-head Enterprise CI, customer-hosted HTTP adapter, Rust dependency audit, CodeQL, SBOM and security-sensitive change watch. It is a current-main single-file port and remains draft pending independent review.
- Older PR #462 was closed unmerged as superseded by #467; the only current-main delta was the same `consent_anchor.rs` timeout/cancellation change. No unique code was discarded.
- Current open inventory after this cleanup: 16 Enterprise / 32 Public.


### Anchor timeout hardening merged

- PR [#467](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/467) merged at `7af30026eacd32177f11530bceff2ccc0bdf9872` after all exact-head Enterprise CI, HTTP adapter, Rust dependency audit, CodeQL, SBOM and security-watch checks passed.
- The five-second timeout cancels in-flight customer anchor futures and returns fail-closed Unavailable; exact retries must reuse the same tenant/idempotency key and identical checkpoint. It does not supply the independent provider, durable pending/anchored ledger, independent receipt verification or KMS/HSM custody.
- Older PR #462 was already closed as superseded by #467. Current open inventory: 15 Enterprise / 32 Public.


### Migration sequence restored — current status

- PR #466 merged at `1d686bb0edf25c2091cbbf1e60258cc0b52b5119`. The current main migration chain now includes 0021 identity lookup → 0022 tenant-bound audit append → 0023 runtime-role ADMIN OPTION revocation → 0024 OIDC membership resolver, with PostgreSQL 16/17 CI and static validator order checks.
- Older PRs #447 and #449 were closed unmerged as superseded by #466; all unique migration/test/CI/validator changes were ported. PR #462 was closed as superseded by merged #467. PR #453 and #460 are also merged.
- PR #465's current-main predecessor head passed all exact-head CI/adapter/PostgreSQL/CodeQL/dependency/SBOM/security checks, but its branch is stale and overlaps the deployment doc updated by #466. Re-port its evidence-manifest script, tests, example JSON and documentation section onto the post-#466 main before merge; keep #452/#464 open until that fresh port validates.
- Current open PR inventory after #466 merge and #447/#449 closure: 12 Enterprise / 32 Public.


### Post-migration current-main evidence-manifest port

- Draft PR [#468](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/468), head `884e9266135959825fce1f86f862f4cf734b4571`, ports the customer-lab evidence-manifest validator, tests, example JSON and pilot-gate documentation onto current main after #466 restored migrations 0022/0023/0024. It preserves the current OIDC deployment and audit append sections and carries the invalid-clock fail-closed guard.
- The older #465 exact-head checks passed, but that branch became stale and overlapped docs after #466. PRs #452/#464/#465 remain open temporarily until #468's exact-head CI and review complete; close them as superseded if #468 preserves all unique changes and passes.
- Current open inventory: 13 Enterprise / 32 Public.


### Current PR cleanup snapshot — 10 December 2026

- Open PR search after closing superseded readiness branches #452/#464/#465 and stale migrations #447/#449, and merging #466/#467: **10 Enterprise open PRs**.
- Public open PR search after closing superseded local-state/PDF branches #602–#608: **24 Public open PRs**.
- Remaining current-main candidates: Enterprise #468 (customer evidence manifest), Public #609 (bounded local-state/cache hardening) and Public #610 (folder/updater/history/PDF operation boundaries). All remain draft pending exact-head CI and review.


### Anchor branch deduplication

- Older Enterprise PR #450 was closed unmerged after a full-file comparison against current main showed its `consent_anchor.rs` implementation was identical to merged #467; only four obsolete/redundant documentation lines differed. No unique code was discarded.
- Current open inventory: 9 Enterprise / 24 Public.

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
