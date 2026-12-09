# UJANI Consolidated Master Backlog — Enterprise AI

**Live reconciliation:** 8 December 2026. Default branch `main` at `f008dbb45f2d0138cc64872cb883aac32b58fa71`. This is an implementation/evidence snapshot, not a production-readiness claim.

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


## Live integration reconciliation — 7 December 2026

**Enterprise main:** `f008dbb45f2d0138cc64872cb883aac32b58fa71`  
**Public AI main:** `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c`

This section supersedes the 27 November snapshot above for current service-integration status. It is an evidence register, not a production-readiness claim.

### Product and deployment boundary

- Enterprise is the customer-hosted control plane. Customer identity, PostgreSQL, keys, audit retention, backups, TLS and deployment remain customer-controlled.
- Public AI remains an independently usable local-first desktop application. It is not a mandatory Enterprise node runtime or server dependency.
- Participating Enterprise computers need a separately deployable, least-privilege device component for enrolment, signed inventory/telemetry and owner consent. They may use Ollama or another explicitly supported local runtime; installing Public AI is not required.
- Public-to-Enterprise communication remains optional, explicit-consent and contract-versioned. No legacy Public peer envelope or Enterprise WorkloadManifest may be relabelled as the shared contract.
- No prompts, model contents, personal files or unnecessary user activity belong in fleet inventory.
- Remote execution, worker dispatch, model download/distribution and autonomous containment remain disabled.

### Live service composition evidence

The current `apps/control-plane` Cargo package is a library-only Axum router. Its README explicitly says it is not a deployable server. The main branch has no `src/main.rs`, no production listener/composition root, no SQLx/PostgreSQL runtime adapter and no production OIDC/JWKS verifier. The router's telemetry endpoint is registered only when a trusted host service is injected; tests use transport fakes and do not prove database ingestion.

Existing foundations on Enterprise main:
- Axum HTTP adapter with bounded request bodies, timeouts, concurrency limits, security headers, read-only overview route and optional injected telemetry route.
- Provider-neutral identity assertion and authoritative membership interfaces; OS-backed session nonce source.
- Protected session-MAC bridge to the existing integrity-key provider interface; no production key-provider configuration.
- Consent pending-checkpoint coordinator and independent monotonic-anchor contract; no production external anchor adapter.
- PostgreSQL migrations 0001–0021 for tenant-scoped records, RLS, audit chain, telemetry, inventory, dual consent, reservation/lease lifecycle, revocation and runtime-role boundaries.
- SQL scripts/CI exercise migrations and database invariants, but there is no Rust repository/connection-pool adapter that composes these migrations into a live service.
- Operator console remains a static read-only preview, not a service-backed production UI.

### Active Enterprise integration PR heads — 7 December

| PR | Exact head | Current scope / evidence |
|---|---|---|
| #453 | `079e20390ce6fdff13770b81bd45edd4445fc5ec` | Inventory freshness ceiling; six hosted workflows reported successful in its PR record; draft/unmerged |
| #452 | `b7a50342c9d1e3175695a44faa7ff8739cac1117` | Customer-lab evidence manifest; RustSec advisories require triage; draft/unmerged |
| #451 | `476157ccb8e207ed1e505282a38ceefbd066a4e2` | Async tenant transaction boundary and cancellation contract; latest head requires fresh CI; draft/unmerged |
| #450 | `14c15868893d3506ea16233b9b83bfe2de40751a` | External anchor timeout/cancellation; prior six checks passed on its recorded head; draft/unmerged |
| #449 | `252435e627ea1dc8654d9fdda1539f82bf28e709` | Runtime role delegation boundary; draft/unmerged |
| #448 | `6d81c39d8a59a364c985dda5b730a5ce327f3f84` | Async identity membership lookup; draft/unmerged |
| #447 | `d85c1a729e49fd720d96f4db6526bae382e48271` | Tenant-bound operator audit append; open, not merged |

Historical #440 readiness checklist is superseded by #452's manifest-driven evidence gate; do not create a second readiness authority. Cross-repository documentation PR #434 and Public #581 remain open and do not implement live transport.

### Public compatibility snapshot

Public main is `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c`. Shared model/runtime inventory v2 schema and reference vectors remain aligned with Enterprise. The shared Personal-to-Enterprise task-contract v1 is a draft compatibility boundary, not an enabled transport. Public's native peer protocol v2 and Enterprise WorkloadManifest v1 remain incompatible legacy formats.

Public open work includes #594 (history worker offload), #593 (folder capability snapshot), #592 (receipt metadata minimisation), #591 (IPC denial before dispatch), #590 (PDF capability reporting), #589 (read-only peer preview) and #588 (register reconciliation). These are not an Enterprise host implementation. The Public application remains independently usable.

### Ordered integration execution plan

1. **P0 — one production composition root:** add a deployable Enterprise binary and validated configuration; refuse to start serving business routes until TLS/proxy trust, identity, database, protected key provider, audit and external rollback-anchor dependencies are explicitly configured and health-checked. No insecure demo/default credentials.
2. **P0 — real customer identity:** implement the customer-selected OIDC/OIDC discovery + JWKS verification adapter with issuer/audience/state/nonce/signature/expiry/key-rotation checks; resolve immutable issuer+subject through the authoritative membership repository; bind current tenant/role from that repository. Add local test-IdP integration tests. Do not hard-code a customer's IdP.
3. **P0 — PostgreSQL runtime adapter:** implement a maintained async PostgreSQL driver/pool, separate migration and runtime roles, transaction-local `SET LOCAL ROLE ujani_runtime` and tenant context derived only from verified server principals, bounded transaction lifetime, rollback/reset-on-cancel and tenant-pool-reuse tests. Do not treat a custom GUC as authentication.
4. **P0 — authenticated device ingress:** verify device signature/key generation over exact raw bytes, then in one tenant transaction recheck trust, admin approval, owner consent generation, replay, monotonic telemetry sequence/time and capacity watermark; persist sample and minimal audit receipt atomically.
5. **P0 — atomic admission:** bind organisation approval AND current device-owner opt-in, task digest/privacy class, fresh verified capability/resource evidence, quotas, capacity reservation, replay claim, lease expiry and audit receipt in one transaction. Withdrawal/revocation must block renewal and revoke reservations before any future execution gate.
6. **P0 — protected keys and external anchor:** configure a customer-selected OS secret provider or optional KMS/HSM through existing interfaces; define rotation/revocation/recovery. Independently administered monotonic anchor must verify signed receipts; local hash/HMAC alone is insufficient.
7. **P1 — real operator data:** implement tenant-scoped model/runtime inventory read projection, reservations/leases/approvals/receipts/health APIs and connect the console to those APIs. Show unknown/stale/unverified states; no demo data presented as live.
8. **P1 — deployment/recovery:** health/readiness, metrics and redacted logs, migration runner, backup/restore, retention/compaction, crash/power-loss recovery and customer deployment manifests/runbooks.
9. **P1 — Public optional connector:** only after shared-contract integration tests and explicit consent UI; keep Public local-first and usable offline without Enterprise. Enterprise device nodes must not require Public AI.

### Verification and release labels

- Implemented means code/schema exists; it does not imply a live service.
- Unit-tested and CI-verified must name the exact tested PR head SHA.
- Integration-verified requires a real PostgreSQL service and local/customer OIDC provider, including tenant crossover, pool reuse, rollback, replay, consent withdrawal and lease concurrency.
- Device-verified requires controlled physical devices and OS runtime/resource/thermal tests.
- Release-ready requires customer-hosted deployment, recovery drills, independent security review and all trust/consent/isolation gates. No current service composition or worker lifecycle is release-ready.

### Current blockers / evidence not available in repository-only work

- No customer OIDC issuer/client registration, TLS deployment or production database credentials.
- No selected customer key-provider configuration or independent anchor endpoint/trust roots.
- No physical enrolled devices or controlled OS-isolation test environment.
- GitHub repository access permits source/PR writes and hosted workflow inspection, but this run has no local Cargo/PostgreSQL/customer-IdP execution environment. Do not claim local clippy, integration or deployment tests were run.


### Exact-head workflow refresh — 7 December 2026, 17:30 IST

- Enterprise `main` CI and scheduled CodeQL are successful on `f008dbb45f2d0138cc64872cb883aac32b58fa71`.
- Enterprise PR #451 exact head `476157ccb8e207ed1e505282a38ceefbd066a4e2`: main Enterprise CI, SBOM, CodeQL and security-change watch passed; the separate customer-hosted HTTP adapter workflow failed its formatting step (so tests and Clippy in that workflow were skipped); RustSec dependency audit failed. The run is not green and its logs were not available through the repository fetch interface, so no speculative fix is recorded.
- Enterprise PR #452 exact head `b7a50342c9d1e3175695a44faa7ff8739cac1117`: Enterprise CI, SBOM, CodeQL and security-change watch passed; RustSec failed. Keep the advisory visible pending dependency-path triage.
- Enterprise PR #454 exact head `aeb34c95e391c4ddcf4273dcefc71971a0375134`: CodeQL, SBOM, RustSec and Enterprise CI were still in progress at the latest poll; security-change watch passed. No final CI conclusion is claimed.
- Public `main` CI on `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c`: Rust core tests, lint, frontend build, Linux/Windows/macOS native tests, workflow lint and frontend dependency audit passed; Rust dependency audit failed. Parser fuzz smoke and CodeQL passed on the same main SHA.
- Public PR #588 exact head `5d7df66d61cc073759ec3c4ecd264afa25796188`: CI failed while CodeQL, security-change watch, installer-size audit and SBOM passed; installer preview was skipped. The failure is recorded as a dependency-audit blocker until the failing job is remediated.
- Shared model/runtime inventory v2 schema blob is identical on both current main branches: `6f1d5a6dd3b70a4b5e78203a20a67b71ed35a489`. Shared test-vector blob is also identical: `7d3bc7b6990d0572547e2312a97032f5486539a8`.

Do not merge or mark release-ready based on partial green jobs. Exact-head failures remain open work.


### Follow-up integration blockers — 7 December 2026, evening IST

This follow-up records newer exact-head evidence and supersedes earlier PR-level workflow snapshots above where the same PR has a newer head.

- Public PR #593 head `80acbbfd4f7a67bb081e5551088e005f85212622`: CodeQL, SBOM, IPC policy/manifest parity, security-change watch, Android compatibility, filesystem handle-race and installer-size checks passed; unsigned preview installer was skipped by design. The main Rust CI failed in the selected-folder source-order parser test, and RustSec failed on `serde_json 1.0.154` advisories RUSTSEC-2026-0649 and RUSTSEC-2026-0650; the advisory database specifies patched `serde_json >=1.0.157`. These are unresolved and must not be waived or hidden.
- Public parser failure: `test_selected_folder_capability_gate_precedes_native_picker_and_walk` returned no missing-guard finding where the fixture expected `process_selected_folder:pre-picker-order`. Inspect the checker/parser and fixture semantics; preserve strict fail-closed ordering rather than weakening the assertion.
- Enterprise PR #451 exact head `b9760067490bd563a88e9a780c9cb5cefbb1489c`: all six observed workflows passed, including customer-hosted HTTP adapter, Rust dependency audit, CodeQL, SBOM, security watch and Enterprise CI. This is contract/adapter test evidence, not proof of a production PostgreSQL repository or deployed service.
- Enterprise PR #452 exact head `ad087a9292b2b1451aedf8938e2a1c07211c6131`: all five observed workflows passed. The evidence manifest remains a readiness gate, not customer evidence or a production deployment.
- Enterprise PR #455 currently proposes migration `0022_oidc_authoritative_membership_resolver.sql`, but PR #447 already introduces migration 0022 and PR #449 reserves migration 0023. PR #455 must be sequenced after #447 and #449 and renumbered to 0024 (including its test script, validator, CI ordering and docs) before merge. Do not merge the competing 0022 migration.
- Current integration order: review/merge #447 after independent SQL/RLS review; merge #449 only after #447 and rerun the complete migration chain; then rebase/renumber/revalidate #455 as 0024. Keep #451/#452 separately reviewable; neither authorizes production readiness or remote execution.

No local Cargo, PostgreSQL, OIDC-provider, customer deployment or physical-device test was performed in this follow-up. No production readiness is claimed.



### Implementation and integration refresh — 7 December 2026, 20:15 IST

- Public PR #593: corrected the negative-ordering test fixture in `scripts/test_native_command_security_map.py`. The fixture previously attempted to reorder a zero-argument `require_local_operation()` string that did not exist in the sample; it now targets the actual `require_local_operation(snapshot, "file.import.selected", mode)` call. This repairs the test's ability to detect the unsafe order; it does not weaken the runtime authorization guard.
- Public fix commit: `a9c903877233f5e6a38a6028e6d17f32237ba657`. Exact-head CI was queued/in progress at the latest poll; IPC policy/manifest parity and security-change watch passed, with CodeQL, SBOM, Android and other workflows still running. The RustSec finding for `serde_json 1.0.154` remains unresolved. Do not merge until the lockfile is safely regenerated to a patched release (>=1.0.157) and the full exact-head suite passes.
- Enterprise PR #455: moved the OIDC membership resolver migration from the conflicting `0022` slot to `migrations/0024_oidc_authoritative_membership_resolver.sql`; updated CI migration ordering and the customer-hosted migration validator; removed the old `0022` file. This reserves 0022 for PR #447 and 0023 for PR #449.
- Enterprise migration-renumber commits: create `c45235eedf4c3f08736f35839e60e3a2ee4cb9b0`; CI reference update `3ada517f4b1503518cc2107cb212ac5a0fa84f4f`; validator update `4ddb3bd2f6dc6e7d8a2f5274c5e6330ac35bd7f5`; removal of old migration `f7e37b03ce7352f0fed60df2764ee82f21a5a819`. Exact-head Enterprise workflows were queued/in progress at the latest poll; no migration-chain pass is claimed.
- PRs #447 and #449 remain open and unmerged. The 0024 migration is correctly reserved by number but still depends on #447 and #449 being integrated in order and the full PostgreSQL 16/17 migration suite passing.
- No PR was merged. No local Cargo, PostgreSQL, live OIDC provider, customer deployment or physical-device test was performed. These limitations remain explicit.

Next sequence: (1) confirm Public #593 exact-head Rust tests and solve the serde_json lockfile advisory using a generated/verified lockfile update; (2) run Enterprise #455 PostgreSQL 16/17 migration and validator checks after dependency migrations #447/#449 are available; (3) continue #120 command-level authorization coverage and tenant-scoped production repository/service composition without weakening fail-closed controls.


### Parallel implementation and regression refresh — 7 December 2026, late IST

- Public PR #593 exact head `df9afd379fd535efee1a4c39c7073ca907de59d1`: corrected stale receipt-checker operation marker to `file.import.selected`; upgraded root and desktop lockfiles to patched `serde_json 1.0.157`. IPC parity, CodeQL, SBOM, Android compatibility and security watch passed; main CI, installer-size and handle-race checks were queued at latest poll.
- Public PR #591 exact head `37aef1146c00bdc1a8a9c7e33f9645801eed0286`: classified `list_task_history` as `LocalMutation` because its implementation performs retention/migration writes; corrected the contradictory scoped-read test. IPC parity, SBOM and security watch passed; remaining exact-head workflows were pending/in progress. #120 remains open.
- Public PR #592 exact head `041fdf3749bdb0fba5430bb71bcb6e2fdab921fa`: Android build was blocked by Maven Central HTTP 429 fetching Kotlin 2.3.21 artifacts; other recorded required checks passed. Rerun Android; do not alter application source to mask a repository throttle.
- Public PR #594 exact head `f57495c3a8499e10ea28d21150e6a2b39643bf47`: CI, Android, installer-size, IPC parity, handle-race, SBOM, CodeQL and security watch passed; unsigned preview installer skipped by design. Draft/unmerged.
- Enterprise PR #455 exact head `80c39d2d85737ba91ba9fcadc269411757a8fa4d`: corrected tenant-context setup in PostgreSQL identity fixtures; kept migration 0024 and aligned comments; upgraded both root and control-plane lockfiles to `serde_json 1.0.157`. Fresh exact-head workflows queued; no passing database or RustSec result yet.
- Enterprise PR #451 exact head `ba9a9c41ab6b97f7fbd9bf628ae02a9869e00b79`: fixed rustfmt failure and upgraded both lockfiles. Fresh exact-head workflows queued; no green result yet.
- Enterprise RustSec still reports three allowed unmaintained warnings (`zbus_names`, `zvariant`, `zvariant_derive`) in the prior run; those have no fixed upgrade available. Confirm the new nested-lock run before deciding the two serde_json vulnerabilities are resolved.
- Keep PRs #447/#449 open until their reviews and ordered migration checks complete. Do not merge based on old-head CI. No production service, OIDC-provider, local PostgreSQL, physical-device or deployment verification is claimed.


### OIDC resolver negative-input regression extension — 7 December 2026

- Enterprise PR #455 latest head: `8abd63e5a5afb0844946804c267abaf4c387112e`.
- Extended the PostgreSQL service-role regression to prove that immutable OIDC identity matching requires the exact issuer+subject pair, and that empty subject, control characters in either field, and values longer than 512 characters are rejected with invalid-parameter errors.
- These tests execute through the restricted service role and do not grant direct table SELECT or relax tenant RLS. The existing test also binds tenant context before fixture membership writes.
- Fresh exact-head workflows for this commit were queued/pending at the latest poll (Enterprise CI, HTTP adapter, RustSec, CodeQL, SBOM, security watch and lease-revocation regression). No pass is claimed until they complete.
- Both root and `apps/control-plane/Cargo.lock` are updated to `serde_json 1.0.157`; the earlier RustSec failure on head `1a93bc57ed28ebe53cff383fb12fd1c906971818` still scanned the old nested control-plane lockfile. The new exact-head audit must confirm that both advisory findings are gone. Three separate allowed unmaintained-crate warnings remain visible pending a future maintained dependency path.


## Daily cross-repository execution refresh — 8 December 2026 (IST)

This section records exact live GitHub evidence and corrective commits from the 8 December integration pass. It does not replace prior entries or imply production readiness.

### Current default branches
- Enterprise `main`: `f008dbb45f2d0138cc64872cb883aac32b58fa71`.
- Public `main`: `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c`.

### PR #457 validator parity correction
- Original exact head `7bfc3679c133e04b3ea1cea1e224982ad4dc8a92` failed Linux and Windows policy tests because `scripts/validate_model_runtime_inventory_schema.py` attempted to load `schemas/test-vectors/model-runtime-inventory-v2-public-local.json`, which was not present in this repository. The test was correctly exercising Public's personal-local-only descriptor; the repository was missing the fixture.
- The same head's root and `apps/control-plane/Cargo.lock` still pinned `serde_json 1.0.154`, and RustSec identified RUSTSEC-2026-0650 and RUSTSEC-2026-0649. Patched release is 1.0.157.
- Corrective commits on `fix/model-inventory-validator-parity-20261207`: exact Public reference vector `bc906cf1fa3bb9eccc7698b2952fd2b4cd83e2e1`; root lock `0e125037bb14c8ae12edc5d9a0cc77d8aed0bf49`; control-plane lock `960c390c82ba6c7c3383072b0f197e6a2b140802`. The two lockfile changes were compared against PR #451 and differ only in serde_json version/checksum lines.
- New head requires fresh CI and RustSec. Prior CodeQL, SBOM, security watch and PostgreSQL 16/17 success remain evidence for the prior head only; Linux/Windows validator checks failed and macOS was cancelled.
- Three allowed unmaintained dependency warnings remain for `zbus_names`, `zvariant` and `zvariant_derive`; no fixed upgrade was available in the recorded audit. Do not suppress or describe these as remediated.

### Public cross-repository findings
- Public #591's exact-head Rust core test failed because its expected classification for `list_task_history` remained `ScopedLocalRead`, while implementation correctly classifies it as `LocalMutation` due to bounded migration/retention writes. The fixture correction is commit `6da017c7f62bee0c868a1cfd83b14498b89f5e0b`; new exact-head checks pending.
- Public #593 Linux/Windows handle-race and installer jobs passed, but macOS jobs were cancelled; workflows reported failure. Retry macOS before claiming complete platform verification.
- Public #594 and #590 recorded successful hosted workflows as described in the Public register; no physical-device verification is implied.
- Public issue #120 remains open and distinct from the global dispatch gate in #591.

### Enterprise P0/P1 ownership and gates
1. #90 remains the single owner for deployable customer-hosted service composition: production listener/configuration, OIDC/JWKS verification, async PostgreSQL adapter/pool, migration/runtime roles, transaction-local tenant context, health/readiness and recovery. Do not duplicate the transaction boundary in #451.
2. #353 owns tenant DB context bound to authenticated server identity; do not treat client GUCs as identity.
3. #356 owns independently administered anti-rollback checkpoint authority; local hash/HMAC alone is not an external rollback anchor.
4. #20 owns authenticated device trust, owner/admin consent, replay-resistant telemetry and lease lifecycle. Execution remains disabled.
5. #257 owns evidence-qualified model/task matching; inventory is advisory and must not grant dispatch authority.
6. PR #452 remains the single canonical customer-lab readiness evidence manifest; superseded #439/#440 are not separate readiness authorities.

### Status discipline
- PR #451 exact head `ba9a9c41ab6b97f7fbd9bf628ae02a9869e00b79` had six passing workflows including PostgreSQL 16/17 tenant-isolation and customer-hosted HTTP adapter contract tests. It is still a provider-neutral transaction boundary, not a real production service.
- No PR merged in this pass. No deployment, customer IdP, customer PostgreSQL, KMS/HSM, external anchor, physical-device, signing or remote-worker execution test was available.
- Next: verify exact-head CI/RustSec for #457; continue #90 using only safe code-owned steps; preserve #353/#356/#20 as independent security gates; keep remote execution disabled.


### 8 December follow-up — cross-repository fixture and lockfile verification

- Confirmed the newly added Public local-only inventory reference vector is byte-identical in both repositories: SHA-1 Git blob `4847287cc164b052f9be05cc0106ecbde5743846` on both Public main and the Enterprise #457 branch.
- Confirmed both Enterprise lockfiles on PR #457 now resolve `serde_json 1.0.157`: root `Cargo.lock` and `apps/control-plane/Cargo.lock`. This is the patched version specified by both RustSec advisories found on the predecessor head.
- Current Enterprise PR #457 head: `960c390c82ba6c7c3383072b0f197e6a2b140802`. Exact-head CI is still queued/in progress: SBOM and security watch passed; CI, RustSec, CodeQL and HTTP adapter remain pending/in progress at latest poll. No green claim.
- Public PR #591 now includes a further test-only extension at head `8cc03fdb41277c4d0ad3e8e69f0953b90e7a96a2`; its exact-head workflows are queued/pending. See the Public register for details.


## 8 December Enterprise dependency and CI follow-up

- PR #457 exact head `960c390c82ba6c7c3383072b0f197e6a2b140802`: all six recorded exact-head workflows succeeded — Enterprise CI, RustSec, CodeQL, SBOM, security-sensitive change watch and customer-hosted HTTP adapter. The validator fixture is byte-identical to Public's local-only inventory vector; both Enterprise lockfiles resolve serde_json 1.0.157. This is schema/validator and CI evidence, not production ingestion.
- PR #451 exact head `ba9a9c41ab6b97f7fbd9bf628ae02a9869e00b79`: all six recorded workflows succeeded, including PostgreSQL 16/17 tenant-isolation and HTTP adapter contract tests. Still a transaction-boundary contract, not deployed service composition.
- Follow-up inspection found PR #448 (async authoritative membership boundary) and PR #452 (canonical customer-lab evidence manifest) had stale lockfiles at serde_json 1.0.154; their prior RustSec and HTTP dependency-audit workflows failed on RUSTSEC-2026-0650 / RUSTSEC-2026-0649. Reused the already-verified minimal lockfile patch from #457 rather than introducing a different dependency resolution. PR #448 root/control-plane lockfile commits: `50ad53581cabe1a9b4ae3185d39a3561ac0b1c28`, `c0e398c23f7d077acdd9dce787b86ba9f17d6bd2`. PR #452 commits: `7eb86a14be1c6f7923118399a53c695055bff5ca`, `94b6474868d155e53ca07fe4f7282f3ec86a4ba3`. All four lockfiles now resolve 1.0.157. New exact-head workflows are running; do not transfer old failures or #457 success to these heads.
- PR #450 exact head `14c15868893d3506ea16233b9b83bfe2de40751a`: six recorded workflows succeeded for bounded anti-rollback provider timeout/cancellation. This remains an injected provider contract, not proof of an independently administered production anchor.
- PR #448 and #452 remain draft. No merge, deployment, OIDC customer integration, KMS/HSM validation or worker execution is claimed. Three unmaintained zbus/zvariant warnings remain allowed and visible.

### Next sequence
1. Verify fresh RustSec and adapter CI on updated #448 and #452 heads.
2. Continue #90 only with production-service composition work that does not duplicate #448 identity, #450 anchor timeout or #451 transaction contract.
3. Preserve #353 authenticated DB identity and #356 external monotonic anchor as independent release blockers.
4. Keep remote execution disabled pending the full end-to-end trust/consent/isolation/receipt/recovery chain.


## 8 December 2026 — identity resolver privilege hardening

- PR #448 head `c0e398c23f7d077acdd9dce787b86ba9f17d6bd2`: all six exact-head workflows passed — Enterprise CI, RustSec, CodeQL, SBOM, security-sensitive change watch and customer-hosted HTTP adapter. The async membership port and timeout/revalidation tests are CI-verified; no concrete PostgreSQL repository or OIDC verifier is implied.
- PR #452 head `94b6474868d155e53ca07fe4f7282f3ec86a4ba3`: all six exact-head workflows passed, including PostgreSQL 16/17, Enterprise CI, RustSec, CodeQL, SBOM and security watch. The manifest remains a structural/evidence-verification gate; no real customer evidence is independently authenticated by this CI run.
- PR #455 adds a narrow pre-tenant resolver for exact immutable OIDC issuer+subject lookup. Extended its SQL regression test to verify the function is owned by the isolated NOLOGIN resolver role, is SECURITY DEFINER with pinned safe search_path, denies PUBLIC EXECUTE and grants EXECUTE to the service login only. Extended the static migration validator to require those privilege assertions. Corrected docs from migration 0022 to the actual migration 0024.
- PR #455 new exact head after these changes: `501c074b80e25eeb7481dd65e972bff7b19b903e`. CI is running; no pass is claimed yet. The predecessor run's macOS job was cancelled, not a code failure; current exact-head CI remains authoritative.
- The resolver remains a database integration foundation only. OIDC discovery/JWKS validation, callback/state/nonce/PKCE storage, concrete async PostgreSQL adapter, session-cookie endpoints, protected session keys and deployable listener remain unimplemented. Customer issuer/client configuration and real Keycloak/Entra test tenants are external dependencies.
- No Enterprise PR merged; main remains `f008dbb45f2d0138cc64872cb883aac32b58fa71`. Remote worker execution and Collective Defence remain disabled; no production service or customer deployment is claimed.

### Next sequence
1. Complete exact-head CI on #455, fix any actual test/SQL defects, and rerun any cancelled platform job.
2. Retry Public #592 Android APK assembly after Maven Central HTTP 429; keep this isolated from source-code regressions.
3. Continue Public #120 with the next handler-specific denial-before-side-effect test slice, without duplicating #591's global dispatch guard or #592's privacy-minimised receipt helper.
4. Continue Enterprise #90 by composing already-owned identity (#448/#455), transaction (#451), and readiness (#452) interfaces only where a concrete, independently testable adapter boundary can be delivered. Do not duplicate their contracts.
5. Keep PRs unmerged until exact-head checks, reviews and all required protections are satisfied; no production deployment, customer IdP, KMS/HSM, external anchor, device verification or remote execution is claimed.


### 8 December exact-head follow-up — OIDC resolver SQL privilege assertions

- Additional test SQL and validator commits on Enterprise PR #455: `790c609a70c0eef5ca1a2db635742e45194b0c44` adds owner/SECURITY DEFINER/search_path/PUBLIC-ACL/service-EXECUTE assertions; `552a3646a219639b830e484426238e89fa207130` adds static-validator requirements; `7aa2c0c22721d638b18b8156802e758436bfed2b` removes an ambiguous catalog alias in the SQL regression; `124942dcc70a447291ca6c88ab5f7388403bfe14` aligns the validator marker with that alias.
- Current PR #455 head is `124942dcc70a447291ca6c88ab5f7388403bfe14`. Exact-head GitHub checks have been created and are queued/in progress, including PostgreSQL 16/17 tenant-isolation, Enterprise CI, HTTP adapter, RustSec, CodeQL, SBOM and security watch. No current-head pass is claimed yet.
- The previous `501c074b80e25eeb7481dd65e972bff7b19b903e` run's green Enterprise CI and device-authority checks are predecessor evidence only after the SQL test/validator edits. Require the current `124942dcc70a447291ca6c88ab5f7388403bfe14` checks before review or merge.


### 8 December follow-up — current OIDC resolver validation status

- Current Enterprise PR #455 head is `124942dcc70a447291ca6c88ab5f7388403bfe14`. Exact-head checks are running after the SQL privilege assertions and matching static validator were finalized.
- At latest poll: Enterprise Linux tests, PostgreSQL 17 tenant-isolation, PostgreSQL 16 authority/lease regressions, and the SQL test suite passed; macOS policy tests passed; Windows policy tests, PostgreSQL 16 tenant isolation, RustSec, dependency audit, SBOM and CodeQL remained in progress. Security-sensitive change watch passed.
- The exact-head PostgreSQL 16/17 checks are the evidence for the new resolver privilege test; the overall PR remains pending until every applicable workflow completes. No production OIDC verifier, live PostgreSQL adapter, service listener or deployment is implied.


### 8 December exact-head SQL correction — Enterprise PR #455

- The ownership hardening run on predecessor head `5758a167bd4396dc6ac03ce8d1aa88ecd3471088` found a concrete SQL error: `SELECT oid` was ambiguous after joining `pg_proc` and `pg_namespace` in the migration's single-purpose-owner postcondition.
- Corrected the query to `SELECT p.oid` in migration commit `97bb30d4351a185b02335fa21ad32f3d2c18070b`; static regression now requires the qualified lookup in `986b22f29c2747a426bfd30992aa9dc216681b71`.
- Current PR #455 head: `986b22f29c2747a426bfd30992aa9dc216681b71`. Fresh exact-head checks are queued/in progress for PostgreSQL 16/17, policy tests, migration validator, RustSec, dependency audit, CodeQL, SBOM and security watch. The earlier SQL failure remains recorded as predecessor evidence; no resolution claim until the current checks pass.


### Current exact-head CI snapshot — Enterprise #455

- At head `986b22f29c2747a426bfd30992aa9dc216681b71`: PostgreSQL 17 tenant-isolation/membership-resolver test, PostgreSQL 16 authority-and-lease regression, macOS policy tests, Enterprise test suite, SBOM and security-sensitive change watch have passed. PostgreSQL 16 tenant-isolation/resolver test and Ubuntu policy tests are queued; Windows policy tests, RustSec, dependency audit and Rust analysis remain in progress.
- The PostgreSQL 16 authority-and-lease workflow now passes after the qualified catalog OID correction. This does not replace the separate PostgreSQL 16 tenant-isolation/resolver test, which is still pending.
- No full green claim; keep PR draft/unmerged until every applicable current-head check and independent review pass.


### 8 December follow-on P1 — HTTP adapter response-security regression

- Opened draft PR #458 from `test/control-plane-response-security-headers-20261208`, commit `bcd7dbd4751bc46fc4f671cc06fea928f80f8b6e`, based on main `f008dbb45f2d0138cc64872cb883aac32b58fa71`.
- Adds a regression proving the existing middleware applies no-store/no-cache, nosniff, no-referrer, restrictive CSP/frame-ancestors and `Vary: Cookie` to both successful and fallback error responses. Documents why HSTS belongs at the actual trusted TLS terminator, not an adapter that may run behind a proxy or in local tests.
- Current exact-head checks for #458 are queued; no pass claimed. This is an adapter test/deployment-boundary clarification under issue #90, not a production listener, OIDC provider, database adapter, TLS terminator or deployed service.

### Current Enterprise exact-head CI refresh — 8 December

- PR #455 head `986b22f29c2747a426bfd30992aa9dc216681b71`: all 13 recorded exact-head checks completed successfully, including PostgreSQL 16/17 tenant-isolation resolver tests, PostgreSQL 16 authority/lease regression, Linux/macOS/Windows policy tests, Enterprise tests, RustSec, dependency audit, Rust analysis, CodeQL, SBOM and security-sensitive change watch.
- PR #448 head `c0e398c23f7d077acdd9dce787b86ba9f17d6bd2` and PR #451 head `ba9a9c41ab6b97f7fbd9bf628ae02a9869e00b79` also have all recorded platform, PostgreSQL 16/17, dependency, RustSec, CodeQL and SBOM checks passing.
- PR #447 remains the tenant-bound operator audit append implementation; its recorded platform/PostgreSQL/security checks pass. It is ready for independent review, not self-merged.
- #455 remains draft/unmerged pending independent security review. #458 is new and awaits exact-head CI. These test results do not provide a production OIDC callback/JWKS verifier, real PostgreSQL service repository, deployed listener, production key custody or independent external anchor.


### 8 December HTTP adapter regression — dependency correction on Enterprise #458

- Draft PR #458 (`test/control-plane-response-security-headers-20261208`) adds success/error response-security-header coverage and clarifies that HSTS must be set at the trusted HTTPS terminator. Initial test commit: `bcd7dbd4751bc46fc4f671cc06fea928f80f8b6e`.
- Its first exact-head dependency audit exposed inherited vulnerable `serde_json 1.0.154` in both the root workspace and standalone HTTP adapter lockfiles (RUSTSEC-2026-0649 and RUSTSEC-2026-0650). Corrected using the same minimal, already validated patch from #455:
  - Root lockfile: `c0fb1ad222cc4a47ba0620005b29c74b29ec73e8`
  - Control-plane lockfile: `8f103902f3d50aed326888af5f7f0149438077da`
- The unmaintained `zbus_names`, `zvariant` and `zvariant_derive` warnings remain visible; no suppressions added. Current PR #458 head is `8f103902f3d50aed326888af5f7f0149438077da`; fresh exact-head RustSec, dependency, test, SBOM and sensitive-change checks are queued. No pass claimed.
- The response-header change is a test/contract increment only. Issue #90 still needs customer-selected OIDC verification, a real PostgreSQL-backed service composition, protected key custody, independent rollback anchor, HTTPS deployment configuration, durable audit integration and deployment drills.


### Latest Enterprise #458 exact-head correction — 8 December

- First exact-head test workflow on `8f103902f3d50aed326888af5f7f0149438077da` failed at `cargo fmt --check` before the Rust tests ran. The finding was line wrapping and a trailing blank line in the new test, not a behavioral test failure.
- Applied formatter-equivalent changes in `3736ed8613779d876acb98fa9e410d250d792799`. Current PR #458 head is now `3736ed8613779d876acb98fa9e410d250d792799`; fresh CI is queued. The prior dependency-audit failure from serde_json 1.0.154 is being rechecked against this updated head after lockfiles were patched to 1.0.157.
- Keep the PR draft/unmerged until formatter, test, PostgreSQL, RustSec, dependency-audit, CodeQL, SBOM and independent review requirements pass.


### Final poll for this work session — Enterprise #458 head `3736ed8613779d876acb98fa9e410d250d792799`

- Passed at this poll: security-sensitive change watch only. Ubuntu/macOS/Windows policy tests, PostgreSQL 16/17 tenant isolation, Enterprise tests, Rust analysis, RustSec, dependency audit and SBOM are queued/in progress.
- The predecessor `8f103902f3d50aed326888af5f7f0149438077da` failed formatting before tests ran; corrected by `3736ed8613779d876acb98fa9e410d250d792799`. The predecessor dependency audit also found serde_json 1.0.154; both lockfiles are now patched to 1.0.157, but fresh exact-head RustSec/dependency-audit checks are still required.
- No current-head failure observed at this poll, but no full green claim. Keep #458 draft/unmerged.


### 8 December 2026 — Enterprise #90 HTTP response failure-path hardening

- Enterprise PR #458 adds an additional regression case for an authenticated operator overview request whose service layer fails with `AuditUnavailable` (HTTP 503). The test now checks that no-store/no-cache, nosniff, no-referrer, restrictive CSP/frame-ancestors and `Vary: Cookie` are applied to success, 404 fallback and service-failure responses.
- HSTS remains a trusted TLS-termination/deployment responsibility; the adapter does not assert HTTPS when it may run behind a reverse proxy or local tests.
- Commit: `e76579bdb1cd3cc52a22b6d570657670c2dd4707`; current PR #458 head: `e76579bdb1cd3cc52a22b6d570657670c2dd4707`.
- Exact-head CI snapshot: security-sensitive change watch passed; HTTP adapter, Enterprise CI, RustSec, CodeQL and SBOM in progress. No full-green claim.
- Issue #90 remains open: this is adapter regression coverage, not a deployed HTTP service, real customer OIDC provider, PostgreSQL deployment, TLS termination, production key custody or external rollback anchor.


### Enterprise #458 latest head — 8 December 2026

- Latest head: `e76579bdb1cd3cc52a22b6d570657670c2dd4707`; added response-header assertions for the authenticated service-failure (503) path as well as success and 404 fallback.
- Current exact-head workflow snapshot: Enterprise CI, SBOM and security-sensitive change watch passed (3/6 workflows); HTTP adapter test, RustSec dependency audit and CodeQL remain in progress. No full-green claim until all six finish.
- #90 and #353 remain open; this change does not create the production customer-hosted service or satisfy real OIDC/PostgreSQL/key-custody/rollback deployment gates.


### Enterprise #458 exact-head CI refresh — 8 December 2026

- At latest refresh for `e76579bdb1cd3cc52a22b6d570657670c2dd4707`: Enterprise CI, SBOM, security-sensitive change watch, HTTP adapter tests and Rust dependency audit passed (5/6 workflows); CodeQL remained in progress. No failure observed; wait for CodeQL before calling the head fully green.


### Integration review and merge-order constraints — Enterprise control-plane PRs, 8 December 2026

- Enterprise PR #458 is fully green on exact head `e76579bdb1cd3cc52a22b6d570657670c2dd4707`: 6/6 workflows passed, including HTTP adapter test, Enterprise CI, SBOM, Rust dependency audit, CodeQL and security-sensitive change watch. This is test/deployment-boundary hardening only.
- Reviewed migrations and CI/validator patches across PRs #447, #449 and #455. They add ordered schema steps 0022 (tenant-bound operator audit append), 0023 (runtime-role ADMIN OPTION removal) and 0024 (least-privilege OIDC membership resolver). All three touch the CI workflow; #447 and #455 both touch the customer-hosted migration validator. These are genuine integration-conflict surfaces, not duplicate feature implementations.
- Safe integration sequence when authorized: preserve migration order 0022 → 0023 → 0024 after existing 0021 identity lookup; reconcile CI so every migration is applied before its corresponding SQL regression; reconcile the shared validator so audit-append and OIDC resolver invariants are both retained. Do not resolve conflicts by dropping either test suite or changing migration numbers. No merges were performed.
- PR #455 exact head `986b22f29c2747a426bfd30992aa9dc216681b71` has 7/7 workflows passed in latest refresh. PR #451 and #448 remain separate transaction-boundary and authoritative-principal workstreams.
- #90/#353 remain open for real service deployment, external OIDC provider configuration, PostgreSQL deployment, protected key custody and independent rollback protection. Remote execution remains disabled.



### Enterprise response-header regression — authentication rejection, 8 December 2026

- Extended PR #458's common response-header regression to include an unauthenticated `401 Unauthorized` response from the operator overview route. The test now checks protections on success, missing-route 404, unauthenticated 401 and service-failure 503 responses.
- Commit: `c081aeb6c15e76ce7c4eba2cc807f938244ad2e2`. Exact-head CI was queued/in progress at the last refresh; no green result is claimed for this new head.
- HSTS remains the responsibility of the trusted TLS terminator. This is adapter test coverage, not proof of a deployed HTTPS service.
- Current integration evidence on separate Enterprise branches: PR #447 exact head `d85c1a729e49fd720d96f4db6526bae382e48271` has 8/8 workflows passed; PR #449 exact head `252435e627ea1dc8654d9fdda1539f82bf28e709` has 6/6 passed; PR #455 exact head `986b22f29c2747a426bfd30992aa9dc216681b71` has 7/7 passed. These separate green branches do not validate their combined migration/CI/validator integration.
- Preserve ordered migrations 0022 → 0023 → 0024 and reconcile shared CI/validator files before any merge. No merges or production deployment were performed.


### Enterprise OIDC resolver byte-bound correction — 8 December 2026

- PR #455 migration 0024 previously used PostgreSQL length(text), which counts characters rather than UTF-8 bytes. The documented 512-byte issuer/subject boundary was therefore not enforced for multibyte input.
- Changed both checks to octet_length(...) in commit d22e7a15aa7cce1e61575b1e148a60514512cd14.
- Added SQL negative tests for 257-character multibyte issuer and subject values (514 UTF-8 bytes), commit c505188f46d77cdd3cbcbba5b076b9926efa5de5.
- Extended scripts/validate_customer_hosted_migration.py to require the byte-bound checks, commit d46df46160f211b84ea6669cd2730b5fdc1a4f00.
- Latest PR #455 head d46df46160f211b84ea6669cd2730b5fdc1a4f00: all seven exact-head hosted workflows completed successfully, including Enterprise CI (which runs the PostgreSQL migration/SQL regression job), RustSec, CodeQL, SBOM, HTTP adapter and lease-revocation checks. This verifies the committed SQL/test/validator change in hosted CI, not a customer deployment or production OIDC login. The PR remains draft.
- This is a hardening of the authoritative membership resolver, not a production OIDC login implementation. Discovery/JWKS verification, callback/state/nonce/PKCE, concrete async PostgreSQL repository, session issuance and deployed service remain P0 gaps.
- Migration order remains 0022 → 0023 → 0024. Keep the branch unmerged until the combined migration chain and all exact-head checks pass.


### 20.63 — Enterprise dependency audit failure and remediation — 8 December 2026

- PR #454 register head 28c7a5f31b903927f8b45252a6dc9ac5d4b6b82e failed the RustSec root-lockfile audit because serde_json remained at 1.0.154, triggering RUSTSEC-2026-0649 and RUSTSEC-2026-0650.
- Updated root Cargo.lock to serde_json 1.0.157, commit 5f6612273978b422b5f91c1a19fbddde14c7f99e.
- Updated apps/control-plane/Cargo.lock to the same patched version/checksum, commit 991324d865b26a51d0ae4d763e4f5298cc8176d1.
- The previous audit also reported unmaintained zbus_names, zvariant and zvariant_derive warnings without fixed upstream versions. These remain explicit dependency-policy risks; no blanket ignore was added.
- New exact-head CI and RustSec verification are pending. Do not claim the Enterprise dependency graph is clean.
- PR #451 exact head ba9a9c41ab6b97f7fbd9bf628ae02a9869e00b79 passed all six hosted workflows. Its async tenant transaction boundary has extensive tests for begin/load/audit/commit timeouts, cancellation rollback, tenant mismatch, cross-tenant overview and commit ambiguity. It remains an adapter contract, not a production PostgreSQL implementation.
- PR #458 exact head c081aeb6c15e76ce7c4eba2cc807f938244ad2e2 passed all six hosted workflows, including response-header tests for success, unauthorized, not-found and service-error responses.
- PR #455 exact head d46df46160f211b84ea6669cd2730b5fdc1a4f00 passed all seven hosted workflows. OIDC production discovery/JWKS/callback/PKCE/session composition and live deployment remain unimplemented.


### 20.65 — Enterprise patched-lockfile verification pending — 8 December 2026

- Updated register PR #454 branch root and control-plane lockfiles to serde_json 1.0.157. Exact latest head is 18d59c70df64fb6e35b08e128e40ff781d421c70.
- New exact-head workflows (Enterprise CI, HTTP adapter, RustSec, CodeQL, SBOM and security change watch) were queued/pending at refresh. The prior RustSec failure is specifically the root lockfile still pinned to 1.0.154; the lockfile fix is now committed but must be verified.
- PR #454 remains draft and must not be merged until the fresh root and control-plane audits pass and the backlog description accurately distinguishes adapter contracts from deployed service.


### Enterprise identity resolver exact-head verification — 8 December 2026

- PR #455 latest head `d46df46160f211b84ea6669cd2730b5fdc1a4f00` completed all seven hosted workflows successfully: Enterprise CI (including the PostgreSQL migration/SQL regression path), HTTP adapter, Rust dependency audit, CodeQL, SBOM, security-sensitive change watch and device-authority lease revocation.
- The change enforces UTF-8 byte bounds for OIDC issuer/subject inputs in migration 0024, adds multibyte negative SQL tests and validates the byte-bound contract in the migration checker.
- PR #454 latest head `ad6c14963cbdd9c156fa3e4c06c7acfe0d09a999` completed all six reported workflows successfully, including root/control-plane Rust dependency audit, Enterprise CI, HTTP adapter, CodeQL, SBOM and security watch. The serde_json 1.0.157 lockfile correction is therefore hosted-CI verified at this exact head. Older unmaintained zbus_names/zvariant/zvariant_derive advisories remain; success does not mean a clean dependency graph.
- PR #451 latest inspected head `ba9a9c41ab6b97f7fbd9bf628ae02a9869e00b79` completed all six hosted workflows successfully. It remains a provider-neutral transaction contract with fake-backed tests, not a production PostgreSQL pool/repository.
- All PRs remain unmerged. Production OIDC discovery/JWKS/callback/PKCE, a concrete PostgreSQL repository/transaction composition, deployable authenticated service, production key custody and independent anchor remain P0 blockers. No remote execution is enabled.


### Enterprise resolver-role privilege regression — 8 December 2026

- Extended the SQL regression in PR #455 to assert the dedicated `ujani_identity_resolver` role remains NOLOGIN, NOINHERIT, NOSUPERUSER, NOCREATEDB, NOCREATEROLE, NOREPLICATION and NOBYPASSRLS. The migration already establishes these attributes; the test now detects accidental privilege drift.
- Commit: `90aa6cf6f5185ad178360b19d4bf99501f167557` on the existing OIDC resolver PR #455.
- This is a focused PostgreSQL regression addition. Exact-head hosted CI must pass before this additional test is considered verified; the earlier seven green workflows on d46df461... do not validate this new head.


### Enterprise resolver service/runtime privilege regression — 8 December 2026

- Extended the PostgreSQL 0024 regression in existing PR #455 to assert that `ujani_service` remains LOGIN, NOINHERIT and non-superuser/non-BYPASSRLS/non-role-admin, and that `ujani_runtime` cannot execute the pre-tenant OIDC membership resolver.
- Commit: `d2ba99c4d84becb8ff7ffe1308c7423cd08c751c`.
- Preceding exact head `90aa6cf6f5185ad178360b19d4bf99501f167557` completed all seven hosted workflows successfully, including PostgreSQL migration regression, device-authority lease revocation, HTTP adapter, RustSec, CodeQL, SBOM and security watch.
- New exact head `d2ba99c4d84becb8ff7ffe1308c7423cd08c751c`: all seven workflows have been triggered and were queued at refresh. No result is claimed for the new SQL assertions until PostgreSQL 16/17 and full Enterprise CI complete.
- This is database privilege regression coverage only. The concrete OIDC verifier/callback and PostgreSQL membership repository/service composition remain unimplemented. PR #455 remains draft.


## 20.68 — Parallel-workstream evidence refresh — 8 December 2026

Current default branch baseline rechecked: Enterprise `main` = `f008dbb45f2d0138cc64872cb883aac32b58fa71`; Public `main` = `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c`.

- PR #451 transaction boundary: exact head `a61255675b886d92d6779ca428f9177b22fd86e5`; all six reported hosted workflows completed successfully. Its five-second bounded begin/read/audit/commit contract and fake-backed timeout/cancellation/ambiguous-commit tests are CI-verified on that SHA. It is not a concrete SQLx/PostgreSQL adapter or deployable host.
- PR #455 OIDC membership resolver: exact head `d2ba99c4d84becb8ff7ffe1308c7423cd08c751c`; all seven reported hosted workflows completed successfully, including PostgreSQL migration/privilege regression, Enterprise CI, HTTP adapter, RustSec, CodeQL, SBOM and security watch. Migration 0024 enforces byte limits and least-privilege role boundaries. Production discovery/JWKS verification, state/nonce/PKCE callback, session issuance and repository composition remain absent.
- PR #457 inventory validator parity: exact head `960c390c82ba6c7c3383072b0f197e6a2b140802`; all six reported hosted workflows completed successfully. This aligns semantic validation only; no authenticated live inventory ingestion or operator projection is established.
- PR #454 backlog/lockfile reconciliation: exact head `ad6c14963cbdd9c156fa3e4c06c7acfe0d09a999`; all six reported hosted workflows completed successfully after updating root and control-plane serde_json lockfiles to 1.0.157. Remaining unmaintained zbus_names/zvariant/zvariant_derive warnings are not remediated by this patch.

All listed PRs remain unmerged/draft. Do not transfer these results to later branch heads. No independent review, live customer OIDC, production PostgreSQL service, physical-device enrollment, or remote execution is claimed.

Next P0 implementation owner: compose the verified OIDC identity resolver and bounded tenant transaction contract behind a concrete customer-hosted service boundary, then implement a PostgreSQL repository whose transaction context derives only from authenticated server identity. Keep Public independent; no shared contract change is required for this work.

Open P0/P1 blockers remain #90/#353 (service/tenant boundary), #356 (independent anti-rollback anchor), #20 (trusted device/lease lifecycle), #414 (keyring dependency maintenance), and #257 (evidence-qualified operator model/task matching). Remote execution stays disabled.


### 20.69 — Customer OIDC issuer configuration hardening — 8 December 2026

- Extended existing PR #455 `apps/control-plane/src/authenticated_principal.rs` with a shared identity-policy validator. Customer IdP issuer configuration must use exact HTTPS, have a non-empty authority, and reject user-info, query/fragment components, control/whitespace and backslash characters. Audience must be non-empty, bounded and free of control characters.
- Applied the same validation before both principal authentication and session issuance, so insecure policy configuration is rejected before invoking the identity verifier or membership repository.
- Added focused regression tests for valid HTTPS issuer paths, HTTP issuer rejection, empty authority, user-info, query/fragment, newline, invalid audience and fail-before-adapter behavior.
- Commits on PR #455: `c2698b4ace152feee7ee14b652a6022fcab26ef4` (implementation/tests) and `b94fdf31802622e139cf81050f416a987ef3151b` (corrected regression literals).
- Exact-head hosted CI on `b94fdf31802622e139cf81050f416a987ef3151b` was pending/in progress at refresh. Do not carry forward the seven passing workflows on predecessor `d2ba99c4...`; the new source/test change requires its own complete checks.
- This is configuration-input hardening only. It is not an OIDC discovery/JWKS verifier, callback/state/nonce/PKCE implementation, concrete PostgreSQL membership repository, deployable service or customer IdP integration.
- PR #458 response-security-header regression and PR #452 customer-lab evidence manifest each had six reported workflows green on their recorded heads. They remain draft and unmerged.
- Keep #90/#353/#20/#356 open; remote execution and worker dispatch remain disabled pending a real authenticated service, tenant-scoped durable transaction, trust/consent/lease lifecycle, independent rollback anchor and independent review.


### 20.70 — Enterprise OIDC issuer hardening CI correction — 8 December 2026

- First hardening head `b94fdf31802622e139cf81050f416a987ef3151b` failed the customer-hosted HTTP adapter workflow's formatting gate only: `cargo fmt --check` requested line wrapping in one new assertion. The dependency audit passed; tests and Clippy were skipped because formatting is a prerequisite.
- Corrected formatting only, without changing implementation or test behavior: `294265cfd0a623f0de5c0a33c93095bd3ea650fd` on PR #455.
- All seven workflows were triggered for the corrected head and remained pending at register refresh. Do not transfer any predecessor CI result; no success is claimed until the exact corrected SHA completes.
- This is a formatting correction, not a change to the production OIDC/service integration status. The HTTPS issuer policy validation remains a code-level addition awaiting full exact-head CI.


### 20.71 — Exact-head CI refresh and identity-boundary integration reconciliation — 8 December 2026

- Enterprise PR #455 exact head `294265cfd0a623f0de5c0a33c93095bd3ea650fd`: all seven hosted workflows completed successfully, including PostgreSQL migration/privilege regression, Enterprise CI, customer-hosted HTTP adapter, Rust dependency audit, CodeQL, SBOM and security-sensitive change watch. This supersedes the pending status in section 20.70. The change validates HTTPS issuer-policy input and rejection before identity/membership adapters; it is not OIDC discovery/JWKS, callback/state/nonce/PKCE or a production IdP integration.
- Enterprise register PR #454 exact head `fed84730bc9dee2a101b8fb2dff8cd3dd790de9a`: all six reported workflows completed successfully, including control-plane HTTP adapter, Enterprise CI, RustSec, CodeQL, SBOM and security watch.
- Integration reconciliation: PR #448 owns the asynchronous membership repository and post-I/O clock revalidation contract. PR #455's identity resolver must be combined with that async contract before service composition; do not merge the sync and async variants as parallel implementations. PR #447 owns migration 0022 and PR #449 uses 0023; the register's current #455 evidence records its resolver migration as 0024. Confirm the branch's actual migration filename and combined PostgreSQL 16/17 chain at merge time; PR description text still needs to match the current migration number.
- PR #451 remains the provider-neutral async tenant transaction contract, not a concrete PostgreSQL driver/pool/repository. #90/#353 still require deployable customer-hosted composition deriving transaction tenant/role solely from the verified server principal, with rollback/cancellation/connection reuse tests.
- PRs #455 and #454 remain draft/unmerged. No production OIDC, PostgreSQL service deployment, protected key custody, independent monotonic anchor, remote execution or customer acceptance is asserted.


### 20.72 — Async membership and HTTPS issuer policy integrated into one resolver candidate — 8 December 2026

- Integrated the async `OperatorMembershipRepository`, bounded five-second lookup, post-I/O identity clock revalidation and associated negative tests from the former PR #448 branch into PR #455, preserving #455's exact HTTPS issuer-policy validation and regression tests.
- Commit on PR #455: `630ccc81fd2c1b1689b4601fb4938a541137ef50` (`feat(identity): combine async membership and HTTPS issuer validation`). The integration is confined to `apps/control-plane/src/authenticated_principal.rs`; #455 already contains the two lockfile updates and migration 0024.
- Updated PR #455 description to record migration ordering (#447=0022, #449=0023, #455=0024), async membership consolidation, limitations and exact-head verification status. PR #448 was marked as subsumed in a comment and should not merge independently; keep it open until #455 exact-head CI passes, then close as superseded if no extra delta remains.
- New #455 exact-head checks were queued at first refresh; SBOM, device-authority lease revocation and security-sensitive change watch passed, while Enterprise CI, PostgreSQL/HTTP adapter, RustSec and CodeQL were still running. Do not carry forward predecessor green results.
- This is still an identity/membership contract and SQL resolver foundation. It does not provide the actual OIDC verifier/discovery/JWKS/callback, a concrete PostgreSQL pool/repository, session cookie service or deployable customer-hosted composition. #90/#353 remain open; no remote execution is enabled.


### 20.73 — Combined identity resolver verification and async overview HTTP port — 8 December 2026

- Enterprise PR #455 combined identity resolver exact head `88abd44b8e42767b5caa61985d3badd515ce4d09`: all seven hosted workflows passed, including migration/privilege regression, HTTP adapter, Enterprise CI, RustSec, CodeQL, SBOM and security watch. This validates the combined async membership lookup + bounded timeout + post-I/O clock revalidation + HTTPS issuer-policy tests + migration 0024 SQL resolver on this exact SHA. PR #455 remains draft/unmerged pending independent SQL/RLS/security review.
- PR #448 was closed as superseded after file-level comparison confirmed its async membership API, timeout/clock tests and root/control-plane lockfile updates are all present in #455. No functionality was discarded; avoid merging the old branch independently.
- Extended PR #451 with an opt-in `AsyncOperatorOverviewService` port and `router_with_async_overview_service`. The new path preserves bounded concurrency, applies a five-second timeout and drops the future on timeout; the existing synchronous route remains compatible and continues using the blocking pool. A regression asserts the async service future is dropped on timeout.
- PR #451 commit: `e0ba9426016212c5e5d88d7a233775e471a4eff5`. At the latest refresh, security watch passed; HTTP adapter, RustSec, SBOM, CodeQL and Enterprise CI remained running/queued. No exact-head pass is claimed yet.
- The new async HTTP port is an injection seam, not a concrete PostgreSQL pool/repository, session verifier, OIDC callback or deployable service. #90/#353 remain open. No remote execution or lease dispatch is enabled.
- PR #454 register-only exact head `7594caa5702ad3b63e3a26341e0aa41573a41196`: all six reported workflows passed, including HTTP adapter, Enterprise CI, RustSec, CodeQL, SBOM and security watch.


### 20.74 — Async overview HTTP port exact-head formatting correction — 8 December 2026

- PR #451 first async HTTP port commit `e0ba9426016212c5e5d88d7a233775e471a4eff5` failed the adapter workflow at `cargo fmt --check` only; the new async service future-drop test and handler did not run on that head. RustSec audit passed.
- Applied the two exact rustfmt line-wrap changes without changing logic in `99845978cc3647dda31a20f82f4aa8c628752dbc`.
- Exact-head workflows on the corrected commit: security-sensitive change watch passed; HTTP adapter, Enterprise CI, RustSec, SBOM and CodeQL were in progress/queued at register refresh. No current-head test/Clippy pass is claimed yet.
- The async port preserves the existing sync router path and introduces an opt-in async host path with bounded concurrency and a five-second timeout. It is not a concrete PostgreSQL repository or production deployment. Keep #451 draft pending exact-head checks and independent review.


### 20.75 — Async overview route-level dispatch coverage — 8 December 2026

- Added a route-level regression on PR #451 for `router_with_async_overview_service`: an authenticated same-origin GET to the operator overview must invoke the injected async service and return its bounded JSON body. This complements the timeout/drop regression.
- Commit: `99afcbfc635b364181d3294554625aa33d34c240`.
- Exact-head CI: security-sensitive change watch passed; SBOM and CodeQL were running; HTTP adapter, Enterprise CI and RustSec were queued at refresh. No pass is claimed for the new route test until the adapter and full CI complete on this SHA.
- The previous formatting-corrected head `99845978cc3647dda31a20f82f4aa8c628752dbc` passed the isolated HTTP adapter test workflow; its other full CI/security workflows were still running at refresh. The new route-level test was added after that run, so it requires its own verification.
- PR #451 remains draft. The async HTTP path is opt-in and still requires a concrete customer-hosted identity/revocation adapter and PostgreSQL transaction implementation; no production service or remote execution is claimed.


### 20.76 — Async overview route test formatting correction — 8 December 2026

- PR #451 route-level async overview test commit `99afcbfc635b364181d3294554625aa33d34c240` failed the HTTP adapter workflow at `cargo fmt --check` only. The new route-level test did not execute on that SHA.
- Applied the exact rustfmt line-wrap correction without behavior changes in `4e1a6137b28606113661f559897113babf7aa1f7`.
- New exact-head CI was queued at first refresh; no test/Clippy result is claimed for the new route-level test until this corrected SHA completes. The earlier `998459...` adapter success validates the async timeout/drop test but predates the route-level test.
- PR #451 remains draft. The async route is an opt-in host interface only; no PostgreSQL adapter, session revocation service, OIDC callback, customer deployment or remote execution is claimed.


### 20.77 — Async principal-to-transaction-to-HTTP composition adapter — 8 December 2026

- Extended PR #451 with `AsyncOperatorPrincipalVerifier`, an injected customer-hosted boundary for asynchronous signed-session and durable-revocation verification.
- Added `TenantOverviewHttpService`, composing the verified principal with `read_audited_tenant_overview` and implementing the async HTTP overview service. The composition derives tenant/role only from verified session authority and maps principal expiry, tenant mismatch, repository, audit, timeout and ambiguous-commit errors to fail-closed service errors.
- Added regressions proving invalid session denial occurs before transaction begin and successful JSON is returned only after load → audit → commit.
- Commit: `33b3f4fcbefa97ea76b7163b48d8dfa7124b3e17`.
- Exact-head CI: security watch queued; RustSec, HTTP adapter, SBOM, CodeQL and Enterprise CI pending/queued at refresh. No formatting/test/Clippy or full CI result is claimed for this new composition code yet.
- This reduces the missing glue between identity, transaction contract and HTTP adapter, but remains provider-injected. No concrete OIDC/JWKS/session verifier, PostgreSQL pool/transaction factory/repository, listener/deployment, production key custody or independent rollback anchor is implemented. #90/#353/#356 remain open; no remote execution is enabled.


### 20.78 — Cross-repository exact-head CI and dependency reconciliation — 8 December 2026, late run

- Current default branches are Public `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c` and Enterprise `f008dbb45f2d0138cc64872cb883aac32b58fa71`; both remained unchanged in this run.
- Enterprise PR #454 head `b8656dea14fcbb65db955f97e8070a6d7a411ac6` has all six applicable workflows successful: customer-hosted HTTP adapter, Enterprise CI, RustSec, CodeQL, SBOM and security-sensitive change watch. It is a register/backlog reconciliation plus generated lockfile updates, not a production service.
- Enterprise PR #457 head `960c390c82ba6c7c3383072b0f197e6a2b140802` has all six applicable workflows successful: customer-hosted HTTP adapter, Enterprise CI, RustSec, CodeQL, SBOM and security-sensitive change watch. It contains the model/runtime v2 local-only vector and validator parity improvements, plus the same generated root/control-plane lockfile updates as #454.
- PRs #454 and #457 therefore duplicate the same `serde_json 1.0.157` root and control-plane lockfile remediation. Do not count them as separate vulnerability fixes. Prefer #457 for the dependency + validator candidate; after it is reviewed/merged, refresh the documentation/backlog branch #454 against the new main and remove its duplicate lockfile delta if still present.
- Enterprise main scheduled RustSec audit at `f008dbb45f2d0138cc64872cb883aac32b58fa71` failed because root `Cargo.lock` still resolves `serde_json 1.0.154` (RUSTSEC-2026-0649, -0650 and -0659; patched by >=1.0.157). The update is not effective on main until a reviewed PR is merged and main audit reruns. Unmaintained `zbus_names`, `zvariant` and `zvariant_derive` remain issue #414 follow-up warnings without a fixed upstream release identified in the current advisory data.
- Enterprise PR #451 head `33b3f4fcbefa97ea76b7163b48d8dfa7124b3e17` adds async principal-to-transaction-to-HTTP composition and fail-closed tests. Exact-head Enterprise CI, RustSec, CodeQL, SBOM and security watch passed; customer-hosted HTTP adapter failed at rustfmt, so tests/Clippy did not run on that head. Apply formatter output on the same branch and rerun exact-head workflows.
- Enterprise issue #90 remains P0: the repository still lacks a deployable composition root/listener, production OIDC/JWKS session verifier, concrete PostgreSQL pool/transaction/repository adapter, production key custody and external rollback anchor. Keep remote execution disabled.
- Shared task-contract v1 and model/runtime inventory v2 artifacts remain byte-identical with Public; no schema change is justified. Legacy envelope adapters, real authenticated ingestion, atomic dual-consent/replay/resource admission and receipt v2 binding remain integration tasks.
- No merge, release, deployment, physical-device validation or remote execution was performed. This register update is evidence bookkeeping only; it does not change Enterprise's pre-alpha status.


### 20.79 — Enterprise async adapter formatting follow-up — 8 December 2026

- PR #451 exact head before correction `33b3f4fcbefa97ea76b7163b48d8dfa7124b3e17` failed only at `cargo fmt --check` in the customer-hosted HTTP adapter workflow; adapter tests and Clippy were skipped. Enterprise CI, RustSec, CodeQL, SBOM and security watch passed on that SHA.
- Applied a narrow formatting-only change on the same PR branch in commit `b505e1b0d173bd7d07a8d6cdf51e86ade0d15106`: inserted the missing blank line between adjacent async transaction regression tests. No behavior or assertions changed.
- Exact-head HTTP adapter, Enterprise CI, RustSec, CodeQL, SBOM and security-watch runs were queued at the latest poll. No formatting/test/Clippy pass is claimed until these runs complete on `b505e1b0d173bd7d07a8d6cdf51e86ade0d15106`.
- The async identity→transaction→HTTP composition remains provider-injected. Concrete OIDC/JWKS session validation, PostgreSQL pool/transaction/repository implementation, production key custody, independent rollback anchor, listener/deployment and customer integration remain open under #90/#353/#356. Remote execution remains disabled.


### 20.80 — Public exact-head CI attribution correction and register status — 8 December 2026

- Cross-project register PR #588 correction: Public PR #595 at `71a7baa54dbb832d66d557be3a5928460e19c6d2` passed all eight applicable workflows; the RustSec failure/macOS installer cancellation previously attributed to #595 actually belonged to register PR #588 head `7307a967df8e1b633db7d898dfca7592c37785e0`.
- Public PR #591 at `d4d44a4ff812d5ac153df41cd446752dd2962c3c` has UJANI CI, Android, CodeQL, SBOM, filesystem handle-race, IPC parity and security watch passed. Windows/macOS installer jobs passed; Ubuntu installer-size rerun is in progress. #120 remains open for complete runtime per-handler authorization/consent/receipt coverage.
- Latest Public canonical register head is being refreshed on its existing PR branch; Enterprise backlog latest commit `9cc363079f14faf5855b6d0edd759615432955ad` records the #451 formatting correction. Exact-head CI for the register/backlog commits remains pending/queued.
- No change to product safety posture: Enterprise remote execution remains disabled; Public remains pre-release.


### 20.81 — Exact rustfmt output applied to Enterprise transaction adapter — 8 December 2026

- The first style-only follow-up `b505e1b0d173bd7d07a8d6cdf51e86ade0d15106` still failed `cargo fmt --check`. Retrieved the exact failed GitHub Actions job log; it identified five formatter differences in `apps/control-plane/src/tenant_transaction.rs`.
- Applied all five exact line-wrap changes without changing behavior or assertions in commit `b67654a9d0be34bb40e29469654d7320032a69cd`.
- Exact-head HTTP adapter, Enterprise CI, RustSec, CodeQL, SBOM and security-watch workflows were queued/pending at latest poll. No formatter, test, Clippy or full-CI pass is claimed yet.
- This is still the provider-neutral async adapter seam; production OIDC/JWKS, PostgreSQL pool/repository, service listener, production key custody and external rollback authority remain blockers. No remote execution is enabled.


### 20.82 — 9 December exact-head status and issuer validation follow-up

- Enterprise `main` remains `f008dbb45f2d0138cc64872cb883aac32b58fa71`. Scheduled CI `48200542874` passed on this exact main SHA; CodeQL `48176826204` passed; scheduled RustSec `48081570789` failed. No production readiness inference is made from CI success.
- PR #451 head `b67654a9d0be34bb40e29469654d7320032a69cd`: the earlier cancelled macOS job was rerun; latest full Enterprise CI now has Ubuntu, Windows, macOS and PostgreSQL 16/17 jobs passed. HTTP adapter format/tests/Clippy, CodeQL, RustSec, SBOM and security watch also passed on this head. This is still a provider-injected async contract, not a concrete PostgreSQL service.
- PR #455 head `5297388d75f22596628eb2e37f61848a8c18ddba`: hardened configured OIDC issuer authority parsing (strict DNS labels, IPv4/IPv6 syntax and numeric port bounds) and added negative tests for malformed hosts/ports. Exact-head Enterprise CI, HTTP adapter, device-authority lease revocation, RustSec, CodeQL and SBOM were in progress at last poll; security-change watch passed. Wait for this exact SHA before marking unit-tested/CI-verified.
- PR #455 and #457 both include the same `serde_json 1.0.157` lockfile remediation. Prefer #455 as the P0 identity/membership path if its review and exact-head gates pass; after it reaches main, rebase #457 and remove its redundant lockfile hunks while preserving the independent model-inventory validator change.
- PR #457 exact head `960c390c82ba6c7c3383072b0f197e6a2b140802` passed all six applicable workflows, including CodeQL, RustSec, SBOM, HTTP adapter and Enterprise CI. No live model-inventory service or remote dispatch is implied.
- PR #454 exact-head Linux/Windows and PostgreSQL 16/17 jobs passed; macOS rerun was in progress. Its RustSec failure reflects the current main dependency baseline, not a new runtime regression.
- No merge or release. Remote worker execution and Collective Defence mutation remain disabled.


### 20.84 — 9 December cross-repository regression follow-up

- Verified byte identity across current default branches: model/runtime inventory v2 schema SHA `6f1d5a6dd3b70a4b5e78203a20a67b71ed35a489`; task-contract v1 schema SHA `566a0d72babd58636a3ef40e55b5c44168776522`; shared model/runtime v2 vector SHA `7d3bc7b6990d0572547e2312a97032f5486539a8`; task-contract validator SHA `d24164e6a69912f7504043440116b2f18a2a0f0c`. No shared-schema drift is evidenced. Still pending: live authenticated Enterprise inventory ingestion, Public model selection through real inference, cross-process consent/revocation and runtime producer→consumer tests; schema parity alone does not prove those workflows.
- Enterprise #457 head `960c390c82ba6c7c3383072b0f197e6a2b140802`: all 12 exact-head checks passed, including inventory validator parity and Public local-only vector. Enterprise #458 head `c081aeb6c15e76ce7c4eba2cc807f938244ad2e2`: all 12 exact-head checks passed, including response security header assertions for success, authentication denial, 404 and service failure. Both remain draft and no independent review is recorded.
- Enterprise #455 current head `d3e2855818e0bd6a36f1310b2b577f71f3a55b7f`: strict HTTPS issuer authority validation remains present after branch updates; at latest poll only one success was completed, two checks were in progress and nine queued. Wait for exact-head CI, including Postgres 16/17 and RustSec, before marking verified.
- PR #455, #457 and #458 each include the same `serde_json 1.0.157` lockfile remediation. Prefer #455 only after exact-head checks and independent review, then rebase #457/#458 and drop redundant lockfile hunks. Preserve each independent identity, inventory and response-header change.
- Remote execution remains disabled; no production service or release readiness is asserted.


### 20.85 — 9 December OIDC exact-head failure correction

- Enterprise PR #455's previous head `d3e2855818e0bd6a36f1310b2b577f71f3a55b7f` had one exact-head failure: the `test` workflow stopped at `cargo fmt --check` because of a single rustfmt line-wrap difference in `authenticated_principal.rs`. No compilation or assertion failure was reached.
- Applied formatting-only commit `a763a9b323e4f8cc2047d52cf15fc54b0cfa43d4`; no behavior changed. This is now the current PR #455 head. Its new exact-head CI has restarted (11 checks queued at last poll); no green status is claimed until all required checks finish.
- Current default branch is still `f008dbb45f2d0138cc64872cb883aac32b58fa71`; no merge was performed. Keep #455 unmerged pending exact-head CI and independent review.


### 20.86 — 9 December final head refresh

- Enterprise PR #455 now points to `c31538b83599fc426eaf8e02c8a181a65cc3f2ee`. After the rustfmt-only correction, the authority-validator helper's documentation was clarified without changing behavior. This second commit restarted the exact-head workflow set; at latest poll all 11 checks were queued, so there is no current pass/fail conclusion for this new SHA.
- Previous head `d3e2855818e0bd6a36f1310b2b577f71f3a55b7f` had only the identified formatting failure; that run is superseded and must not be used as the current gate.
- Public #592 remains at `0c9f1de20bb418ed0902672b133e21cbe192574e`; latest poll had 11 successes, one neutral CodeQL result, nine in progress, one queued and one skipped. The neutral result says the Rust CodeQL configuration on base was not found for PR comparison; it is not a successful Rust security comparison. Resolve/understand this alert and wait for all exact-head checks.
- Public #590 PDF boundary and cancellation hardening exact head `f3534c3fa22530c4b5765d5b2eeae14631624a73` has 20 successful checks and one skipped unsigned-preview matrix, but no independent review and no physical Linux PDF isolation verification.


### Release-readiness refresh — 9 December 2026

- Enterprise #455 exact head `c9d5f9720719f5cff4f25b8d0aa7a0ff3a3009d1`: corrected one formatting-only failure from prior head `c31538b83599fc426eaf8e02c8a181a65cc3f2ee` in `authenticated_principal.rs`. The prior HTTP-adapter workflow stopped at `cargo fmt --check`; tests and Clippy did not run. The exact-head workflow set for the corrected SHA is now running; do not carry forward prior-head pass/fail results. Keep draft pending all checks and independent SQL/RLS/security review.
- Enterprise #457 exact head `960c390c82ba6c7c3383072b0f197e6a2b140802` and #458 exact head `c081aeb6c15e76ce7c4eba2cc807f938244ad2e2` retain their previously observed 12/12 successful checks each. They remain drafts/unreviewed and their duplicate lockfile hunks must be reconciled after #455 sequencing.
- Enterprise #451 exact head `b67654a9d0be34bb40e29469654d7320032a69cd` and #452 exact head `94b6474868d155e53ca07fe4f7282f3ec86a4ba3` retain successful CI, adapter, RustSec, CodeQL, SBOM and security-watch workflows from the last exact-head poll; they do not establish a deployed production service.
- No Enterprise PR was merged and remote execution remains disabled. Customer OIDC discovery/JWKS verification, callback/state/nonce/PKCE persistence, concrete PostgreSQL membership adapter/pool, production composition/deployment, customer IdP integration, KMS/HSM custody, OS isolation and operational recovery remain release gates for production execution.


### Release-readiness correction — Enterprise #455 exact-head rerun

- Current #455 head is `c9d5f9720719f5cff4f25b8d0aa7a0ff3a3009d1`. The preceding `c31538b83599fc426eaf8e02c8a181a65cc3f2ee` run failed only at rustfmt before the adapter tests; the requested one-line formatting correction is committed at the current head.
- On the current head, Enterprise CI, the customer-hosted HTTP adapter test job, device-authority lease-revocation check, SBOM and security-change watch have completed successfully. RustSec, CodeQL and the HTTP-adapter workflow's dependency-audit job were still running at the latest poll. Do not mark #455 fully green until those complete.
- No independent SQL/RLS/security review is recorded. Keep #455 draft/unmerged. It remains a membership resolver and migration foundation, not a live OIDC service or production deployment.


### Release gate refresh — 9 December 2026 (second verification pass)

- Enterprise #455 exact head `c9d5f9720719f5cff4f25b8d0aa7a0ff3a3009d1` now has all seven reported workflows completed successfully: Enterprise CI, customer-hosted HTTP adapter, RustSec, CodeQL, SBOM, device-authority revocation and security-change watch. Prior-head rustfmt failure is superseded by this exact-head run.
- #455 has been moved to ready-for-review for independent SQL/RLS/security review. No review submission is present and no merge is performed.
- #455 is still not a production login service: OIDC discovery/JWKS, callback/state/nonce/PKCE persistence, concrete PostgreSQL membership repository/pool, session endpoints, deployable composition and customer IdP integration remain outstanding. Remote execution remains disabled.
- #457/#458 remain draft pending #455 sequencing and duplicate lockfile reconciliation; their earlier 12/12 CI results do not establish post-rebase compatibility.
- No Enterprise default-branch changes or release artifacts were made.


### 9 December 2026 — OIDC membership resolver query consolidation

- Enterprise PR #455 current head: `61b6e55800190f4086affe1b0609b61b5e9dc60c`.
- Migration 0024 now obtains membership cardinality and tenant-local identity fields through one aggregate statement, avoiding a second indexed membership lookup. The static migration validator guards the aggregate shape and rejects the previous separate assignment query.
- Exact-head status at this refresh: device-authority lease-revocation and security-change-watch passed; Enterprise CI, customer-hosted HTTP adapter, CodeQL, RustSec and SBOM remained in progress. Do not reuse the earlier intermediate checker failure or prior-head green checks as evidence for the current SHA.
- The first checker implementation produced a false positive by matching the SELECT inside the aggregate subquery; its matcher and newline literal were corrected. No full CI pass is yet asserted for the current head.
- PR #455 remains unmerged and requires independent SQL/RLS/security review. It does not implement OIDC discovery/JWKS, callback/state/nonce/PKCE persistence, a production PostgreSQL pool/repository, deployed composition or customer IdP integration. Remote execution remains disabled.


### 9 December 2026 — PR #455 exact-head verification refresh

- Current head `61b6e55800190f4086affe1b0609b61b5e9dc60c`: Enterprise CI passed on Linux/macOS/Windows; PostgreSQL 16 and 17 isolation jobs passed; customer-hosted HTTP adapter tests and dependency audit passed; RustSec, SBOM, device-authority lease revocation and security-change watch passed.
- CodeQL remained in progress at this poll. Treat all other checks as exact-head evidence only; do not call the entire workflow set green until CodeQL completes.
- PR remains unmerged pending complete checks and independent SQL/RLS/security review. No customer-hosted production service or OIDC integration is claimed.


### 9 December 2026 — PR #455 final exact-head CI result

- PR #455 head `61b6e55800190f4086affe1b0609b61b5e9dc60c` completed all seven reported workflows successfully: Enterprise CI, customer-hosted HTTP adapter, RustSec, CodeQL, SBOM, device-authority lease revocation and security-sensitive change watch.
- Enterprise CI passed Linux/macOS/Windows policy test jobs and PostgreSQL 16/17 tenant-isolation jobs. The HTTP adapter workflow's test and dependency-audit jobs passed.
- GitHub reports the PR open, unmerged, ready-for-review and mergeable. No independent SQL/RLS/security review is recorded; do not merge on CI alone.
- The single-aggregate membership resolver is code-present and exact-head CI-verified. It is still not a live customer OIDC/JWKS service, production PostgreSQL membership adapter/pool, HTTPS composition root or customer deployment. Remote execution remains disabled.


### 9 December 2026 — active Enterprise PR integration overlap matrix

The independently green branches are not yet a verified combined target branch. No merge is authorised by this entry.

| PRs | Shared paths / overlap | Integration rule |
|---|---|---|
| #451, #458 | `apps/control-plane/src/lib.rs` | Reconcile async transaction router/service changes with response-header middleware/tests; rerun HTTP adapter and full CI on the combined tree. |
| #451, #454 | `docs/MASTER_BACKLOG.md` | Consolidate the implementation-gate and live backlog updates; retain both evidence sets and do not overwrite newer entries. |
| #451, #455, #457, #458 | root and control-plane Cargo lockfiles | Consolidate the patched `serde_json` version once, then rebase/revalidate all dependent branches. |
| #455, #451 | control-plane identity/transaction architecture (logical dependency; separate source files) | Review the identity resolver and verified-principal boundary together before any production composition; the resolver does not supply OIDC discovery/JWKS or a production pool. |

PR #455 now has all seven reported exact-head workflows passing, but it remains unmerged pending independent SQL/RLS/security review. PR #451/#458/#457 remain separate branches and their individual green checks do not verify combined integration. Keep remote execution and Collective Defence disabled.


### 9 December 2026 — async tenant transaction failure-path regression (Enterprise PR #451)

- Added a fake-factory begin-failure case to `apps/control-plane/src/tenant_transaction.rs`. It asserts that a failed transaction begin maps to `RepositoryUnavailable` and does not load tenant data or append an audit event.
- This strengthens the fail-closed test matrix at the boundary before any tenant-scoped query. Existing tests also cover invalid principal, tenant mismatch, repository failure, audit failure, timeout, cancellation, commit ambiguity and successful commit-before-response.
- Commit: `0b146a08295c6b81b7714e06325651b75484971b` on draft PR #451. Exact-head Enterprise CI, CodeQL, SBOM, security watch, HTTP adapter and Rust dependency audit were queued at register update; no pass claimed.
- This remains a provider-neutral transaction contract with fake-backed tests, not a PostgreSQL adapter or production transaction pool.


#### Enterprise PR #451 test-fixture correction — 9 December 2026

- The first test-only commit `0b146a08295c6b81b7714e06325651b75484971b` placed the injected `begin_fails` flag on the wrong fake type. Before treating the change as verified, corrected the fixture ownership: `begin_fails` now belongs to `FakeFactory`, while `FakeTransaction` remains unchanged.
- Corrected current PR #451 head: `1243a94b50f9414d90ea76266ce31437ead20749`.
- The regression test remains: begin failure maps to `RepositoryUnavailable` and produces no load or audit events. Exact-head CI was newly queued/pending at this update; no test pass is claimed yet.


#### Enterprise PR #451 corrected-head CI refresh — 9 December 2026

- Corrected code head `1243a94b50f9414d90ea76266ce31437ead20749`.
- The begin-failure injection flag is now on the fake transaction factory (not the transaction object); the test verifies no tenant load or audit occurs when begin fails.
- Exact-head Enterprise CI, CodeQL, SBOM, security-watch, customer-hosted HTTP adapter and Rust dependency audit were queued at the latest poll. No test pass is claimed yet.

## 9 December 2026 — open PR and functioning audit

- Live GitHub search returned 14 open pull requests in UJANI Enterprise AI at this audit; 3 are drafts. This is an open-PR count, not a merge-ready count.
- PR #451 exact head `1243a94b50f9414d90ea76266ce31437ead20749` had Enterprise CI, CodeQL, SBOM, Rust dependency audit and security watch pass, but the customer-hosted HTTP adapter workflow failed at `cargo fmt --check`. The isolated adapter tests and Clippy were skipped because formatting failed first.
- Applied the formatter's exact one-line correction in commit `8cf2ee025480d8af163810afcd6fe864b788e158`; new exact-head CI was triggered. At the time of this register update, the adapter formatting/test job and security workflows were in progress/queued; no pass is claimed for the corrected head yet.
- PR #451 remains draft/unmerged. The async transaction and identity-verifier composition is provider-neutral/injected; a concrete PostgreSQL pool/repository, production OIDC/session verifier, production key/anchor providers and customer deployment remain outstanding.
- Continue to reconcile overlaps among #451/#458 and duplicate dependency lockfile updates. No merge is authorized based on predecessor-head green checks.

## 9 December 2026 — corrected-head verification complete

- Enterprise PR #451 exact head `8cf2ee025480d8af163810afcd6fe864b788e158` now has all six required PR workflows passed: Enterprise CI, isolated customer-hosted HTTP adapter (formatting, tests and Clippy), Rust dependency audit, CodeQL, SBOM and security-sensitive change watch.
- The only source change after the earlier failed head was the exact rustfmt correction in `tenant_transaction.rs`; the corrected begin-failure regression remains: failed transaction begin returns repository unavailable without loading tenant data or appending an audit event.
- PR #451 and #458 both modify `apps/control-plane/src/lib.rs` and both lockfiles; the shown hunks are distinct (async tenant service/transaction boundary versus response headers) but still require a combined rebase/build and review before integration. Both remain draft/unmerged.
- #451 still provides provider-neutral injected verifier/factory contracts with fake-backed tests. It does not supply a production PostgreSQL pool/repository, production session verifier, TLS listener or deployment composition. No production readiness claim.
