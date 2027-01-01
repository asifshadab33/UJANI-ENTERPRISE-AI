# UJANI Consolidated Master Backlog — Enterprise AI

**Live reconciliation:** 25 December 2026. Default branch `main` at `602cb40d3dc5aa8c3143552872458a4689cb5bd7`. This is an implementation/evidence snapshot, not a production-readiness claim.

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

1. Complete the authenticated model-inventory v2 acceptance path and tenant-scoped operator projection.
   - **Updated 12 Dec:** Public and Enterprise schema copies remain byte-identical (`6f1d5a6dd3b70a4b5e78203a20a67b71ed35a489`). Enterprise main now contains `model_inventory_v2_ingest.rs` and `model_inventory_v2_preflight.rs`: bounded strict-JSON intake, duplicate-key rejection, exact-body device-signature binding, enrolled-device trust and owner-opt-in checks, device binding, privacy/consent preflight, and evidence freshness checks are implemented. The older `model_inventory.rs` typed matcher remains schema v1 and must not be treated as a v2 typed consumer. The intake explicitly does not consume durable replay state or persist inventory; migration `0014` supplies a transactional SQL admission boundary, but no production host adapter currently composes full Draft 2020-12 schema validation, atomic tenant/key/owner/admin/replay rechecks, persistence and audit commit. Next: implement and test a host-side v2 typed projection/validator and bind it to the migration in one tenant transaction; preserve the v1 API until coordinated migration. No prompts, files, paths or credentials may enter inventory.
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

## Live engineering reconciliation — 9 December 2026 (16:47 IST)

This update supersedes earlier backlog snapshots where they conflict with live GitHub state. Current Enterprise `main` is `f008dbb45f2d0138cc64872cb883aac32b58fa71` (15 open PRs, 32 open issues); Public AI `main` is `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c` (18 open PRs, 38 open issues). No application code or shared protocol changed in this documentation-only batch.

### Enterprise P0 — exact-head verification correction
- [PR #451](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/451) current head `104d8f45692d2280582eb50225fe5d7bcbb30d0d` contains the async tenant-scoped overview transaction contract and regression tests. The current customer-hosted HTTP adapter workflow [48258098106](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/actions/runs/48258098106) failed at `cargo fmt --check`; HTTP tests and Clippy did not run on this SHA. Its dependency audit passed. Enterprise CI, SBOM, CodeQL and security watch passed at this SHA.
- Earlier head `501f876c2b97d3f1c88b35d659c897822592a1bd` had passed the adapter workflow and all other listed checks, but is predecessor evidence only. Correct rustfmt on the current branch and require complete exact-head CI before treating #451 as verified. Keep it draft/unmerged.
- The PR is still a provider-neutral async contract/composition seam. It does not contain a production PostgreSQL driver/pool/repository, deployable listener, customer OIDC/JWKS verifier, production key custody or independent rollback provider.
- [PR #455](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/455) head `61b6e55800190f4086affe1b0609b61b5e9dc60c` adds the least-privilege authoritative membership resolver boundary. This is not a deployed customer identity service. [#457](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/457) inventory validator parity and [#458](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/458) response-header tests remain drafts and require exact-current-head refresh.

### Public AI — issue #120 coordination
- [Public PR #597](https://github.com/asifshadab33/UJANI-PUBLIC-AI-/pull/597), exact head `60f834686cffdcc05c01b254c8730ead852472e1`, is open and exact-head hosted CI passed: UJANI CI, policy-manifest parity, filesystem handle-race regression, Android compatibility, CodeQL, installer-size audit, SBOM and security watch. Unsigned preview installers were skipped by design.
- #597 adds command-specific audit provenance for five peer/device identity handlers, a negative/positive specificity guard and verified serde_json 1.0.157 lockfile updates. Issue #120 remains open: complete handler-level authorization and denial-before-side-effect behavior is not yet proven. Do not duplicate #597's mappings.

### Shared next-priority order
1. P0: correct Enterprise #451 rustfmt and rerun all required exact-head checks; do not reuse predecessor green checks.
2. P0: finish Public #120 behavioral authorization/denial-before-side-effect coverage for remaining sensitive commands.
3. P0: implement Enterprise production service composition for authenticated telemetry, trusted tenant binding, monotonic generation/sequence validation, dual consent and durable admission.
4. P0: implement/test transactional reservation and lease create/renew/release/expiry/reconciliation under concurrency, rollback, cancellation and restart.
5. P0: define deployment-appropriate protected key-provider interface and independently administered anti-rollback authority; do not substitute local HMAC/checksum for external anti-rollback.
6. P1: connect the existing bounded model/runtime inventory contract to authenticated device evidence and service-backed operator views; preserve owner control of local model selection and privacy of prompts/files.
7. P1: finish durable ledger migration, encryption/integrity, retention, backup/restore and crash recovery; improve operator workflows without representing fixtures as live data.
8. Public P1: continue PDF worker/navigation/recovery automation and dependency remediation; mark physical-device cases NOT RUN until a real device is available.

No merge is authorised by this documentation update. Remote execution, worker dispatch and autonomous containment remain disabled. Hosted CI, schemas, fake-backed tests and operator prototypes must not be labelled production or end-to-end verification.


### Scheduled main CI reconciliation — 9 December 2026
- Enterprise current main `f008dbb45f2d0138cc64872cb883aac32b58fa71`: scheduled CI run `48200542874` passed, including PostgreSQL 16 and 17 tenant-isolation plus Ubuntu/macOS/Windows policy tests. Scheduled CodeQL run `48250335535` passed. RustSec run `48081570789` failed at “Audit root dependency lockfile”; the summary did not expose the advisory details, so do not guess the package or suppress the finding. Obtain the exact audit log and remediate via generated lockfile/dependency changes on a feature branch.
- Public current main `f300f2510810e1abfa34c1a5a4a7f59c4a72fe8c`: scheduled parser fuzz smoke `48233813772` and CodeQL `48230559625` passed. Full UJANI CI run `48066788416` failed only at Rust locked-dependency audit; frontend audit, build, workflow lint, Rust lint/tests and Tauri native tests on Ubuntu/macOS/Windows passed. Keep the cross-repository dependency remediation tracked independently; do not conflate this with Public #597's PR-level green audit.
- These default-branch audit failures are unresolved P0/P1 dependency hygiene items. A successful audit on a different PR SHA does not clear the main-branch failure. No application source was changed by this documentation reconciliation.


### Implementation continuation — 9 December 2026 (later refresh)
- Enterprise PR [#451](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/451) exact current head is `793b69d778636e891e015bd870be0cda25843bb3`. Retrieved failed workflow log for predecessor `104d8f45692d2280582eb50225fe5d7bcbb30d0d`; rustfmt required exactly two assertion line-wrap changes in `apps/control-plane/src/tenant_transaction.rs`. Applied only those two formatting changes in commit `793b69d...`. On the new exact head, customer-hosted HTTP adapter formatting/tests/Clippy, Enterprise CI, PostgreSQL 16/17 tenant-isolation, Linux/macOS/Windows policy tests, RustSec, dependency audit, CodeQL, SBOM and security-sensitive change watch all passed. PR #451 was moved from draft to ready-for-review; it remains open/unmerged pending independent review. It is still a provider-neutral async transaction/session composition contract, not a concrete PostgreSQL driver/pool/repository, deployed listener, OIDC verifier or production service.
- Enterprise PR [#455](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/455) head `61b6e55800190f4086affe1b0609b61b5e9dc60c` has all observed exact-head checks green, including PostgreSQL 16/17 tenant isolation, service-only OIDC membership resolver SQL tests, HTTP adapter, policy matrix, RustSec, CodeQL, SBOM and security watch. It is a customer-selected OIDC membership boundary and least-privilege pre-tenant PostgreSQL resolver migration, not OIDC discovery/JWKS, callback/PKCE/state/nonce, concrete repository/pool or a deployed service. No independent review is recorded; do not merge this security-sensitive SQL/RLS migration without that review.
- PRs #457 (model inventory validator parity) and #458 (HTTP security headers) remain separate draft slices with green observed exact-head CI. Preserve them; do not duplicate their tests or conflate them with production operator workflows.
- Enterprise issue #90 remains blocked on concrete customer-hosted PostgreSQL repository/pool and deployment configuration; #353 requires actual OIDC verifier/session integration; #356 requires a separately administered atomic monotonic checkpoint provider. No customer credentials or selected IdP configuration were supplied, so no production service is claimed. Keep worker dispatch disabled.


### Cross-repository integration refresh — 9 December 2026
- Public #597 is now merged at `0b6307ec8c9a80da4cabc4b501c31bd71ca4f02a` after exact-head CI passed on `60f834686cffdcc05c01b254c8730ead852472e1`. It adds source-grounded audit specificity for five peer/device identity commands and negative/positive tests for the static manifest guard. It does not close Public issue #120's runtime authorization/denial matrix.
- Public #599 has been merged forward onto current main through merge commit `fcb82d84029a509d972886c3319aa263e0d1bcf8`; its feature diff remains only the document-workflow lazy-dispatch guard and its source-order CI checker. Fresh exact-head workflows are pending.
- Public #598 was closed as a duplicate after its unique register updates were transferred to the canonical Public #596 register PR. The two products' master records remain separate and synchronized by evidence.
- Enterprise #451 remains ready-for-review with exact-head checks all green; no merge is claimed. Independent review is still required before integrating this security-sensitive transaction boundary. Enterprise #455 likewise remains unmerged pending independent SQL/RLS review.


### Enterprise integration continuation — 9 December 2026
- Enterprise PR [#457](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/457) merged at `5bc5fdcc19861ea8d49c544826c498789beeb523` after its exact-head test, PostgreSQL 16/17 isolation, Linux/macOS/Windows policy, RustSec, dependency audit, CodeQL and SBOM workflows passed. It adds a Public personal-local-only inventory v2 fixture and validator assertions for owner-consent/organisation-authorisation boundaries, no Enterprise device reference, privacy flags and unknown model capabilities. This is contract/validator parity, not a live model inventory or scheduling capability. Main post-merge checks have been triggered; no full post-merge green result yet.
- Enterprise main now contains the `serde_json 1.0.157` lockfile update through #457. This directly addresses the known 1.0.154 RustSec advisory floor; default-branch RustSec must still pass on the new main SHA before the prior audit finding is marked resolved.
- Enterprise PR #451 was refreshed against the #457 merge without losing its transaction implementation. New merge commit/head: `0569625aac7649d1844ef5c0c27476e53782c35e`. Its diff against current main contains only the async HTTP/tenant transaction implementation, policy integration and its backlog note. New exact-head CI has been queued; the previous head's green checks are predecessor evidence only.
- Enterprise PR #455 was refreshed against the #457 merge. New merge commit/head: `c1dcbeaccf68012774bf17ef614d146efc6c0fa6`. Its diff against current main contains the async membership resolver, migration 0024, SQL tests and OIDC deployment documentation; lockfile changes are already present on main. New exact-head PostgreSQL 16/17, policy, HTTP, RustSec, CodeQL and SBOM checks are queued. Independent SQL/RLS/security review remains required before merge.
- Neither #451 nor #455 is merged. #451 is ready-for-review; #455 is ready-for-review. The production PostgreSQL adapter, real OIDC/JWKS callback/session service, customer IdP deployment and independent anti-rollback provider remain unimplemented.


### Enterprise P1 hardening branch refresh — 9 December 2026
- PR [#450](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/450) was synchronized to current main `5bc5fdcc19861ea8d49c544826c498789beeb523` with a two-parent merge commit `842a5c5b7b1234f088fc58c1474e1f528b2540e8`. Its resulting diff is limited to `apps/control-plane/src/consent_anchor.rs`; an outdated duplicate backlog snapshot was removed from the PR branch and its scope/body corrected. Fresh exact-head CI is queued. It adds a five-second external anchor timeout, fails closed on timeout and drops the provider future; it does not implement the provider or prove remote commit outcome.
- PR [#458](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/458) was synchronized to current main; latest head `e7d808de205906b0eccaae337ca6916d6aa77fcd`. It adds response-header coverage across successful, unauthorized, not-found and service-error responses. Fresh exact-head CI is queued/in progress; previous head's green checks are predecessor evidence only.
- Both remain draft/unmerged pending fresh exact-head CI. No HSTS header is added at the app layer; trusted TLS termination owns HSTS because the adapter may run behind a proxy or in local tests.


### Branch-scope and exact-head corrections — 9 December 2026
- Enterprise PR #451 latest head is now `ed4d137d27bde2d8471594401da67e4b266021f3`. It includes current main after #457 and its diff is restricted to the three transaction/service code files. The stale duplicate `docs/MASTER_BACKLOG.md` change was removed; this canonical backlog is maintained in #459. Fresh exact-head CI is queued; predecessor `793b69d...` green checks do not verify this new head.
- Enterprise PR #450 latest head `842a5c5b7b1234f088fc58c1474e1f528b2540e8` has a code-only diff in `consent_anchor.rs`; outdated backlog text was removed from its diff. Fresh exact-head CI is queued/in progress.
- Enterprise PR #458 latest head `e7d808de205906b0eccaae337ca6916d6aa77fcd` is synchronized with current main; its response-header regression diff is isolated to the HTTP adapter source. Fresh exact-head CI is queued/in progress.
- All three PRs remain unmerged. Do not reuse previous-head green checks after these branch refresh commits.


## Implementation continuation — 9 December 2026 (19:18 IST)

### Integrated change
- Enterprise PR #451 merged successfully as `0a208447f121de7c785bde2bfe08471314944eb1`. Its exact head was `ed4d137d27bde2d8471594401da67e4b266021f3`; all 13 observed checks passed, including Enterprise CI, PostgreSQL 16/17 tenant-isolation, customer-hosted HTTP adapter, CodeQL, RustSec, SBOM and security-sensitive change watch. The merged code is a provider-neutral async tenant transaction boundary with fake-backed cancellation/rollback tests, not a production PostgreSQL driver or deployed service.
- Enterprise `main` is now `0a208447f121de7c785bde2bfe08471314944eb1`. Current root Cargo.lock contains serde_json 1.0.157. The default-branch RustSec audit on this exact main SHA (run `48316881569`) passed, resolving the prior serde_json 1.0.154 finding on the current main. Historical failure remains in the audit trail only.

### Active implementation branches
- Enterprise PR #453 was refreshed onto current main without creating a second PR for the same fix. New head `ccc43ad9e70b5fe9581c57b0ec8995e3d558a2f1` adds a hard maximum to caller-selected model inventory freshness windows and tests the exact 15-minute boundary plus one-millisecond widening rejection. At this update, Enterprise CI and HTTP adapter passed; SBOM passed; CodeQL and RustSec were still running. Do not call it fully verified until every required exact-head check completes.
- Enterprise PR #455 was rebased onto current main after #451 merged, preserving its existing PR. New head `a560245e7a7d88e1fa350e8f9a4ed49bfb6817d6`; it retains the provider-neutral authoritative OIDC membership resolver, narrow pre-tenant PostgreSQL SECURITY DEFINER resolver, role/privilege restrictions, byte-bounded identity inputs and PostgreSQL regression tests. Exact-head CI was queued/in progress at this update. Previous-head green checks do not verify the new SHA.

### Remaining service boundary
- PostgreSQL lease lifecycle and telemetry SQL migrations/tests already exist, including transactional admission, renewal, release, expiry and concurrency/replay/consent guards. The missing end-to-end layer is a deployed customer-hosted service adapter that composes authenticated device requests, SQL transactions, telemetry/lease functions, audit and identity providers. Do not describe the SQL migrations or fake-backed transaction contract as a deployed service.
- The operator console is already a read-only preview with live endpoint contracts, bounded model/runtime inventory rendering and advisory model/task matching. It explicitly shows unavailable state until a real authenticated service is injected; demo data is labelled synthetic. The next UI work should connect to real service data, not add duplicate display widgets.
- No remote worker dispatch, model download, autonomous containment or firewall changes are enabled.

### Cross-repository Public work
- Public PR #599 new head `0c925ee0b9ee1200a87e94f6e6df79e28f5c3dde` adds a cancellation re-check after document graph planning and immediately before the lazy dispatch gate, plus a source-order regression requirement. Hosted CI was still running. Its first Android APK attempt failed because Maven Central returned HTTP 429 while resolving Kotlin 2.3.21 artifacts; the Android job was re-run. This is an external rate-limit failure, not an application compile diagnosis.
- Public main `0b6307ec8c9a80da4cabc4b501c31bd71ca4f02a` now contains serde_json 1.0.157. The older Public RustSec failure on 1.0.154 is therefore not evidence of a current vulnerable lockfile; require a fresh current-main audit before marking it CI-verified.

### Next shared order
1. Complete exact-head CI for Enterprise #453 and #455; integrate only after all required checks pass.
2. Complete Public #599 exact-head CI, including Android retry; resolve persistent 429 with bounded retries already developed in the separate Public Android reliability PR rather than masking deterministic build errors.
3. Continue Public #120 command-by-command behavioral denial-before-side-effect coverage, avoiding duplication of #597/#599/#591.
4. Build the real customer-hosted service adapter that composes existing SQL admission/lease/telemetry functions with the authenticated HTTP and operator service ports; choose and verify the Postgres client/pool/TLS implementation before calling it production-ready.
5. Connect the existing operator console to authenticated service-backed inventory, reservation, lease, approval, receipt and health data.
6. Validate deployment-specific protected key custody and independently administered anti-rollback provider. Keep external provider credentials/customer deployment configuration as explicit blockers.


## Follow-on integration update — 9 December 2026 (19:22 IST)

- Enterprise PR #455 merged successfully as `c5ba8056d1aee7160c74d1fbcd72ec84fcf3ec8a`. Its rebased exact head was `a560245e7a7d88e1fa350e8f9a4ed49bfb6817d6`; all seven observed exact-head workflows passed: Enterprise CI, PostgreSQL/customer-hosted HTTP adapter, device-authority lease revocation, RustSec, CodeQL, SBOM and security-sensitive change watch. The merged scope is a provider-neutral authoritative OIDC membership resolver plus a restricted PostgreSQL pre-tenant lookup migration and tests. It does not implement a complete OIDC callback/JWKS client or deployed login service.
- Enterprise `main` is now `c5ba8056d1aee7160c74d1fbcd72ec84fcf3ec8a`. PR #453's freshness-ceiling fix was rebased onto this mainline (without opening a duplicate PR); new head `ad0ef205684d55ae341f2b48bd6b2d2593a4741d`. The prior #453 head `ccc43ad...` had all six checks pass, but those checks do not verify the new rebased SHA. Fresh CI is queued.
- #453 remains draft until all checks on `ad0ef205...` pass. No merge yet.
- The Enterprise default-branch RustSec audit passed after #451 merge on `0a208447...`; the current main after #455 has a new full CI/RustSec/CodeQL/adapter run queued. Keep that new main evidence separate from the already-green predecessor main SHA.

### Remaining critical integration
- The current architecture already includes PostgreSQL migrations for authenticated telemetry admission, dual consent, generation/sequence replay checks, transactional lease admission/renew/release/expiry, reservation revisions and concurrency tests. The outstanding end-to-end P0 is a real customer-hosted runtime adapter that composes those existing SQL primitives with signed device authentication, bounded HTTP ingress, authenticated tenant context, transaction rollback, audit and operator data queries.
- No PostgreSQL driver/pool/TLS runtime has yet been added to the HTTP adapter crate; do not claim that #451 or #455 supplied it. A real service deployment still needs customer database connectivity/TLS credentials, customer OIDC issuer/client/redirect configuration, and a deployment-appropriate protected key provider.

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


### Duplicate Enterprise backlog branch cleanup — 10 December 2026

- PR #454 was closed unmerged after its 7–9 December customer-hosted integration history was preserved in this register; its serde_json 1.0.157 lockfile changes are already on main in both root and control-plane lockfiles.
- PR #459 was closed unmerged after verifying its public-local model/runtime fixture and validator are identical on main, the main preflight is newer, and its unique 9 December evidence section was ported here.
- PR #461 was closed unmerged after preserving its full 9–10 December live evidence history in this register.
- PR #463 remains closed unmerged as superseded by merged #469. PRs #468/#469 are merged at the commit SHAs above.
- These closures remove overlapping stale register/dependency branches; no unique code, schema fixture, dependency update or historical evidence was discarded.


## Latest repository snapshot — 10 December 2026, afternoon

**Enterprise main:** `5e595e0911a3db1d5b8f96c88709665043bbbc74`.

- Current open-PR search: **4 open** (1 draft, 3 non-draft). This is not a merge-ready count.
- PRs #468 and #469 are merged at `3f1664d0e7aba7bbe8a42d5ca7270f16e3bd4ad9` and `344de4b33e45932c9566bc61f90cc97950ecd44a`; their exact-head CI, database isolation, adapter, CodeQL, dependency and SBOM checks passed before merge.
- Remaining open PRs at this snapshot: #456 dependency update, #440 operational evidence gates, #434 shared-contract/customer-identity documentation, and #399 dependency update.
- Issues #353/#356 remain open. Customer IdP/OIDC configuration, live PostgreSQL service composition, independent trust anchor/key custody and customer lab validation are not available from repository-only work. Remote execution remains disabled; Enterprise is still pre-alpha, not production-ready.


## 2026-12-11 control-plane integration update

- Draft [PR #476](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/476) adds an end-to-end composition regression from the async HTTP overview router through the verified-principal/tenant-transaction service. The expected order is `load → audit → commit` before HTTP 200. The predecessor exact-head run failed only rustfmt; the formatting correction is on the new head and full checks are pending.
- Draft [PR #475](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/475) adds model-inventory v2 future-clock-skew boundary tests. Its exact-head CI, PostgreSQL 16/17, CodeQL, RustSec, SBOM and security-watch checks all passed; review/merge remain outstanding.
- Existing migrations and PostgreSQL 16/17 workflows provide meaningful tenant-RLS, role-separation, OIDC membership resolver and audit-append evidence. They do not provide a production Rust PostgreSQL adapter or a deployed service.
- P0 issue #90 remains open: implement the concrete connection-pool/transaction/repository/audit composition; configure customer OIDC/JWKS and service host/TLS/cookie lifecycle; wire production key custody and an independently administered anti-rollback anchor; then verify deployment, backup/restore, revocation, connection reuse and failure recovery in a customer-controlled environment.
- Remote execution, lease dispatch and Collective Defence remain disabled. Do not convert interface tests or database migration tests into production-service claims.


## 2026-12-11 — authenticated HTTP / tenant transaction integration

**Default-branch baseline at review:** `main` = `7ce04bde08a1a0c516abbf7203bde51a72256fb0`.

- Draft [PR #476](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/476), head `81be95eddd6f121ebd63fc1e5a5e50f50eec1849`, adds a router-composition test through the injected principal verifier and `TenantOverviewTransactionFactory`. The test asserts tenant-scoped response content and `load → audit → commit` before HTTP 200.
- Exact-head workflows on that PR head passed: Enterprise CI, PostgreSQL 16 and 17 tenant-isolation jobs, customer-hosted HTTP adapter tests, CodeQL, RustSec, SBOM and security-sensitive change watch. No review approval or merge is recorded; PR remains draft.
- PR #475 clock-skew boundary tests also passed their exact-head CI/security checks and remain draft pending review.
- **Not implemented:** production PostgreSQL pool/transaction/repository/audit adapter, real configured OIDC/JWKS verifier and customer identity integration, HTTPS listener/session issuance/deployment composition, production key custody, independent monotonic anchor provider, backup/restore and customer deployment drills.
- The isolated `apps/control-plane` Cargo workspace runs `cargo test --locked` and Clippy with `--locked`. It currently has no PostgreSQL driver/pool dependency. Adding a real adapter therefore requires selecting a maintained driver/pool and regenerating/committing its lockfile in a Rust environment; the current repository-only editing environment cannot run Cargo or regenerate that lockfile. Do not add an unresolvable dependency or fake the adapter. The work is explicitly blocked on reproducible dependency resolution/build evidence, not on a design decision.
- Remote execution, lease dispatch and autonomous endpoint actions remain disabled. Keep the platform pre-alpha until the remaining identity, database, key/anchor and customer deployment gates are proven.


### Exact-head CI snapshot — PR #476, 11 December 2026

- Head: `be3eb7c9994b26f0475f4d8488e7f3c2e7aa02fc`; base remains Enterprise main `7ce04bde08a1a0c516abbf7203bde51a72256fb0`.
- Exact-head Customer-hosted control-plane HTTP adapter workflow passed both `test` and `dependency-audit` jobs. Exact-head RustSec dependency audit and security-sensitive change watch passed.
- Full Enterprise CI (policy tests and PostgreSQL 16/17 jobs), SBOM and CodeQL were still queued/in progress at this snapshot. The PR remains draft and unmerged.
- The PR now covers both success and audit-failure HTTP paths: `load → audit → commit → HTTP 200` on success; `load → audit → rollback → HTTP 503` on audit failure, with no tenant overview disclosure.


## 2026-12-11 — control-plane integration and exact-head evidence refresh

- Draft [PR #476](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/476) latest head: `048661b9b1dc8a2e715a08f68f8e90bb0f7ae168`, base `7ce04bde08a1a0c516abbf7203bde51a72256fb0`.
- Exact-head checks now pass: isolated control-plane HTTP adapter tests and dependency audit; Enterprise policy tests on Ubuntu/macOS/Windows; customer-hosted PostgreSQL tenant isolation on PostgreSQL 16 and 17; Rust dependency audit, RustSec, SBOM, CodeQL and security-sensitive change watch. PR remains draft/unmerged with no independent review approval recorded.
- Integration coverage includes both success and failure: `load → audit → commit → HTTP 200`; audit failure yields `load → audit → rollback → HTTP 503` without exposing tenant overview data.
- The isolated `apps/control-plane` workspace's lockfile currently contains no PostgreSQL driver or pool (no `tokio-postgres`, `sqlx`, `postgres`, `deadpool-postgres` or equivalent). Its workflow runs Cargo tests and Clippy with `--locked`. A real adapter must not be faked or added with an unregenerated lockfile. The next reproducible step requires a Rust dependency-resolution/build environment to select a maintained driver/pool, regenerate `apps/control-plane/Cargo.lock`, and run exact locked tests.
- The database migration suite is not a substitute for a concrete Rust repository adapter. Customer IdP/JWKS configuration, HTTPS host/session issuance, production key custody, independent anti-rollback anchor, deployment and backup/restore evidence remain open. Remote execution/lease dispatch remain disabled.
- PR #475 exact-head tests/security checks are green but still draft pending independent review.



### 2026-12-11 — identity-denial integration regression

- Extended draft PR #476 with an HTTP-router composition regression where the injected principal verifier rejects the session. The route must return HTTP 401 and the tenant transaction event log must remain empty: no transaction begin, tenant query, audit append or commit may occur before identity is accepted.
- The earlier exact-head adapter, dependency-audit, CodeQL, RustSec and security-watch checks passed on predecessor head `13f5006f853cc09940150422a494ab369c1ff888`; workflows for the new test commit `04e462296c310da65fdbf952fa2cab6da5705ba1` are running. Do not carry predecessor results forward as exact-head verification.
- The regression uses a fake principal verifier and fake transaction factory. It does not implement or validate production OIDC/JWKS, PostgreSQL pooling, TLS/session issuance, key custody or customer deployment.


## Live reconciliation — 12 December 2026

**Current default-branch baselines**
- Enterprise `main`: `c2f075716d46d388970195414e1c3746f6c2536e`.
- Public `main`: `621e124c3b7e198986da5db99bf4591462e06882`.
- Enterprise current-main CI, CodeQL, SBOM, Rust dependency audit and PostgreSQL 16/17 tenant-isolation workflows passed on the Enterprise SHA above. These are automated checks, not deployment or production-service evidence.
- Public current-main Rust lint, frontend build, Rust core tests, Linux/Windows native tests, frontend/Rust dependency audits and CodeQL passed on its main SHA; macOS native job was cancelled, so the complete cross-platform main run is not green.
- Public PR #615 latest implementation head is `9535f06196845e1bf0d346c0ae93e59ad5913861`; its source-order guard was corrected to normalize whitespace without weakening token-order requirements. Exact-head CI is running; do not merge until all required checks complete.

**Enterprise P0/P1 state correction**
- The P0 customer-hosted HTTP adapter is still a router library, not a deployable server: no production listener, OIDC/JWKS verifier, durable membership repository, production PostgreSQL driver/repository composition, configured key provider, or deployment/restore drill is demonstrated. Issue #90 remains open.
- Tenant transaction and authenticated-principal modules are provider-neutral ports with tests, not live identity/database integrations. Issue #353 remains open.
- The independent consent anti-rollback anchor remains an interface plus test fake; no separately administered production provider is connected. Issue #356 remains open.
- Model inventory v2 has authenticated intake/preflight code and a SQL admission migration, but durable transactional host composition and live operator projection remain unimplemented. Do not claim a production v2 consumer.
- Remote worker execution, dispatch and Collective Defence actions remain disabled.
- Open PRs #474 and #472 are register/documentation branches based on old main SHAs; #440 and #434 also have stale bases. Rebase/reconcile only after checking unique changes and exact-head CI. PR #399 is a stale dependency branch and requires current dependency/lockfile comparison before any action.

**Next ordered work**
1. Public: complete #120 command-level authorization/receipt audit and verify PR #615 at its exact current head; reconcile stale #610 without losing unique functionality.
2. Enterprise: implement the production-capable host composition in #90 only where customer infrastructure-independent code can be safely completed; otherwise preserve strict adapter ports and add integration tests. The customer must supply IdP, PostgreSQL, protected key provider and independently administered anti-rollback service for deployment validation.
3. Enterprise: complete model-inventory v2 schema-to-typed-projection and atomic persistence composition; retain v1 compatibility during migration.
4. Both: keep the shared task contract and inventory schemas unchanged unless a demonstrated incompatibility requires a coordinated versioned change.


## 2026-12-12 — Enterprise model-inventory v2 typed projection

- Draft PR #478 adds `crates/ujani-enterprise-policy/src/model_inventory_v2.rs`, a strict deny-unknown-fields typed projection for the shared v2 model/runtime inventory schema. The existing v1 matcher/API is unchanged.
- Required nullable wire properties use an explicit wrapper so omission is not silently converted to `None`. The projection adds bounded nested collections and numeric/text validation, duplicate/reference checks, evidence semantics, privacy checks and local-vs-organisation collection-context consistency.
- Focused tests cover valid projection/unknown states, unknown fields, missing required nullable fields, unknown runtime references, privacy violations, duplicate runtimes and invalid consent context.
- The projection must only be called after the shared Draft 2020-12 schema validator. It does not authenticate devices, consume replay state, persist inventory or append audit records. The host still must atomically re-check tenant, key generation, owner-consent generation, administrator authority and replay state in the tenant transaction.
- Draft PR #478 exact-head CI is required; no compile/test pass is claimed until those workflows finish. Keep v1 matching and remote execution disabled until the production v2 host integration is verified.


### Exact-head refresh — PR #478

- Follow-up tests now explicitly cover the v2 runtime collection ceiling, MIME-type syntax and context-token numeric bound.
- Latest source/test commit: `8605fd73b08a1bf974a1c93130023dadf00a4349`. The documentation refresh and this test addition require fresh exact-head CI; no earlier run is reusable as a final result.
- The typed projection remains deliberately separate from JSON Schema validation and authenticated persistence. No v2 production ingestion or operator projection is claimed.


## 2026-12-12 — merge evidence reconciliation for model/runtime inventory v2

- PR #478 is **merged** into `main` as `feee1b4456add6fdac2468fa09b5b2134c97d109`; the typed projection and its regression tests are now part of the main branch. This supersedes the earlier draft/pending wording above.
- Exact PR-head `e7f61ff3ff9498437d5c9e94eee98478565c8c7e` passed Enterprise policy tests on Ubuntu, Windows and macOS; PostgreSQL 16 and 17 tenant-isolation integration; customer-hosted HTTP adapter tests; CodeQL; Rust dependency audit; SBOM; and security-sensitive change watch.
- The merge commit's post-merge push workflows are running separately; do not reuse PR-head results as post-merge CI evidence.
- The projection remains an additive library component. It is not yet called by a production inventory ingestion/persistence path. OIDC/JWKS verification, durable membership resolution, tenant-scoped PostgreSQL transaction composition, audit/checkpoint anti-rollback and customer-managed key provisioning remain release blockers under issues #90/#353/#356. Remote execution remains disabled.


## Live engineering reconciliation — 18 December 2026

This entry supplements the historical 27 November backlog snapshot. Current default-branch baseline: Enterprise `main` `c4dab170f37e83aa34abf5c2e4e04add0be2fceb`; Public AI `main` `bb96c78a9e2bd919b403036f64e548acf5e0c64a`. Product repositories remain independent.

### Current PR and issue status
- **#503 — model inventory v2 HTTP ingress:** open; bounded opt-in transport only. It forwards exact bytes and allowlisted device-auth headers to an injected service. It does not itself verify signatures, current enrollment, tenant, owner/admin consent, full schema, replay or durable atomic persistence.
- **#504 — tenant transaction begin timeout regression:** open draft; current code head `c52164333448255854c99299ecabf1b08e9de685` (test implementation `a00907dd52c9715d70c1e6ec0781a92d09843a5e`, followed by the final rustfmt correction). Adds an HTTP-level fail-closed timeout regression and verifies the pending begin future is dropped. Initial exact-head CI failed at rustfmt before tests; formatting was corrected and a new run started. No passing result is asserted in this entry. This test does not prove that a future PostgreSQL pool adapter safely resets/rolls back a connection after cancellation.
- **#505 — operator-console stale task-match request race:** open draft; protects newer request state from an invalidated request's late `finally` block. No new endpoint or execution authority.
- **#494 — async tenant overview/telemetry router**, #497 — closed-field readiness validation, #499 — bounded consent-anchor reads, and #478 — typed inventory v2 projection are merged foundations, not a complete deployed host.
- **#90** remains open for the authenticated self-hosted control plane; **#353** remains open for a verified-principal-bound tenant database transaction; **#356** remains open for a separately administered monotonic anti-rollback anchor. These are release-blocking for any worker pilot.

### Next acceptance sequence
1. Compose a real customer-hosted OIDC verifier and HTTPS host using verified issuer/audience/state/nonce, membership and role checks; mint server-side principals only after verification.
2. Bind the principal to one bounded tenant-scoped PostgreSQL transaction; enforce tenant/role context in the repository/database; test cancellation, rollback, connection reuse, concurrency and cross-tenant isolation with PostgreSQL 16/17.
3. Connect model inventory v2 to full schema validation, device/key trust recheck, owner consent plus administrator authorisation, replay/idempotency claim, and inventory+audit atomic commit.
4. Implement the separately administered monotonic anchor and keep consent/lease authority pending until accepted and verified.
5. Only after these foundations, proceed to durable reservation/lease admission, authenticated device agent, OS isolation and receipt-verified execution.

### Evidence limitations
- PR #504 exact-head CI after formatting correction was still running when this entry was prepared; no result is claimed.
- Branch and closed-PR listings were limited to the first 100 entries; stale branch cleanup is not complete.
- Dependabot alert enumeration was unavailable through the connected GitHub interface; open dependency-update PRs remain to be reviewed.
- No local Rust build/test, real customer OIDC/PostgreSQL deployment, external anchor service, customer KMS/HSM, OS key-store matrix or physical-device verification was available in this cycle.
- Do not enable remote execution, model distribution, or Collective Defence from these partial foundations.


## Live engineering cycle — 24 December 2026

### Current repository baseline
- Enterprise `main`: `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`; includes PR #520 lease-revocation regression.
- Public AI `main`: `570947cca2a11ad346d7697d774e9a4b4ecd5bb3`; includes PRs #650 and #651.
- Enterprise post-merge CodeQL, Rust dependency audit, SBOM and customer-hosted HTTP adapter workflows passed on the current main SHA. Enterprise combined CI remained queued at last check.
- Public post-merge CodeQL and SBOM passed on current main; full CI remained in progress.

### Enterprise P0/P1 current-main successor
- PR #522, branch `hardening/telemetry-auth-envelope-post-merge-20261224`, head `344827325b868fa72dba6615237db704ed2ca66a`, parented directly on current main.
- Rebased the one-file HTTP adapter allowlist and negative ingress regression from stale-base PR #521 after #520 merged. PR #521 was closed as superseded.
- Exact-head workflows are queued at this register snapshot. The envelope allowlist rejects unknown, duplicate, incomplete, empty, whitespace/control-bearing, non-ASCII and oversized device-auth headers before trusted-service dispatch and strips caller tenant/role/user hints.
- This is not cryptographic signature verification, OIDC identity, authoritative tenant membership, replay protection or consent enforcement. Remote execution remains disabled.

### Enterprise P0/P1 platform dependencies
- #90 remains open for the deployable customer-hosted authenticated HTTP/OIDC control plane.
- #353 remains open for verified-principal-bound tenant PostgreSQL transaction composition. Existing SQL role/tenant isolation tests do not authenticate an HTTP caller or prove a production OIDC adapter.
- #356 remains open for a separately administered monotonic consent anti-rollback anchor.
- #352 remains open for production OS key-store adapter and physical credential-manager validation; cross-process lock regressions do not prove real key custody.
- #512 remains an open candidate for bounded consent-checkpoint store operations; its base is stale and must be compared/rebased before reuse. Do not duplicate timeout handling without reviewing current source and exact-head tests.

### Current mainline verification and limitations
- PR #520 merged as `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`. Its exact-head checks passed before merge; current-main CI was still queued.
- PR #522 is open/draft pending exact-head CI and review.
- Previous current-main macOS CI cancellation retry was queued at last inspection; no successful retry is claimed.
- Dependency-alert enumeration, local Rust builds, customer OIDC/PostgreSQL deployment, external anchor service, KMS/HSM custody, physical device and production key-store tests were not available in this cycle.
- Keep remote execution, worker dispatch, model distribution and Collective Defence disabled until the full trust, consent, authorisation, replay, isolation, lease and result-verification lifecycle is implemented and evidenced.


### Post-merge successor verification refresh — 24 December 2026
- PR #521 is closed unmerged and superseded by PR #522. PR #522 head `344827325b868fa72dba6615237db704ed2ca66a` is one commit directly on current Enterprise main `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`; it carries the bounded device-auth HTTP envelope allowlist and denial-before-dispatch tests in `apps/control-plane/src/lib.rs` only.
- On PR #522 exact head, security-sensitive change watch passed; dependency audit and SBOM were in progress; CodeQL, customer-hosted adapter and combined CI were queued at last inspection. No merge is claimed.
- Enterprise current-main post-merge CodeQL, Rust dependency audit, SBOM and customer-hosted HTTP adapter workflows passed. Combined Enterprise CI remained queued; the earlier macOS retry also remained queued.
- PR #523 is open/draft and documentation-only, based directly on current Enterprise main. It is not merged.
- PR #520 merged as `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`; exact-head checks passed before merge. Post-merge combined CI remained queued.


---

## Live master-backlog reconciliation and duplicate-work audit — 24 December 2026

**Current baseline:** Enterprise main `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`; Public main `570947cca2a11ad346d7697d774e9a4b4ecd5bb3`. The canonical cross-project feature and score audit is maintained in Public `docs/ENGINEERING-AUDIT-REGISTER.md`; this entry preserves the Enterprise-specific execution state.

### Product purpose and current maturity

UJANI Enterprise AI is intended to be a customer-hosted organisation control plane for trusted devices and office resources. It should authenticate administrators and devices, bind identities to tenants, obtain device-owner and administrator consent, accept trustworthy telemetry, admit capacity, reserve resources, schedule workloads, enforce isolation, verify results and maintain durable audit/recovery evidence. It is currently a pre-alpha policy, persistence, service-port and operator-console prototype—not a deployed fleet manager, live scheduler or remote-execution product.

### Implemented foundations that must not be recreated

| Existing mainline foundation | Current evidence | What it does not complete |
|---|---|---|
| Device enrollment, identity, signatures, rotation and revocation | Policy and persistence modules plus regression coverage | Production device agent, live customer identity and real key-provider validation |
| Authenticated principal and tenant transaction ports | Provider-neutral principal/transaction modules and router composition tests (#476) | Production OIDC/JWKS, membership source, PostgreSQL pool/adapter and deployed host |
| Tenant database isolation | SQL role/RLS migrations and PostgreSQL 16/17 integration workflows | Authenticated HTTP caller bound to a production database transaction |
| Model inventory v2 | Bounded HTTP ingress (#503), typed strict projection (#478), schema/migration foundations | Authenticated replay/idempotency, transactional inventory+audit persistence and live operator projection |
| Tenant transaction timeout/cancellation | Fail-closed begin timeout regression (#504) | Real pool rollback/reset and connection-reuse validation |
| Operator console request race | Stale task-match request regression (#505) | Live authenticated operational data and full admin workflow |
| Consent checkpoint orchestration | Anchor interfaces and pending-checkpoint store abstraction | Separately administered production monotonic provider, rollback/fork recovery and deployed durable store |
| Protected key operations | OS key-store adapters and cross-process lock lifecycle tests | Real Credential Manager/Keychain/Secret Service provider validation and customer key custody |
| Lease control and reservation | Durable local ledger and revoked-device renewal invariant (#520) | Full production service/device lifecycle, live scheduler and remote execution |

### Duplicate and successor reconciliation

- #503, #504 and #505 are merged. Do not repeat bounded inventory ingress, tenant-transaction-begin timeout tests or operator stale-request race fixes.
- #476 and #478 are merged. Do not recreate HTTP-router/verified-principal/tenant-transaction composition tests or the strict model-inventory-v2 projection. Production adapters remain separate gaps.
- #520 is merged; its revoked-device lease-renewal regression proves reservation state is unchanged after rejection. #521 is closed as a stale predecessor; #522 is its current-main successor and only validates bounded device-auth header framing/allowlisting.
- #509 and #511 are closed consent-timeout predecessors; #512 is the only current candidate for pending-checkpoint store timeouts. It is based on an older main SHA and must be rebased/reviewed against current consent authority before any new implementation. Do not add a second timeout wrapper.
- Issue #353 remains the production identity-to-tenant-transaction gap; existing tests do not justify creating another fake transaction harness. Implement the real adapter once the locked dependency/build environment and customer configuration are available.
- Issue #356 remains an independent trust-domain/anti-rollback provider requirement; do not implement it as another table in the same database or mistake KMS key custody for monotonic compare-and-append.
- Issue #352 remains real OS credential-provider validation; the cross-process file-lock and in-memory lifecycle tests are not physical provider proof.
- No branch deletion was performed. Delete stale branches only after checking all PRs, unique commits, supersession and historical evidence.

### Current Enterprise PR and verification status

- #522 is open/draft at `344827325b868fa72dba6615237db704ed2ca66a`, directly based on current main. Exact-head security watch, SBOM, Rust dependency audit and customer-hosted HTTP adapter passed; CodeQL and combined CI were still running at last inspection. It rejects malformed/ambiguous device-auth headers and strips caller tenant/role/user hints; it is not cryptographic device verification, OIDC or consent.
- #523 is open/draft documentation-only backlog refresh at `674e7a152248abc962dc70f951bdd12b42cc4852`; its exact-head CI/security checks were queued or in progress. It is not merged.
- Enterprise post-merge CodeQL, Rust dependency audit, SBOM and customer-hosted adapter workflows passed on current main. Combined CI and macOS retry were not confirmed green.
- Do not reuse predecessor PR checks as exact-head or post-merge evidence.

### Ordered remaining Enterprise completion

1. **P0 identity/service:** production HTTPS host, configured OIDC/JWKS verifier, authoritative membership/role resolver and secure session lifecycle (#90).
2. **P0 database:** concrete maintained PostgreSQL pool/driver/repository; verified-principal-bound tenant transaction; tenant/role context enforcement; cancellation-safe rollback/reset/connection reuse; concurrency, pool reuse and cross-tenant adversarial tests (#353).
3. **P0 consent authority:** independent monotonic compare-and-append trust service, verifiable receipts, pending authority until accepted, rollback/fork/outage/recovery tests (#356).
4. **P0 key custody:** actual OS key-store providers, ACL/headless operation, key rotation/revocation/recovery and physical/hosted platform evidence (#352).
5. **P1 live agent and telemetry:** authenticated device agent, trustworthy freshness/provenance, device health and capacity integration.
6. **P1 scheduler and execution:** authoritative transactional reservation/lease/replay, live placement, OS-enforced isolation, heartbeat/cancellation and independently verified results.
7. **P1 operations:** authenticated live operator console, audit search, incident/recovery, backups/restore and deployment documentation.
8. **P1 connectors/Collective Defence:** read-only authenticated event pipeline first; dual opt-in, independent rollback protection and false-positive/privacy review before any action.

**Safety decision:** remote execution, dispatch, model distribution and Collective Defence remain disabled. No production readiness or human-testing clearance is claimed. The Enterprise core-workflow score remains 5.3/10 and the architecture score 7.0/10 as a conservative evidence-based estimate; see the canonical cross-project register for the rationale and full scorecard.

**Environment limitations:** no local Rust build, customer OIDC/PostgreSQL deployment, external anchor, KMS/HSM, real credential-manager provider or physical device validation was performed in this update. Do not invent deployment evidence or dependency-alert status.


### Exact-head verification correction — 24 December 2026, later refresh
- Enterprise PR #522 exact head `344827325b868fa72dba6615237db704ed2ca66a` now has all six recorded checks passed: Enterprise CI, CodeQL, SBOM, Rust dependency audit, customer-hosted HTTP adapter and security-change watch. It remains draft/unmerged pending independent review and does not close production OIDC, cryptographic device verification, authoritative membership, consent or replay requirements.
- Enterprise backlog PR #523 exact head `89ae96a0ce64ec52c4d56517bb1d9243c6896640`: CI was queued; dependency audit, SBOM, CodeQL and security-change watch were in progress. Do not mark the register PR verified until all exact-head checks complete.
- No merge was performed in this refresh.


### Latest exact-head verification refresh — 24 December 2026
- Enterprise PR #522 head `344827325b868fa72dba6615237db704ed2ca66a` has all six recorded exact-head workflows passed: Enterprise CI, CodeQL, SBOM, Rust dependency audit, customer-hosted HTTP adapter and security-change watch. This verifies the bounded HTTP device-auth header envelope change and its tests only; it does not implement cryptographic signature verification, OIDC/JWKS, authoritative membership, replay protection or consent.
- Enterprise backlog PR #523 exact head `fc37774b017efc5e069e4fcbf48048a3e0de833c` has CI, CodeQL, SBOM, Rust dependency audit and security-change watch passed. It remains open/draft and unmerged.
- Public PR #653 Android APK assembly failed after the Android arm64 Rust compile passed because Maven Central returned HTTP 429 for Kotlin Gradle plugin artifacts. A retry (attempt 2) was in progress at the latest check; this is an external rate-limit event, not evidence of an Android Rust source compile failure.
- Public PR #655 Linux and Windows installer-size build/report steps passed; the macOS job was cancelled and its workflow retry was queued. The exact macOS cause remains unknown; do not call it a confirmed size-threshold failure.
- No merge was performed. Preserve the separation between exact-head CI success and production identity/database/consent/key-custody deployment evidence. Remote execution, dispatch, model distribution and Collective Defence remain disabled.


### Automation refresh — 24 December 2026, 13:41 Qatar time

- Enterprise default branch `main`: `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`. Public default branch `main`: `570947cca2a11ad346d7697d774e9a4b4ecd5bb3`.
- Enterprise PR #522 exact head `344827325b868fa72dba6615237db704ed2ca66a`: all six exact-head workflows passed (Enterprise CI, CodeQL, SBOM, Rust dependency audit, customer-hosted HTTP adapter and security-change watch). It remains draft/unmerged; no independent approval or production identity/tenant/consent/replay proof is inferred.
- Enterprise current-main push CI has Linux, macOS, Windows and PostgreSQL 16/17 jobs passed; current-main CodeQL, SBOM, Rust dependency audit and HTTP adapter workflows also passed.
- Enterprise PR #523 remains documentation-only, open/draft at head `096ec7b86034166b62658d3878f6937c53684a80`, based directly on current main. This register refresh is not a feature implementation.
- Public mainline push CI, CodeQL and SBOM passed at `570947cca2a11ad346d7697d774e9a4b4ecd5bb3`. Public PR #656 exact head `d7a0250270f181aeedb625a035e8f9484674cf97` has CI, CodeQL, Android compatibility, SBOM and security watch passed; installer-size audit workflow concluded failure because its macOS job was cancelled while Linux and Windows jobs succeeded. Treat as unresolved platform verification, not a confirmed size regression.
- Highest unfinished Enterprise item remains the authenticated v2 inventory acceptance transaction: compose full JSON Schema validation, typed v2 projection, current device/key/owner-consent/admin-authorisation generation checks, monotonic replay claim, tenant-scoped persistence and audit receipt in one rollback-safe transaction. Existing intake/preflight and SQL migration are foundations only; no production host adapter is proven.
- Operator v2 projection schema/fixture/validator exist, but authenticated tenant-scoped read source/API and live console rendering remain unimplemented. Do not synthesize v2 data from v1 overview fields.
- No local Cargo formatting/clippy/test execution, external identity/database/key provider, production key custody, customer deployment, or physical-device verification was available through this GitHub-only execution surface. No merge and no remote execution/dispatch/model distribution were performed.



### Later engineering follow-up — 24 December 2026
- Enterprise PR #524: `fix/control-plane-inventory-auth-header-ascii-20261224`, latest head `86b9375e38a9b5ea4d2fa57bd3c43c26a1aa6334`, based on `main` at `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`.
- Adds visible-ASCII validation to the model-inventory HTTP authentication envelope, matching the telemetry ingress boundary. Empty, whitespace-only, control-bearing, non-ASCII and oversized key-id/signature values are rejected before body buffering or trusted-service dispatch. Negative tests assert no dispatch.
- Earlier superseded PR head `1df053b6a2b691e4f666446612b2bd2b37c1dd94` failed the control-plane CI formatting check; rustfmt corrections were committed at `d260063f8f423853c2bd2058f0e93724a94b72ac`. The earlier superseded head `d20f75f9bd6cc49ce586816c409ee57bc0bab74d` also failed the formatting check on one long test chain; the rustfmt correction was committed at `86b9375e38a9b5ea4d2fa57bd3c43c26a1aa6334`. At head `86b9375e38a9b5ea4d2fa57bd3c43c26a1aa6334`, the sensitive-change watch and formatting check have passed; isolated control-plane HTTP tests, Clippy, platform policy tests, PostgreSQL 16/17, CodeQL, SBOM and dependency audits were still running or queued at the latest check. Do not mark tested or CI-verified until the latest head's checks pass. Do not mark tested or CI-verified until its own checks pass.
- This is transport-envelope validation only. Device signature verification, current key generation, owner/admin consent, full schema validation, replay claims and atomic tenant persistence remain the trusted service's responsibility. No execution rights are granted.
- Public AI remains independently versioned. Public PR #656 head `d7a0250270f181aeedb625a035e8f9484674cf97` has its current reported Rust tests, lint, CodeQL, SBOM, Android compile and Linux/Windows/macOS installer checks passed. Public main has a most-recent macOS native test run cancelled, while an earlier run on the same main SHA passed; keep the cancelled rerun visible rather than erasing it.
- Dependabot alert enumeration is not supported by the connected GitHub interface in this session. Open dependency PRs are visible (Enterprise #491 serde, #399 aes-gcm; Public #637 serde and several older updates); review their exact heads before merging.
- No merge was performed. Local Cargo commands, customer OIDC/PostgreSQL deployment, production key custody and physical-device tests were not available.


### Cross-repository integration pass — 24 December 2026, 19:25 Qatar time

- Current default branches: Enterprise `main` `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`; Public `main` `570947cca2a11ad346d7697d774e9a4b4ecd5bb3`.
- Compatibility evidence: task-contract v1 schema and shared-contract manifest are byte-identical across both repositories (schema Git blob `566a0d72babd58636a3ef40e55b5c44168776522`). Model/runtime inventory v2 schema and shared v2 vector are also byte-identical (blobs `6f1d5a6dd3b70a4b5e78203a20a67b71ed35a489` and `7d3bc7b6990d0572547e2312a97032f5486539a8`). The schema covers task identity/version, sender/audience, payload digest/size, privacy/data classification, capability/scope, CPU/MiB/runtime/output limits, expiry/nonce, consent/required approvals, enrolled-device trust, signature, task-state sequence and signed receipt references/digests. This is a shared wire contract only; each product remains independently implemented and installable.
- Validator parity remains in progress: Public PR #648 adds negative Ed25519 mutation and signature-byte tests; Enterprise PR #514 fixes the corresponding canonical NUL-separated preimage test. Neither change is merged. Avoid duplicating the test logic in another PR.
- Enterprise PR #524's initial exact-head CI and HTTP-adapter runs failed on `clippy::unnecessary_box_pin` in the existing fake consent-anchor test executor, not on the header validation. Corrected with commit `b4520dcc2c86d7c455b6b93975ee5f9a585531fa` (`std::pin::pin!`) on the same PR branch. Fresh exact-head workflows are running; do not mark verified until all applicable checks complete.
- Enterprise PR #522 exact head `344827325b868fa72dba6615237db704ed2ca66a` has all six workflows passed. Enterprise PR #523 remains the existing backlog update branch; its latest CI retry was queued after macOS cancellation. Current-main Enterprise CI's macOS policy job retry was accepted; successful Linux/Windows and PostgreSQL 16/17 jobs plus CodeQL/SBOM/dependency audit/HTTP adapter are recorded separately.
- Public PR #656 exact head `d7a0250270f181aeedb625a035e8f9484674cf97` has CI, CodeQL, SBOM, Android compatibility, security watch and installer-size audit passed; unsigned preview installers skipped by policy. Public PR #653 exact head `4c8dc4bee3884177b5ff9f1aa26e8e8e81ffd65d` has its listed workflows passed. PR #655 Linux PDF worker boundary remains partial; its macOS installer-size job retry is pending.
- P0: compose the authenticated v2 inventory transaction (schema + typed projection + enrolled device/key generation + current owner/admin consent + monotonic replay claim + tenant-scoped durable persistence + audit receipt) with rollback and concurrency tests. The current SQL migrations are primitives, not an authenticated intake host. P0 also includes current consent withdrawal/revocation enforcement and protected customer key custody. Remote dispatch/execution stays disabled.
- No production OIDC/JWKS or customer PostgreSQL deployment, external monotonic anchor, KMS/HSM, OS isolation proof, physical-device testing, or local Cargo commands were available in this pass. No merge or release.



## Daily hardening evidence — 25 December 2026

- Current default-branch baseline remains `main` at `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`. Its push-triggered Enterprise CI, CodeQL, SBOM, Rust dependency audit and customer-hosted HTTP adapter workflows completed successfully on that exact SHA.
- PR #524 exact head `b4520dcc2c86d7c455b6b93975ee5f9a585531fa` now has all six applicable workflows successful: Enterprise CI, CodeQL, SBOM, dependency audit, HTTP adapter and security-change watch. It remains draft/unmerged pending review.
- New PR #525 adds PostgreSQL regression cases for already-expired inventory request authorizations and authorizations exceeding the 30-second limit. The tests assert denial does not consume a replay ID, advance the device inventory revision, or write an admission audit receipt. Exact current head: `b6228cf2a3454225169ed30dbff473c9b40aa223`. At this register update, its exact-head Enterprise CI is queued, SBOM is in progress, dependency audit is pending, CodeQL is queued, and security-change watch passed. Do not carry checks from its previous head forward.
- Migration `0014_atomic_model_inventory_v2_admission.sql` already contains the tenant-scoped post-authentication transaction. The remaining P0 is the authenticated HTTP/service composition, including full schema validation, trusted tenant derivation, signature/key verification, and end-to-end transaction/receipt proof. Do not create a second SQL admission implementation.
- No local PostgreSQL execution, customer OIDC/PostgreSQL deployment, protected production key custody, physical-device verification, or remote execution was performed. Remote dispatch remains disabled.


## Follow-up verification — 25 December 2026

- Enterprise PR #525 exact head `b6228cf2a3454225169ed30dbff473c9b40aa223`: PostgreSQL 16 and 17 tenant-isolation jobs passed, Ubuntu and Windows policy tests passed, SBOM, CodeQL, dependency audit and security-change watch passed. The macOS policy job was cancelled and a targeted retry is queued; therefore the aggregate CI is not yet green. PR remains draft/unmerged.
- The added SQL cases reject an already-expired request and a request whose expiry exceeds the 30-second maximum, and assert no replay claim, inventory revision change or admission audit receipt on denial. The PostgreSQL CI tests are the verification source; no local PostgreSQL run is claimed.
- Enterprise #524 remains separate: its earlier Clippy correction is not duplicated by #525. Continue only after the current exact-head workflow result is known.
- No customer-hosted OIDC deployment, protected key custody, physical worker isolation, or remote execution was performed. Remote dispatch remains disabled.


## Live reconciliation — 25 December 2026

- Current Enterprise `main`: `602cb40d3dc5aa8c3143552872458a4689cb5bd7`.
- PR [#523](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/523) merged at `0f7bf80b1e689ee9d4172dfd91c6f157cc56d074`: reconciles the prior backlog evidence.
- PR [#525](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/pull/525) merged at `602cb40d3dc5aa8c3143552872458a4689cb5bd7`: adds PostgreSQL admission regressions for already-expired and overlong request authorizations, asserting denial does not consume replay IDs, advance inventory revision or write audit receipts. PostgreSQL 16/17 and cross-platform policy CI, CodeQL, SBOM, dependency audit and security watch passed on the exact PR head. This does not test expiry caused by lock-wait contention.
- Main-head Enterprise CI, PostgreSQL 16/17, SBOM, CodeQL and dependency audit were running when this update was prepared; post-merge verification remains pending.
- PR [#524] remains open and non-mergeable pending rebase/conflict resolution; do not treat its exact-head passing adapter checks as current-main integration evidence.
- P0 blockers remain [#90](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/issues/90) and [#353](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/issues/353): production authenticated HTTP/device identity to tenant-bound database transaction composition. [#356](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/issues/356) remains the independent consent-audit rollback-anchor gap. Remote execution stays disabled.


## Integration pass — 25 December 2026 evening refresh

- Rechecked exact Enterprise main `602cb40d3dc5aa8c3143552872458a4689cb5bd7`. SBOM (51795780044), Rust dependency audit (51795780096) and CodeQL (51795780142) passed. Enterprise CI run 51795780097 was initially non-green only because its macOS policy job was cancelled; a targeted rerun was accepted and is queued. PostgreSQL 16/17 and Linux/Windows policy jobs on that run passed. Do not mark post-merge CI green until the macOS rerun and aggregate workflow complete successfully.
- PR #524 head `b4520dcc2c86d7c455b6b93975ee5f9a585531fa` passed Enterprise CI, CodeQL, SBOM, Rust dependency audit, security-watch and control-plane adapter checks. It remains draft/unreviewed and is based on older main `2f30cebc51e92e0b89c4fb90479bcecdc096e95f`; refresh/rebase and review before merge. GitHub currently reports mergeable; this does not remove the stale-base or review requirements.
- PR #522 head `344827325b868fa72dba6615237db704ed2ca66a` passed the same six exact-head workflows, but is draft/unreviewed and also based on the older `2f30cebc...` base. Reconcile with #524's separate inventory versus telemetry ingress scope and refresh against current main before integration.
- PR #526 register update head `366d4d4871cd877b6a36244160e39cff87e86e71` passed Enterprise CI, CodeQL, SBOM, Rust dependency audit and security-watch. It is documentation-only and based on current main.
- P0 blockers #90/#353 remain the production authenticated service and tenant-bound identity/transaction composition; #356 remains the independent external rollback-anchor/KMS trust-domain gap. Remote execution remains disabled.


## Engineering reconciliation — 28 December 2026

**Live baseline and exact-main evidence**
- Rechecked Enterprise `main`: `602cb40d3dc5aa8c3143552872458a4689cb5bd7`. The latest observed main commit remains the 25 December baseline; no newer main commit was returned by the live commit search.
- Push-triggered main workflows on that exact SHA are now all completed successfully: Enterprise SBOM (51795780044), Rust dependency security audit (51795780096), CodeQL (51795780142), and Enterprise AI CI (51795780097). This corrects the earlier 25 December pending/cancelled macOS note: the current aggregate main CI is green. It does not establish customer deployment, physical-device, protected-key, production OIDC, or release verification.

**Open Enterprise implementation PRs — exact heads**
- #524 model-inventory authentication-envelope validation: head `b53d0527345580654b6c889506cb52587607b75a`; Enterprise CI, CodeQL, SBOM, Rust dependency audit, security-sensitive change watch and customer-hosted HTTP-adapter workflow all completed successfully on this exact head. It remains draft/open and has no submitted review recorded at this check. Scope is malformed/ambiguous header rejection before body buffering/dispatch; it does not implement device-signature verification, authoritative tenant identity, full schema validation, replay claims or atomic persistence.
- #528 bounded consent-checkpoint operations: head `3c81c2c1b49c6b52b580644154482935d96a8c22`; all six applicable workflows (Enterprise CI, CodeQL, SBOM, dependency audit, security watch and HTTP adapter) completed successfully on this exact head. It remains draft/open. Timeout handling does not prove production database-adapter cancellation safety or external anti-rollback anchoring.
- #527 task-signature tamper-preimage correction: head `f07080d92530bfcb0da0e708290179a1e77458e6`; Enterprise CI, CodeQL, SBOM, dependency audit and security watch completed successfully on this exact head. It remains open/unmerged. This is a contract-test correction, not runtime execution authorization.
- #529 strict device-telemetry authentication envelope: head `9c4e3520d920837fd2590853081a120fbde4f3de`. CodeQL, SBOM and security watch passed; the aggregate Enterprise CI did not pass because the macOS policy-test job was cancelled while Ubuntu/Windows and PostgreSQL 16/17 jobs passed. Its control-plane HTTP-adapter workflow's test job passed, but its dependency-audit job failed on the current RustSec advisory. Fresh exact-head verification is required before merge.
- #530 RustSec reverse-dependency diagnostics: head `cb3b13de3a7947d11d99a86204da3abe3fa2a840`; security-sensitive change watch, CodeQL and SBOM passed; Rust dependency audit completed with failure; Enterprise AI CI remained queued at the latest observation. This is diagnostic-only: it does not suppress the advisory or remediate the vulnerable dependency. Keep the RustSec failure visible and recheck the aggregate CI before merge.
- #526 is the existing documentation reconciliation PR being updated by this entry; no duplicate backlog/register PR is being opened.

**P0 issues and architecture boundaries**
- #90 authenticated self-hosted HTTP control plane, #353 authenticated-principal-to-tenant database context, and #356 independently protected consent anti-rollback anchor remain open. Passing database migration tests and transport-envelope validation do not by themselves complete the production authenticated service path.
- The register's existing transactional PostgreSQL evidence is useful and must be reused. Do not create another independent reservation, replay, lease or audit ledger. The remaining gap is production service composition, authoritative identity/membership, protected key custody and deployment/integration evidence.
- Remote execution, autonomous endpoint containment and endpoint-control actions remain disabled. Device enrollment does not itself grant trust, workload consent or scheduling authority.

**Dependency-security correction**
- The live exact-head runs show the RustSec audit failing on the affected PR #529 path; Public's #665 and Enterprise's #530 are diagnostic-only work to preserve reverse-dependency evidence after an audit failure. Do not describe either as a fix. Establish the actual activated dependency path and reproducible lockfile resolution before changing versions or claiming remediation.
- No advisory is allow-listed or suppressed. Keep the audit failing until the affected dependency is demonstrably removed or patched and the exact-head audit passes.

**Evidence limits and next actions**
- No local Cargo execution, production OIDC/JWKS configuration, customer-hosted deployment, production KMS/HSM/TPM provider, external monotonic anchor, physical endpoint test or independent security review was performed in this reconciliation.
- Next Enterprise order: (1) keep #90/#353 as the architectural P0; (2) complete #356 only with a real, separately trusted anchor design; (3) resolve the RustSec dependency based on activated reverse-path evidence; (4) finish #529 exact-head macOS and dependency verification; (5) obtain review and integration evidence for #524/#528/#527 without treating green CI as production readiness.
- This entry records GitHub evidence only. It does not declare Enterprise production-ready or authorise remote execution.


## RustSec reverse-path clarification — Enterprise PR #530, 28 December 2026

- Exact diagnostic head: `cb3b13de3a7947d11d99a86204da3abe3fa2a840`; RustSec audit job `161729035424` failed on RUSTSEC-2026-0724 for `zbus 4.4.0` (medium; advisory identifies zbus 5.19.1 or >=6.9.0 as patched).
- Exact-head Cargo reverse-path diagnostics show `ujani-enterprise-policy -> keyring 3.6.3` is active, and `ujani-control-plane-http -> ujani-enterprise-policy -> keyring 3.6.3` is active. However `zbus 4.4.0` and `secret-service 4.0.0` are present in Cargo.lock but are not activated in the reported all-features/all-targets graph. Thus the Cargo.lock audit failure is real, but the observed graph does not establish an active zbus runtime path. Do not mark the advisory resolved or dismiss it as harmless.
- The same scan reports separate unmaintained/yanked dependency warnings. No advisory suppression or allow-list was added.
- PR #530 remains diagnostic-only; it does not patch the lockfile or upgrade the credential backend. Next safe action is a reproducible Cargo resolver/lockfile regeneration with a reviewed minimal diff, then locked checks, tests, Clippy, RustSec and platform-specific validation. Do not hand-edit Cargo.lock or change the existing keyring backend without a verified compatibility plan.
- PR #529's cancelled macOS policy-test job was re-run as job `161731769873`; it was queued at the latest check. Linux, Windows and PostgreSQL 16/17 jobs on the original attempt passed, while RustSec remained failed on the lockfile advisory. Recheck the retry before recording a complete matrix.


## Revalidation addendum — 28 December 2026, 19:10 IST

**Issue #353 source-level boundary re-read**
- Main file `apps/control-plane/src/authenticated_principal.rs` (blob `2818d275fc259205e032a1a7ad16e91c46ed9cc5`) defines private-field `VerifiedPrincipal`, provider-neutral assertion and authoritative membership ports, bounded membership lookup, OS nonce source and identity-policy validation.
- Main file `apps/control-plane/src/tenant_transaction.rs` (blob `f96bf96eb8b3b5a4cefad3bf29f9e766b63d2bde`) composes a verified principal with a tenant transaction factory; its contract requires transaction-local tenant context, same-transaction overview plus audit append, commit-before-success, and rollback on cancellation/timeout.
- These are contracts and policy composition, not a production OIDC/JWKS adapter, database pool/driver, customer-host composition root or deployment. The crate-level docs explicitly preserve this limitation. Issue #353 was updated with these source references and the new test evidence; it remains open.

**PR #530 exact-head workflow recheck**
- Head remains `cb3b13de3a7947d11d99a86204da3abe3fa2a840`.
- Workflow run `52295457611`: PostgreSQL 16 and 17 tenant-isolation jobs passed; Windows and Linux policy jobs passed. The step lists include tenant isolation, monotonic replay/sequence isolation, telemetry/lease transaction admission and rollback, consent withdrawal, lease lifecycle/capacity accounting, model-inventory v2, runtime-role restrictions, and authoritative IdP subject membership lookup.
- macOS policy job `161729039171` was cancelled. A retry was successfully requested for that exact job; result is not yet available.
- RustSec run `52295457555`: root and customer-hosted control-plane audits both failed; the new reverse-dependency diagnostic step completed successfully. This confirms diagnostic execution, not advisory remediation. The advisory remains blocking.

**PR #529 exact-head retry**
- macOS policy job `161731769873` was cancelled in the original exact-head run. A retry was successfully requested; result is pending. Linux, Windows and PostgreSQL 16/17 jobs passed. RustSec remains failed on the advisory.

**Correction to programme status**
- The SQL migration/test layer for many #353 tenant-isolation, replay, concurrency, consent and lease invariants is substantially more complete than the earlier high-level status implied. Mark those as CI-verified only on the exact workflow evidence above.
- Do not mark the authenticated tenant service end-to-end complete: production OIDC/JWKS validation, live authoritative membership lookup composition, concrete PostgreSQL adapter/pool cancellation rollback proof, least-privilege customer grants, and a real customer deployment test remain outstanding.
- No runtime source change or schema change was made in this revalidation. No remote execution or dispatch authority is enabled.


## Live revalidation addendum — 29 December 2026, 19:46 IST

This addendum preserves prior history and records the exact live evidence rechecked in this run. It does not claim production deployment or release readiness.

### Repository heads and main CI
- Enterprise default branch: `main`, exact HEAD `602cb40d3dc5aa8c3143552872458a4689cb5bd7` (confirmed from GitHub `commits/main` API).
- Public default branch: `main`, exact HEAD `2da3e45bd7f7475b59fa113fff996e63030af3ea` (confirmed from GitHub `commits/main` API).
- Enterprise main push workflows: CI run `51795780097`, RustSec `51795780096`, CodeQL `51795780142`, SBOM `51795780044`; all completed successfully on that exact main SHA.
- Public main push workflows: CI `51795790325`, IPC parity `51795790351`, CodeQL `51795790312`, SBOM `51795790303`; all completed successfully on that exact main SHA.
- The register on main still begins with an older 27 November snapshot. This addendum is on the existing PR #526 branch; do not treat it as merged main documentation.

### Enterprise open PR exact-head status
- #524 head `b53d0527345580654b6c889506cb52587607b75a`: six observed workflows completed successfully (Enterprise CI, customer-hosted adapter, CodeQL, RustSec, SBOM, security watch). This is still transport-header validation; service-side signature verification and complete v2 typed persistence remain separate.
- #527 head `f07080d92530bfcb0da0e708290179a1e77458e6`: five observed workflows completed successfully (CI, RustSec, CodeQL, SBOM, security watch). Test-only task-signature tamper preimage correction.
- #528 head `3c81c2c1b49c6b52b580644154482935d96a8c22`: six observed workflows completed successfully, including customer-hosted HTTP adapter tests. Coordinator timeout semantics are tested; production adapter cancellation/rollback and external anchor deployment are not proven.
- #529 head `9c4e3520d920837fd2590853081a120fbde4f3de`: CodeQL, SBOM and security watch passed; RustSec failed. Customer-hosted adapter test/format/Clippy steps passed, but its dependency-audit step failed. Enterprise aggregate CI failed. The previous macOS policy job was cancelled; a later retry was reported queued in the prior evidence and must be rechecked before any platform-matrix claim.
- #530 head `cb3b13de3a7947d11d99a86204da3abe3fa2a840`: PostgreSQL 16 and 17 isolation/replay/telemetry/lease/consent/model-inventory tests passed; Linux and Windows policy jobs passed; macOS policy job `161767853284` was cancelled. RustSec root and isolated control-plane lockfile audits both failed; diagnostic step succeeded. This is evidence collection only, not advisory remediation.
- #526 register PR head reported by GitHub: `df41fb05f5c606e2840e6a66e68ca285aab6f7e8`. It remains draft/open and is not merged. The file was updated on this existing branch for this addendum.

### RustSec correction
- Official advisory RUSTSEC-2026-0724 was issued 27 December 2026 and describes a local D-Bus denial of service in affected zbus versions; the RustSec advisory lists `>=6.9.0` as patched. Source: https://rustsec.org/advisories/RUSTSEC-2026-0724.html
- Exact Enterprise #530 audit log: both root and control-plane audits fail on `zbus` / RUSTSEC-2026-0724. Reverse-tree diagnostics report zbus 4.4.0 and zbus_names 3.0.0 present in Cargo.lock but not activated in the inspected all-features/all-targets graph. This does not prove runtime exposure, and does not remove the lockfile audit finding.
- Do not hand-edit Cargo.lock, suppress the advisory, or switch keyring backends without a reproducible compatible resolution and credential-continuity/platform tests.

### Public cross-repository state
- Public #665 head `89aaa99ed56a0b1737aba37a821b3cd8c435a6f6`: Rust core tests passed, including task-contract v1 and inventory v1/v2 validation; CI aggregate and installer-size audit failed; SBOM, CodeQL and security-watch passed. Diagnostic-only; no dependency remediation.
- Public #664 head `8ce07c85199d839aa763e5d44e778e63ef8f58cc`: IPC parity, CodeQL, SBOM, security watch and installer-size audit passed; CI aggregate failed. Not fully green.
- Public #661 head `198a9537798206c39fc49034a7a912e966c108b9`: IPC parity, CodeQL, SBOM and security watch passed; installer-size audit and CI aggregate failed.
- Public #663 remains the Public coordinated register PR. Its body corrects the earlier active-zbus-path assumption. Enterprise and Public task-contract v1 and inventory v2 schema copies remain the shared compatibility baseline; no breaking schema change is justified by current evidence.

### Corrected completion labels and remaining blockers
- Database-layer tenant isolation, replay ordering, atomic telemetry/lease admission, capacity accounting, consent withdrawal, lease lifecycle, and model-inventory v2 SQL regressions: CI-verified only on the exact PR #530 PostgreSQL 16/17 jobs listed above.
- Authenticated HTTP principal-to-tenant composition, production OIDC/JWKS validation, customer-hosted DB adapter/pool cancellation proof, least-privilege deployment grants, external monotonic consent anchor, protected production key custody, and real customer deployment: incomplete/blocked.
- Issue #90 remains the authenticated control-plane acceptance checklist; #353 remains the principal-to-tenant transaction boundary; #356 remains dependent on #353 and an independently administered atomic monotonic anchor.
- Model inventory v2 has schema/intake/preflight and SQL admission foundations, but the authoritative backlog still records the missing complete host-side typed validator/projection + atomic persistence/audit composition. Do not mark the workflow complete.
- No remote execution, worker dispatch, model downloads, autonomous containment, device verification, independent security review, signed release or release-ready state is claimed.

### Next safe owner action
Implement the customer-hosted HTTP/OIDC host + verified-principal-to-tenant transaction composition for #90/#353 only after the concrete adapter design is reconciled with existing `authenticated_principal.rs` and `tenant_transaction.rs`. Keep identity, DB pool and transport outside the policy crate. Add adversarial tenant-forgery, role-assumption, revoked-key, concurrent tenant-pool reuse, cancellation and rollback integration tests. External OIDC credentials/issuer, customer PostgreSQL deployment and protected key provider are required for deployment verification. Continue #356 only after the authenticated service boundary is real.


## 30 December 2026 — live revalidation (19:02 IST)

### Repository heads and open work
- Enterprise main remains `602cb40d3dc5aa8c3143552872458a4689cb5bd7`; the latest ten commit search results place this SHA first.
- Public main remains `2da3e45bd7f7475b59fa113fff996e63030af3ea`; the latest ten commit search results place this SHA first.
- Enterprise open PRs include #530 `cb3b13de3a7947d11d99a86204da3abe3fa2a840`, #529 `9c4e3520d920837fd2590853081a120fbde4f3de`, #528 `3c81c2c1b49c6b52b580644154482935d96a8c22`, #527 `f07080d92530bfcb0da0e708290179a1e77458e6`, #526 `86d2ef72411607013efc6c7adb35922317c86109`, and #524 `b53d0527345580654b6c889506cb52587607b75a`.
- Public open PRs relevant to shared contract and security include #665 `89aaa99ed56a0b1737aba37a821b3cd8c435a6f6`, #662 `9321fcff65923833883264721ed281c8464741bc`, #660 `d0eb8d13527bb7ef822d40c6f4a2453aee033add`, #661, #664 and #663. Exact current heads are maintained in GitHub PR records; no breaking task-contract change is indicated.

### Exact-head workflow correction
- Enterprise #530: Security watch, SBOM and CodeQL passed; RustSec audit failed; Enterprise aggregate CI failed solely because the macOS policy job was cancelled. PostgreSQL 16 and 17 jobs succeeded, with 62 numbered database migration/regression steps in the PostgreSQL 17 job, including service-only membership lookup and tenant-bound audit append. Linux and Windows policy jobs passed. The failed RustSec job's reverse-dependency diagnostic step succeeded, but both lockfile audits failed.
- Enterprise #529: CodeQL, SBOM and security watch passed; aggregate CI, RustSec and customer-hosted adapter workflow failed. The adapter workflow's isolated HTTP test, formatting and Clippy job passed; its dependency-audit job failed. No production adapter is thereby established.
- Enterprise #528: all six observed workflows passed.
- Enterprise #527: all five observed workflows passed.
- Enterprise #524: all six observed workflows passed.
- Public #665: CI and installer-size audit failed; SBOM, CodeQL and security-watch passed.
- Public #662: CI, installer-size audit, SBOM, CodeQL and security-watch passed.
- Public #660: CI failed; installer-size audit, SBOM, CodeQL and security-watch passed.
- PR #489 and #490 remain open draft PRs against an older base SHA `4496efea2ef2cf932e85302bf4208a124e6ad649`; both are non-mergeable and must not be treated as current-main production integration. #489 only composes injected verifier/transaction ports; #490 adds adversarial HTTP tenant/role-hint tests.

### Implementation boundary re-read
- Current main contains provider-neutral identity and tenant-transaction contracts, bounded membership lookup, OS CSPRNG nonce source, session signer bridge and timeout/cancellation contracts.
- The source explicitly states that the HTTP crate does not instantiate a production OIDC provider, database pool/repository, session issuer, durable audit backend or listener. There is no `apps/control-plane/src/oidc.rs` on current main.
- The identity and transaction interfaces are not a concrete customer-hosted authentication-to-PostgreSQL service. Do not relabel them as production integration.
- No safe concrete OIDC implementation can be validated without choosing and reviewing an OIDC/JWKS HTTP and token-validation stack plus a real customer issuer configuration; no such provider credentials or deployment are available in this run. No source code was changed to create a misleading fake adapter.

### Cross-repository compatibility
- Both products retain shared task-contract v1 and model inventory v2 compatibility checks in their existing CI. Public #662's exact-head CI and schema checks pass. Enterprise #530 PostgreSQL 16/17 v2 admission tests pass.
- This is compatibility-test evidence, not end-to-end integration verification. Task identity, expiry/replay, cancellation/state and receipt verification still need a complete cross-product workflow.

### Next safe owner action
Implement a concrete, reviewed OIDC/JWKS verifier adapter behind the existing `IdentityAssertionVerifier` seam and wire it into the customer-hosted service composition, with bounded discovery/JWKS refresh, issuer/audience/algorithm/key-use checks, key rotation/revocation behavior, nonce/state replay protection and cancellation. Do not accept caller-supplied tenant/role claims. Follow with real PostgreSQL transaction adapter tests for tenant binding, rollback, pool reuse and ambiguous commit. External IdP configuration and customer deployment are still required for device/deployment verification.



## Live Enterprise continuation — 30 December 2026

### Current baseline and open work
- Enterprise main is now 9039714fe1e0399053c994038107409b2bdfe7eb, including PR #527's test-only correction.
- Current open PR count: 19; current open issue count: 18. First branch-list page returned 100 entries; full branch inventory requires pagination. Dependabot alert listing was unavailable through the connected GitHub integration; alert count is unknown, not zero.

### Merged task-contract regression correction
- PR #527 merged at 9039714fe1e0399053c994038107409b2bdfe7eb.
- Corrects the negative Ed25519 mutation vector to use actual NUL-byte separators in the signing preimage, matching the canonical validator implementation and Public validator. Test-only; no runtime identity, scheduling or execution behavior changed.

### Current RustSec failure — coordinated with Public issue #542
- Current Enterprise root and isolated control-plane Cargo audits report three newly published medium advisories:
  - RUSTSEC-2026-0724 and RUSTSEC-2026-0740: zbus 4.4.0.
  - RUSTSEC-2026-0741: zvariant 4.2.0.
- PR #530 reverse-tree output confirms keyring 3.6.3 is active through ujani-enterprise-policy, while secret-service 4.0.0, zbus 4.4.0, zbus_names 3.0.0, zvariant 4.2.0 and zvariant_derive 4.2.0 remain in Cargo.lock but are not activated in the current all-features/all-targets root/control-plane graphs.
- Cargo audit still scans the lockfiles and fails. PR #530 is diagnostics only. No advisory suppression, allow-list or manual lockfile edit is acceptable.
- Coordinate remediation with Public issue #542. Evaluate an explicit keyring-core plus platform credential-store adapter migration, with MSRV, licence, Linux headless, OS credential semantics, zeroization, locking and no-plaintext-fallback review before changing the dependency architecture.

### Consent checkpoint timeout work
- PR #528 adds five-second production bounds around pending-checkpoint load and final anchored-state confirmation, with tests that prove a stalled future is dropped and ambiguous confirmation returns StoreOutcomeUnknown, not success.
- The adapter contract still requires cancellation of in-flight database work and rollback of uncommitted transactions before pool connection reuse. No production PostgreSQL adapter or independent monotonic anchor is supplied by this PR.
- Earlier green RustSec results predate the 29 December advisories; refresh exact-head security checks before any merge.

### Telemetry auth-envelope work
- PR #529 validates a strict device-auth header allowlist, requires key ID and signature, rejects duplicate/unknown/empty/whitespace/control/non-ASCII/oversized fields, and excludes caller tenant/role/user hints from the forwarded envelope.
- Focused customer-hosted HTTP adapter tests passed on the inspected head. Aggregate CI is not green because the macOS policy job was cancelled; root and isolated dependency audits fail on the current lockfile advisories. PR remains draft/open/unmerged.
- The adapter still does not authenticate the enrolled device, verify Ed25519 against current key generation, bind tenant transactionally, enforce current dual consent/replay/sequence state, or commit telemetry plus audit atomically.

### Production tenant boundary — issue #353
- Main retains provider-neutral VerifiedPrincipal and TenantOverviewTransactionFactory contracts. They require transaction-local tenant context from a verified principal, same-transaction overview/audit, commit-before-success and rollback on cancellation/timeouts.
- Missing production components remain: customer OIDC/JWKS verifier and issuer/audience configuration, authoritative membership/revocation service, concrete service-owned PostgreSQL pool/transaction adapter, durable audit and connection-reuse/rollback tests, protected key custody, independent anti-rollback checkpoint provider, customer deployment and recovery drills.
- No production identity provider, customer database, KMS/HSM or independent anchor deployment was used. Remote execution, lease dispatch and Collective Defence remain disabled.

### Verification boundary
- No local Cargo/PostgreSQL/device tests were run in this cycle. Hosted workflow evidence is cited only for the exact heads described above.
- Enterprise remains below the 7/10 human-testing gate. No pilot, production deployment or release readiness is claimed.



### Repository inventory pagination correction — 30 December 2026
- Completed branch enumeration across all API pages: Enterprise has 317 branches (pages 1–3 contain 100 each; page 4 contains 17). The earlier note that only the first 100 were inspected is superseded.
- Current open PR counts after PR #527 merged: Enterprise 18; Public 42. Current open issue counts: Enterprise 18; Public 15.
- Public branch enumeration is complete at 409 branches (four pages of 100 plus 9 on page 5).
- Every active PR head was inventoried; historical branches were enumerated but not each independently code-audited. Stale-branch deletion remains deferred until references are reconciled.


## Live correction and cross-repository review — 31 December 2026

### Authoritative branch and merge reconciliation
- Enterprise default branch is `main` at `9039714fe1e0399053c994038107409b2bdfe7eb`. This supersedes the stale 28–30 December baseline `602cb40d3dc5aa8c3143552872458a4689cb5bd7`.
- The main-head commit is the merge of PR #527 (task-contract negative-signature vector correction). It changes only `scripts/validate_personal_enterprise_task_contract.py` and uses actual NUL-byte separators in the tampered preimage. The change is merged; it is not an implementation of task execution or a transport bridge.
- Public main remains `2da3e45bd7f7475b59fa113fff996e63030af3ea`.

### Current main-head workflow evidence
- Enterprise main SHA `9039714fe1e0399053c994038107409b2bdfe7eb`: CodeQL and SBOM passed; Rust dependency security audit failed; Enterprise CI aggregate failed. Windows and Ubuntu policy jobs plus PostgreSQL 16 and 17 tenant-isolation jobs passed; macOS policy job was cancelled. The workflow-log download endpoint returned a transient GitHub BlobNotFound, so no more specific failure attribution is asserted from that log.
- Public main SHA `2da3e45bd7f7475b59fa113fff996e63030af3ea`: CI, CodeQL, SBOM and native IPC parity passed on the inspected push runs.

### Exact current Enterprise PR heads and outcomes
- #524 head `b53d0527345580654b6c889506cb52587607b75a`: all six observed workflows passed (HTTP adapter, Rust dependency audit, security watch, SBOM, CodeQL, Enterprise CI). It remains draft/open and is based on the older main SHA above; no merge is implied.
- #528 head `3c81c2c1b49c6b52b580644154482935d96a8c22`: all six observed workflows passed (HTTP adapter, Rust dependency audit, security watch, SBOM, CodeQL, Enterprise CI). It remains draft/open; adapter cancellation contracts still do not prove a production PostgreSQL adapter.
- #529 head `9c4e3520d920837fd2590853081a120fbde4f3de`: CodeQL, SBOM and security watch passed; HTTP adapter, Rust dependency audit and aggregate CI failed. Do not mark green.
- #530 head `cb3b13de3a7947d11d99a86204da3abe3fa2a840`: CodeQL, SBOM and security watch passed; Rust dependency audit and aggregate CI failed. PostgreSQL 16/17 and Linux/Windows policy jobs passed; macOS was cancelled. Diagnostics do not remediate the advisory.
- #526 register branch head `fb599949eccc86bc8d81ce45fe3b4a9acae8a372` remains open/draft and is not the reported 30 December commit `f4984214...`; the branch was fetched directly before this addendum. PR #527 is now merged at main SHA `9039714...`.

### Newly published RustSec advisories and lockfile scope
- On 29 December 2026 RustSec issued RUSTSEC-2026-0740 for zbus (fixed in 5.19.2 or 6.10.0) and RUSTSEC-2026-0741 for zvariant (fixed in 5.15.2). The 0740 advisory includes memory-exhaustion, connection termination and panic conditions; the 0741 advisory describes allocation amplification and panic on untrusted data. See https://rustsec.org/advisories/RUSTSEC-2026-0740.html and https://rustsec.org/advisories/RUSTSEC-2026-0741.html.
- Inspected current lockfiles: Enterprise root `Cargo.lock` and isolated `apps/control-plane/Cargo.lock` each contain zbus 4.4.0 and zvariant 4.2.0. Public desktop `apps/desktop/src-tauri/Cargo.lock` also contains zbus 4.4.0 and zvariant 4.2.0. Lockfile presence alone does not establish that each package is active in every resolved feature/target graph. Both products' Rust dependency audit jobs fail on their inspected main heads. Do not infer a safe update from lockfile strings alone; resolve all-features/all-targets reverse dependency paths and preserve keyring/Secret Service continuity before selecting compatible versions.
- Public PR #665 head `89aaa99ed56a0b1737aba37a821b3cd8c435a6f6`: CodeQL, SBOM and security watch passed; Rust CI and installer-size audit failed. Public PR #664 head `8ce07c85199d839aa763e5d44e778e63ef8f58cc`: CodeQL, SBOM, security watch, IPC parity and installer-size audit passed; aggregate CI failed. Public PR #663 current head is `20d1a26855a873c3d48470c1dd62bdd5e866afff`; #662 is `9321fcff65923833883264721ed281c8464741bc`. These are not to be duplicated by this Enterprise workstream.
- Shared task-contract v1 and model-inventory v2 remain unchanged. The Enterprise #527 merge aligns the negative-signature test preimage with Public's canonical NUL-separated encoding; no runtime compatibility change was introduced.

### P0 ordering and current blockers
1. #353 remains the highest architectural blocker: a real selected-IdP OIDC/JWKS verifier, authoritative membership/revocation, and service-owned PostgreSQL transaction/pool composition with tenant context derived only from a private verified principal. Issue #353 explicitly remains open. Do not add another mock/provider-neutral layer.
2. #90 remains the self-hosted authenticated HTTP control-plane milestone, dependent on the identity/database boundary, durable tenant-scoped records and audit, protected key provider, operational deployment and end-to-end tests.
3. #356 remains design-only until a separately administered monotonic checkpoint service with atomic conditional append and independently verifiable receipts is deployed; complete #353 first.
4. Resolve the current RustSec dependency audit failure in both products through a coordinated, evidence-based compatible dependency update. Do not suppress advisories or replace credential storage without key continuity tests.

### Verification and restrictions
- No local Cargo, clippy, PostgreSQL, browser E2E, customer IdP, KMS/HSM, external anchor or physical-device run was available in this GitHub-only pass.
- Hosted PostgreSQL 16/17 jobs are CI evidence only; no customer deployment is claimed. No remote execution, worker dispatch, model download, autonomous containment or release is enabled.


## 2027-01-01 — live security and control-plane reconciliation

**Live main baseline:** Enterprise `main` remains `602cb40d3dc5aa8c3143552872458a4689cb5bd7` at this review. Its last observed main-push CI, SBOM, CodeQL and RustSec runs were successful before the 29 December advisory refresh; those results are not current security-audit evidence.

- **New RustSec blocker:** exact-head Enterprise PR #526 and diagnostic PR #530 now report the `zbus 4.4.0` / `zvariant 4.2.0` advisory set, including RUSTSEC-2026-0724, RUSTSEC-2026-0740 and RUSTSEC-2026-0741. PR #530 only preserves reverse-dependency diagnostics; it does not change dependencies or remediate the audit. Keep Cargo audit failing until a reproducible lockfile resolution and compatibility validation demonstrate the findings are resolved. Do not infer active runtime exposure solely from lockfile entries.
- **PR #524 model-inventory auth envelope:** strict visible-ASCII validation and denial-before-dispatch tests are present. The recorded green exact-head workflow predates the advisory refresh; current RustSec evidence must be refreshed before merge.
- **PR #528 consent-checkpoint timeout:** bounds pending-checkpoint load and final local anchor confirmation, reports unknown commit outcome rather than success on timeout, and tests dropping stalled futures. Its contract still requires a production adapter to cancel database work and roll back uncommitted transactions before connection reuse. The recorded green exact-head workflow predates the advisory refresh; current RustSec evidence must be refreshed before merge.
- **PR #529 telemetry auth envelope:** current exact-head customer-hosted HTTP adapter, RustSec and aggregate CI workflows failed; CodeQL, SBOM and sensitive-change watch passed. Do not merge until the failure logs are diagnosed and exact-head checks pass.
- **PR #527 task-contract signature negative vector:** closed/unmerged; its test change uses actual NUL separators, but exact-head RustSec failed and macOS policy tests were cancelled. It is not merged evidence.
- **P0 architecture blockers remain open:** #90 production self-hosted authenticated control-plane composition, #353 authenticated tenant/database identity binding, and #356 independent consent audit rollback anchor. Existing HTTP adapters, policy libraries and PostgreSQL tests are foundations, not a deployed OIDC/PostgreSQL service or independent monotonic anchor.
- **Safety boundary:** remote worker dispatch/execution, autonomous containment and production fleet participation remain disabled. No customer deployment, production key custody, independent security review or production readiness is claimed.
- **Verification limits:** hosted CI evidence only; no local Cargo execution or customer-hosted deployment test is claimed.


### 2027-01-01 — dependency reverse-path evidence refresh

- Enterprise PR #530's diagnostic workflow confirms `keyring 3.6.3 -> ujani-enterprise-policy` and, for the control-plane app, `ujani-control-plane-http -> ujani-enterprise-policy -> keyring`. The scanned control-plane lockfile contains `zbus 4.4.0`, `zbus_names 3.0.0`, `zvariant 4.2.0` and `zvariant_derive 4.2.0`, but the diagnostic all-features/all-targets graph did not activate those exact versions. cargo-audit nevertheless scans the lockfile and reports the zbus vulnerability. Keep the audit failing until a Cargo-generated lockfile and graph prove remediation; do not remove packages by hand or infer runtime exposure solely from lockfile residue.
- The exact-head #529 HTTP adapter Rust test passed; its dependency-audit job failed. Linux/Windows Enterprise policy tests and PostgreSQL 16/17 tenant-isolation tests passed. The cancelled macOS policy test was explicitly rerun; rerun was accepted and queued at last observation. CodeQL, SBOM and sensitive-change watch passed.
- A keyring 4.x migration is a possible remediation path, not yet adopted: it changes feature wiring and store-provider architecture. Validate the current credential API, platform store selection, minimum Rust toolchain, Linux Secret Service behavior and migration compatibility before changing either app's keyring dependency. No manifest/lockfile migration or local Cargo test is claimed.
