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
