# UJANI Enterprise AI

**Make authorised organisational hardware work smarter — safely, transparently and under administrator control.**

UJANI Enterprise AI is an open-source project concept for coordinating an organisation's own enrolled and authorised compute resources: office PCs, workstations, GPU workstations, internal servers, GPU servers and compatible edge devices.

It is designed for controlled internal use, not a public marketplace for strangers' devices.

> **Project status: pre-alpha policy and control-plane prototype.** The repository now contains substantial Rust policy and persistence foundations, authenticated telemetry/admission and reservation primitives, and a read-only operator console with a transport-independent authenticated service core. It is not a deployed fleet manager, production scheduler, endpoint agent or security product: no live HTTP/identity-provider integration, production key custody, durable multi-tenant service backend, OS-enforced workload isolation or remote worker execution is enabled. See [Operator Control Plane](docs/OPERATOR-CONTROL-PLANE.md), [Device Trust Integration](docs/DEVICE-TRUST-SERVICE-INTEGRATION.md), [the prioritised programme implementation register](docs/PROGRAMME-IMPLEMENTATION-REGISTER-2026-11-25.md) and [Release Gates](docs/RELEASE-GATES.md).

## Project handbook

For the navigable guide to setup, build-from-zero instructions, repository folders, policy and service operation index, testing, troubleshooting and release gates, see the [UJANI Enterprise AI Project Handbook](docs/PROJECT-HANDBOOK.md). The handbook is versioned with the code and should be reviewed whenever commands, folders, interfaces, configuration or application behaviour change.

### Administrator and operator help

For safe console exploration, device-trust boundaries, resource-management guidance, troubleshooting and pilot-readiness requirements, see the [UJANI Enterprise AI Administrator & Operator Help Guide](docs/ADMIN-OPERATOR-HELP-AND-SUPPORT.md).

## Product principles

- Only explicitly enrolled, organisation-authorised devices participate.
- No silent use of employee devices. Device owners and administrators must receive clear disclosure and control.
- Administrators define workloads, data boundaries, operating windows, quotas and permitted resource types.
- **Primary objective:** use already-powered, underutilised authorised hardware to reduce avoidable central AI data-centre dependence and energy use.
- Distributed work is considered only after consent, trust, availability, isolation, data policy and equivalent-workload energy checks; sleeping devices are never awakened.
- Local execution and data locality are preferred where feasible.
- Workloads are isolated, attributable, cancellable and auditable.
- Resource use respects interactive user activity, thermal state, power and administrator budgets.
- Personal UJANI Public AI remains independently usable without an enterprise control plane.

## Intended capabilities

1. Device enrolment and identity lifecycle.
2. Hardware/runtime inventory and health reporting.
3. Availability-aware CPU/GPU/NPU scheduling.
4. Workload isolation, quotas and priority classes.
5. Organisation policy and data residency enforcement.
6. Monitoring, audit events and cost/energy reporting.
7. Integration with UJANI Public AI through versioned task and capability contracts.

## Architecture

The intended per-workload placement rules, adaptive resource allocation criteria, and safety prerequisites are documented in [Adaptive Resource Allocation](docs/ADAPTIVE-RESOURCE-ALLOCATION.md). Placement is dynamic rather than a fixed local/remote percentage; this is a design contract, not a claim that distributed execution is production-ready.

See [energy-aware distributed compute](docs/ENERGY-AWARE-DISTRIBUTED-COMPUTE.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/SECURITY.md](docs/SECURITY.md), [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md) and [ROADMAP.md](ROADMAP.md).

## Initial prototype

The Rust crate in `crates/ujani-enterprise-policy` contains device/workload policy types, signed administrator approvals, dual-signed worker/admin scheduling evidence, a file-backed reservation ledger with OS advisory locking and crash-recovery snapshots, token-bound lease renewal/release, persistent single-use dispatch challenges, a strict versioned workload-manifest contract, an in-memory tenant-scoped capability registry with a bounded read-only connector/evidence contract, and a fail-closed CPU capacity admission helper that checks authenticated/fresh telemetry, owner consent, interactive activity, power/thermal state, OS-isolation readiness, configurable CPU headroom and memory reserve; signed worker telemetry binds the worker-reported CPU/RAM capacity and isolation assertions to the enrolled device signature before admission; this authenticates the assertion, not the physical truth of the sensor values. The repository also includes an offline Suricata EVE / Zeek JSON-lines importer and a read-only Malcolm health probe. These are local policy, contract and adapter prototypes, not a production control plane, live event-ingestion service or distributed scheduler.

The V4 durable-ledger snapshots use HMAC-SHA256 and persist per-device monotonic signed telemetry generations and reservation watermarks, lease revisions, and replay state. Provider-backed ledger and device-trust snapshots now use a versioned encrypted envelope: the existing HMAC-authenticated payload is sealed through the provider's AEAD interface, with the envelope version and key purpose bound as associated data. Plaintext legacy snapshots are not silently accepted through the provider-backed opening path; migration must be explicit and separately audited. The legacy host-injected-key path remains HMAC-only and is not suitable for production storage of sensitive records. PR #376 adds an OS credential-manager adapter for Windows Credential Manager, macOS Keychain and Linux Secret Service, with no plaintext/environment fallback, separate MAC/AEAD subkeys, zeroization and inter-process lifecycle locking. This provides OS-protected at-rest custody when a host actually uses the adapter; it is not a TPM/HSM, a non-exportable-key guarantee, a KMS or an independent anti-rollback anchor. The adapter is not yet wired into a production authenticated service or host, so no deployed data-at-rest encryption is claimed. Host integration, deployment lock-path/ACL configuration, key provisioning/rotation/recovery and independent anti-rollback anchoring remain release gates. See [the key-custody and encrypted-ledger architecture](docs/KEY-CUSTODY-AND-ENCRYPTED-LEDGER.md) for the local/on-premises and optional cloud-managed deployment boundary. The optional separately protected monotonic-anchor mode remains a distinct requirement for filesystem anti-rollback protection; encryption and HMAC alone do not detect rollback. Legacy V2/V3 snapshots remain supported only through the existing explicit legacy-key migration path. The project still does not communicate with devices, dispatch or execute real jobs, create sandboxes or enforce operating-system security controls.

See [the workload manifest contract](docs/WORKLOAD-MANIFEST.md), [the durable reservation ledger boundary](docs/DURABLE_RESERVATION_LEDGER.md), [the CPU-only inference integration profile](docs/CPU-ONLY-INFERENCE-ADAPTER.md) and [the Personal-to-Enterprise integration draft](docs/INTEGRATION_CONTRACT_DRAFT.md).

## Operator console and authenticated service core

A read-only browser operator console is being developed under `apps/operator-console`. The policy crate now also contains a transport-independent operator control-plane service core with short-lived HMAC-authenticated tenant sessions, tenant-bound overview retrieval, overview contract validation, JSON serialization and fail-closed audit-sink integration. The durable device-trust registry exposes a tenant-scoped, non-secret device identity projection.

These are application foundations, not a deployed control plane: the repository still needs a real OIDC/SAML identity adapter, an authenticated HTTPS HTTP server, a durable tenant-isolated inventory/telemetry/workload repository, a durable append-only audit backend, host integration of protected key provisioning/rotation, and deployment/browser integration. A tenant-scoped operator-session revocation policy contract and PostgreSQL migration foundation are also being added; the live SQL adapter and authenticated logout route remain release gates. The console intentionally shows no live data until these services are connected. See [Operator Control Plane](docs/OPERATOR-CONTROL-PLANE.md) for exact boundaries and production gates.

Run tests:

```sh
cargo test --workspace --locked
```

## Collective Defence security boundary

The Collective Defence work currently includes a versioned, privacy-minimised event contract, a side-effect-free dual-consent policy primitive, and an in-memory `MemoryConsentAuthority` reference backend with tenant/individual generation compare-and-set, idempotent decisions and hash-linked audit records. Participation is intended to require both an authorised tenant administrator's opt-in and a separate individual user's opt-in for the exact device and principal. The reference backend is not durable, restart-safe, cross-process linearizable or rollback-resistant; no production consent database, external monotonic anchor, authenticated ingestion service or endpoint sensor exists yet. See [the consent policy and production integration requirements](docs/COLLECTIVE-DEFENCE-CONSENT.md), [the durable consent authority design](docs/COLLECTIVE-DEFENCE-DURABLE-AUTHORITY.md) and [the event contract](docs/COLLECTIVE-DEFENCE-EVENTS.md).

This is not yet a live sensor, ingestion service, detection/correlation engine, or dashboard. Consent/revocation persistence and authenticated transport are not implemented. Threat-intelligence exchange does not grant remote access or remote execution; automated containment and remote execution remain disabled.

## Deployment boundary

Start with a trusted internal lab and explicitly enrolled test machines. Do not deploy to employee endpoints or production servers until identity, agent security, isolation, resource enforcement, incident response and independent security review are complete.

## Relationship to UJANI Public AI

[UJANI Public AI](https://github.com/asifshadab33/UJANI-PUBLIC-AI-) is the personal local-first AI project. Enterprise AI adds organisation-controlled fleet management and scheduling. Shared task/capability contracts should be versioned and reused; enterprise policy and fleet control remain separate.

## Inventory timestamp validation update

The read-only inventory contract now rejects heartbeat and telemetry timestamps more than 30 seconds in the future, and rejects telemetry timestamps that are materially newer than the associated device heartbeat. A small clock skew remains tolerated; stale records continue to fail closed. This is a policy-library validation only: it does not establish an authenticated live agent heartbeat or server-side clock synchronisation.

## Enterprise Intelligence Orchestration

UJANI's proposed shared coordination architecture is documented in [Enterprise Intelligence Orchestration Layer](docs/ENTERPRISE-INTELLIGENCE-ORCHESTRATION.md). This is an architecture proposal; the registry, connectors, event pipeline, workflow coordinator and unified dashboard remain implementation work. Provider-specific implementation status and safety gates are tracked in [Connector Integration Status](docs/CONNECTOR-INTEGRATION-STATUS.md).

## Legal and operational notice

Read [the legal and operational notice](docs/LEGAL-DISCLAIMER.md) together with the [GNU GPL v3.0 licence](LICENSE). The notice is informational and does not replace qualified legal review or applicable law.


## What happens after installing Enterprise AI?

**There is not yet a production Enterprise AI installer or deployable fleet manager.** The repository currently provides Rust policy/persistence foundations and a read-only operator-console prototype with a transport-independent service core. Do not install it on employee endpoints or connect it to production devices as if it were a finished agent/controller.

For a safe developer evaluation today:

1. Clone the repository on a trusted development machine.
2. Install the Rust stable toolchain and the platform prerequisites required by the workspace.
3. Run `cargo test --workspace --locked` from the repository root. This validates the policy/workspace test suite; it does not deploy a controller or contact devices.
4. Review the operator-console and service-core contracts. The console intentionally has no live fleet data until a hosting identity adapter, authenticated HTTPS server, tenant-isolated durable repository and durable audit sink are connected.
5. Use only synthetic/test fixtures and explicitly enrolled lab devices in any future integration test. Do not send workloads or employee telemetry through the current prototype.

### Intended operator experience after a future approved deployment

1. An organisation administrator deploys the controller with its selected identity provider, database, protected key provider, independent anti-rollback anchor, audit storage and TLS configuration.
2. An operator signs in through the organisation's identity provider. Tenant and role claims are verified server-side; the browser must never choose its own tenant or role.
3. The operator reviews an inventory of already-powered, enrolled devices and their fresh, authenticated capability/health reports. Sleeping devices are never awakened.
4. The administrator defines workload class, data boundaries, allowed resources, schedule, quotas, network policy and approval requirements.
5. A device owner separately opts in. Scheduling admission checks current trust, owner consent, administrator approval, signed manifest, replay state, telemetry freshness, interactive activity, power/thermal state, capacity and isolation readiness.
6. Only after independent security gates pass may a future worker execute a narrowly scoped workload in OS-enforced isolation. Results, cancellation and resource use must be attributable and auditable.

This is the intended workflow, **not a claim that those deployment steps or remote execution are available today**. Production identity, database and audit adapters, host integration of protected key custody, an independent monotonic anchor, OS isolation, endpoint agent, authenticated transport and independent security review remain gates. Remote worker dispatch and automated containment remain disabled. See [Operator Control Plane](docs/OPERATOR-CONTROL-PLANE.md), [Device Trust Integration](docs/DEVICE-TRUST-SERVICE-INTEGRATION.md), [Collective Defence Durable Authority](docs/COLLECTIVE-DEFENCE-DURABLE-AUTHORITY.md) and [Release Gates](docs/RELEASE-GATES.md).
