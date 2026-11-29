# UJANI Enterprise AI — Administrator & Operator Help

> **Document status:** First administrator/operator guide for the pre-alpha policy and control-plane prototype. This is not a production deployment manual or authorisation to enrol employee devices. The project currently lacks a deployed production fleet service, endpoint agent, live scheduler and remote worker execution.

## 1. What is UJANI Enterprise AI?

UJANI Enterprise AI is an open-source project for coordinating an organisation's own enrolled and explicitly authorised computing resources. Its intended purpose is to make better use of already-powered, underutilised office PCs, workstations, servers and compatible accelerators while preserving owner consent, administrator control, data locality and resource limits.

It is customer-hosted/self-managed by design. It is not a public marketplace for strangers' devices and is not a UJANI-operated central compute service.

## 2. Important status and deployment warning

The current repository is a pre-alpha policy, persistence and operator-console prototype. It is not yet a production fleet manager or security product.

The current codebase includes policy and persistence foundations, authenticated telemetry/admission and reservation primitives, a read-only operator console and a transport-independent service core. It does **not** yet provide a complete deployed HTTP/OIDC service, production endpoint agent, live fleet scheduler, general remote execution, OS-enforced workload isolation or production key-custody integration.

Do not enrol employee or production devices. Start only with an isolated lab and explicitly authorised test machines after reviewing the current [Release Gates](RELEASE-GATES.md).

## 3. Who should use this guide?

- **Organisation administrators:** define organisational boundaries, approved devices, resource budgets and operating policies.
- **Security administrators:** review identity, tenant isolation, consent, key custody, audit and incident response.
- **Operators:** inspect the read-only console and distinguish synthetic demo records from service-backed data.
- **Developers/integrators:** use the versioned contracts and technical handbooks; do not expose policy primitives directly as network endpoints.

## 4. Safe exploration of the operator console

The console is a read-only prototype. To preview it from a source checkout, follow the current repository instructions. The documented static preview command is:

```sh
python3 -m http.server 8000 --directory apps/operator-console
```

Open `http://127.0.0.1:8000/`.

- **Load demo data** displays synthetic records for interface exploration. They are not real devices, users, workloads or telemetry.
- **Refresh live data** attempts the documented same-origin API request. Without a separately deployed authenticated service, an unavailable state is expected.
- Do not interpret a successful static page load as a connected control plane.
- Do not enter real credentials or production data into a demo interface.

## 5. Device enrolment and trust

The intended lifecycle includes explicit device enrolment, identity verification, key rotation and revocation. A device must be organisation-authorised and its owner must be informed of the exact resource use and policy.

Before any real pilot, the organisation must verify:
- the authenticated service derives tenant and role from a verified server-side identity, not request-supplied tenant fields;
- device identity, revocation and administrator authority are checked at the service boundary;
- consent is explicit, scoped, durable and revocable;
- stale, missing, malformed or conflicting trust state fails closed;
- endpoint agent security and update procedures are independently reviewed.

The current repository does not yet meet all production service and endpoint requirements. See [Device Trust Service Integration](DEVICE-TRUST-SERVICE-INTEGRATION.md) and [Operator Control Plane](OPERATOR-CONTROL-PLANE.md).

## 6. Resource management principles

The intended scheduler is dynamic, not a fixed local/remote percentage. It should consider:
- interactive user activity and owner availability;
- CPU, memory, GPU/NPU capacity and current load;
- thermal and power state;
- workload size, data classification and locality;
- administrator quotas, priorities and operating windows;
- device freshness, trust, consent, isolation readiness and cancellation.

Never wake a sleeping device. Never assume signed telemetry proves the physical truth of a sensor reading. Never dispatch work merely because a reservation or policy primitive exists.

## 7. Security and privacy rules

- Do not enable remote execution, lease dispatch or Collective Defence actions until their production prerequisites are implemented and independently reviewed.
- Do not use a KMS/HSM or encrypted ledger as a substitute for an independently administered monotonic anti-rollback anchor.
- Do not treat a tenant selector in a database session as proof of caller identity.
- Do not expose raw prompts, credentials, file paths, packet payloads or unnecessary personal telemetry in logs.
- Keep customer keys and identity-provider credentials under customer-controlled custody.
- Require both the appropriate organisation authority and individual/device owner consent where the feature contract requires both.
- Keep external security integrations read-only unless a separately reviewed, explicitly approved action contract exists.

See [Threat Model](THREAT-MODEL.md), [Security](SECURITY.md), [Key Custody and Encrypted Ledger](KEY-CUSTODY-AND-ENCRYPTED-LEDGER.md) and [Collective Defence Consent](COLLECTIVE-DEFENCE-CONSENT.md).

## 8. Troubleshooting

### The console shows demo records

This is expected after selecting **Load demo data**. Demo data is synthetic and must never be reported as live fleet state.

### Live refresh is unavailable

The static console does not create the authenticated backend. Confirm whether a customer-hosted service has actually been deployed and configured. Do not bypass authentication or point the console at an untrusted endpoint.

### A device or model is not listed

The current prototype does not provide a complete production agent and live fleet inventory pipeline. Check whether the relevant source data is actually connected. Do not infer that an absent record means a device is offline or unsupported.

### A workload is not admitted

Admission should fail closed when telemetry is stale, owner consent is absent, capacity or headroom is insufficient, the device is busy, or required isolation evidence is missing. Do not override a failed gate merely to make a demo pass.

### Key or database errors occur

Do not delete key files, disable integrity checks or manually edit production database rows as a workaround. Preserve redacted error details and follow the customer-approved backup/recovery procedure. Use a disposable development database for migration testing.

## 9. Pilot readiness checklist

A real pilot requires, at minimum:
1. A customer-hosted authenticated HTTPS service and verified OIDC/identity integration.
2. Server-derived tenant/role binding and adversarial cross-tenant tests.
3. Durable, independently reviewed device enrolment, consent and revocation.
4. Customer-managed production key custody, rotation, backup and recovery.
5. An independently administered anti-rollback checkpoint authority for protected consent state.
6. A secure endpoint agent and verified device identity.
7. OS-enforced workload isolation and resource limits on every supported platform.
8. Authenticated, cancellable dispatch and worker-side policy revalidation.
9. Durable audit, monitoring, incident response and tested restore procedures.
10. Independent security review and documented customer acceptance.

The exact release gate documents remain authoritative; this checklist is a user-facing summary, not a waiver.

## 10. Getting help and reporting a problem

For reproducible software issues, use [UJANI Enterprise AI GitHub Issues](https://github.com/asifshadab33/UJANI-ENTERPRISE-AI/issues). Include:
- repository commit or release identifier;
- operating system and deployment topology (without secrets or private network details);
- the exact steps and expected/actual outcome;
- whether the issue occurs with demo data or a real test environment;
- redacted error identifiers and relevant timestamps.

Never attach credentials, private keys, access tokens, customer data, raw prompts, packet captures or unredacted employee/device telemetry to a public issue. Follow the repository's private security reporting instructions in [SECURITY.md](SECURITY.md) for suspected vulnerabilities.

## 11. Frequently asked questions

**Is Enterprise ready to manage production endpoints?**  
No. It is a pre-alpha prototype. The production identity service, endpoint agent, live scheduler and OS-enforced isolation are not complete.

**Can the operator console show real fleet data today?**  
Only if a separately deployed authenticated service is connected. The static preview's demo records are synthetic.

**Does UJANI wake sleeping computers?**  
No. The product policy explicitly rejects waking sleeping devices.

**Does encryption alone prevent database or filesystem rollback?**  
No. Rollback protection requires an independently administered monotonic checkpoint authority; the current design and implementation gates are documented separately.

**Can we enable remote execution or Collective Defence now?**  
No. Keep these disabled until their service, consent, isolation, recovery and independent-review gates are satisfied.

## 12. Documentation maintenance

Update this guide whenever operator workflows, service deployment, identity integration, device lifecycle, policy controls, UI labels or supported deployment configurations change. Clearly distinguish implemented, simulated, planned and unavailable capabilities. Technical contracts and release gates take precedence over this guide.
