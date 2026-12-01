# Device hardware attestation strategy

Status: proposed architecture for review. This document does not claim that hardware attestation is implemented or that any device has been measured.

## Decision

Hardware attestation is a **risk-based admission factor**, not a universal prerequisite for every participating device.

UJANI Enterprise exists to make already-powered, organisation-authorised computers useful under explicit owner and administrator consent. Requiring a TPM, Secure Enclave or equivalent on every device would unnecessarily exclude older office PCs and lower-cost hardware. Instead, each workload policy declares the minimum trust evidence it requires. Devices that cannot provide stronger evidence may still be eligible for explicitly lower-risk workloads, with reduced capabilities and clear operator-visible status.

No missing or failed attestation may be silently downgraded when a workload requires it.

## Security claims and limits

Attestation can provide cryptographically verifiable evidence about a device-held key and selected platform measurements at a point in time. Depending on the platform and verifier, it may help establish:

- that a quote was produced by a device-bound hardware-backed key;
- that the quote answers a fresh verifier challenge and is bound to the enrolled device/key generation;
- that selected boot or platform measurements match an administrator-approved reference policy;
- that evidence was produced by a supported platform and verifier profile.

Attestation does **not** prove that reported CPU load, free memory, temperature, power state, GPU availability or application-level sensor values are physically truthful. A valid quote is not a remote-execution authorization, an OS sandbox, or proof that the device is uncompromised after measurement. A compromised privileged OS may still manipulate runtime telemetry or exploit a time-of-check/time-of-use gap.

Continue to treat signed worker telemetry as an authenticated assertion, not sensor truth. Do not change or weaken the existing telemetry signature, freshness, monotonic-generation, consent, lease or replay checks to add attestation.

## Trust evidence levels

The following levels are policy labels, not universal claims about vendor security certifications. Exact assurance depends on a supported verifier profile, device model, firmware, configuration and evidence freshness.

| Level | Evidence | Permitted use |
|---|---|---|
| T0 — Enrolled software identity | Existing device enrollment and proof-of-possession using an enrolled signing key; no hardware quote | Low-risk, bounded workloads only when policy explicitly permits T0 |
| T1 — Hardware-backed key | Verifiable proof that the enrolled key is protected by an approved platform hardware-backed facility, without a complete measured-boot claim | Low/medium-risk workloads where key protection is the required assurance |
| T2 — Fresh platform measurement | Hardware-backed quote bound to a fresh server challenge, enrolled device/key generation and an approved measured-boot/reference policy | Higher-risk workloads when the platform profile and reference policy are supported |
| T3 — Customer-specific high assurance | T2 plus customer-selected controls such as measured runtime state, managed-device posture, external anti-rollback or independent verifier evidence | Restricted workloads only after customer-specific review and explicit enablement |

Do not infer a higher level from an operating-system name or a boolean supplied by the worker. Unsupported, missing, stale, malformed, unverifiable and policy-mismatched evidence are distinct outcomes and must remain visible.

## Platform integration profiles

Implement platform providers behind a small, versioned abstraction. Do not force one platform's evidence format onto every operating system.

- **Windows:** investigate TPM 2.0 quote verification and Windows measured-boot/health-attestation evidence. Bind the evidence to the enrolled device identity and a verifier-generated nonce. Define supported PCR selections, firmware/reference policy updates and revocation.
- **Linux:** investigate TPM 2.0 quote verification using the system TPM and a customer-controlled reference-measurement policy. Support only documented distributions, boot chains and verifier profiles; do not assume a generic Linux machine has trustworthy measurements.
- **macOS:** investigate the supported Apple platform attestation and hardware-backed key facilities available to the target device classes. Do not claim that a Secure Enclave key alone proves the full boot/runtime state.
- **Android/edge devices:** consider Android hardware-backed key attestation only for explicitly supported managed-device profiles. Treat device model and OS-version coverage as policy inputs, not blanket trust.
- **Virtual machines:** support vTPM only where the customer controls and trusts the hypervisor/attestation chain. A guest quote without a trustworthy host chain is not equivalent to physical TPM assurance.

A provider must return a typed verification result, not a caller-supplied `attested=true` flag. The common result should bind at least: tenant, enrolled device ID, active key ID/generation, challenge nonce, issue/expiry time, verifier profile/version, selected measurement digest, assurance level and a digest of the evidence. Raw quotes should not be copied into ordinary telemetry or operator logs.

## Challenge and replay requirements

1. The trusted service generates a cryptographically random, single-use challenge with a short expiry.
2. The challenge is bound to tenant, device identity, active key generation, requested assurance level and verifier-policy version.
3. The platform provider produces evidence that includes the challenge and the selected measurements.
4. The server verifies the quote chain, signature, nonce, device/key binding, freshness, measurement policy and revocation state.
5. The service atomically consumes the challenge and records the minimum evidence digest and result in the tenant-scoped audit transaction.
6. Replays, expired challenges, unknown keys, revoked devices, unsupported profiles, missing evidence and policy mismatches fail closed for any workload that requires the corresponding level.
7. The verified result is short-lived. Re-attestation is required after relevant reboot, firmware, boot-policy, key-generation or verifier-policy changes, and at a policy-defined maximum age.

Do not let the worker choose its own verifier, reference values, challenge, assurance level or tenant.

## Workload policy and graceful capability limits

Workload manifests and administrator policy should declare a minimum attestation level alongside data classification, resource limits, network scope and isolation requirements.

- A workload that requires T2 must not run on a T0/T1 device.
- A T0-capable device may still serve a low-risk workload if the tenant policy explicitly allows it and every existing consent, freshness, resource and isolation gate passes.
- A device with no supported attestation provider should be reported as `unsupported`, not `trusted` and not automatically `blocked` for all purposes.
- Missing, stale, invalid or revoked evidence must never cause an automatic downgrade.
- An administrator may explicitly change workload policy, but policy changes must be audited and must not retroactively authorize an already rejected request.
- Device owners must be informed when a workload requires platform attestation and what evidence is collected.

Attestation is an additional admission factor. It does not replace individual owner consent, administrator approval, enrolled-device signatures, signed workload manifests, replay protection, capacity checks, OS isolation or audit requirements.

## Privacy and data minimisation

- Collect only evidence required by the selected assurance level.
- Prefer a challenge-bound evidence digest and verifier result in routine telemetry; keep raw quote material only when required for verification or a bounded customer audit workflow.
- Never collect prompts, files, user activity, command history or unrelated device identifiers as part of attestation.
- Do not create a cross-tenant device-tracking identifier.
- Document evidence retention, deletion, access and customer-controlled verifier configuration.
- Require explicit tenant and device-owner consent before enrolling a device into an attestation profile.

## Implementation sequence

1. **Threat-model and interface review:** confirm supported threat classes, evidence levels, data retention and verifier trust roots with independent security review.
2. **Typed policy contract:** define assurance levels, verifier profiles and explicit result states without changing current admission defaults.
3. **One platform prototype:** implement one provider/verifier pair in a separate module with test vectors and no workload-execution authority.
4. **Adversarial tests:** cover nonce replay, wrong device/key/tenant, stale quote, revoked key, malformed quote, reference-policy mismatch, rollback, verifier outage and downgrade attempts.
5. **Policy integration:** add per-workload minimum assurance and device capability reporting. Keep T0 explicitly available for lower-risk workloads where configured.
6. **Platform expansion:** add Windows/Linux/macOS/Android profiles only after each has a documented supported configuration and independent validation.
7. **Deployment gate:** require customer-lab validation, verifier trust-root rotation/revocation, operational recovery and independent review before enabling T2/T3 workloads.

## Explicit non-goals

- Do not require TPM or hardware attestation on every participating computer.
- Do not treat attestation as proof that sensor readings are true.
- Do not introduce remote execution, autonomous containment or a general endpoint agent through this work.
- Do not silently send platform identifiers or quotes to a UJANI-operated service.
- Do not modify strong existing telemetry, lease, durable-ledger or safe-filesystem implementations merely to create an attestation feature.

## Acceptance criteria

The design is ready for implementation only when:

- assurance levels and permitted workload classes are explicit and customer-configurable;
- every evidence state is distinguishable and downgrade attempts fail closed;
- challenges are tenant/device/key-generation bound, single-use and expiry-limited;
- verifier trust roots and reference policies have documented update/revocation procedures;
- privacy and retention are specified;
- the platform-specific threat model and tests are independently reviewed;
- T0 remains available for explicitly approved low-risk devices without implying hardware attestation.
