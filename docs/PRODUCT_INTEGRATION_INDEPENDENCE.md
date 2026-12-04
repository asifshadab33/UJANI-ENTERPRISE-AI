# Public AI and Enterprise AI: Independent Integration Boundary

Status: architecture boundary; no runtime bridge is enabled by this document.

## Product independence

UJANI Public AI and UJANI Enterprise AI are separate products with separate repositories, release cycles, installation packages, configuration, data stores and runtime lifecycles.

- Public AI MUST install, start, update, and provide its local-first features without an Enterprise server, identity provider, fleet agent, database, or network connection.
- Enterprise AI MUST install and operate its customer-hosted control plane without Public AI, the Public AI desktop runtime, Ollama, or a UJANI-operated service.
- Neither repository may import the other repository as a source, binary, package, service, or build-time dependency.
- Shared schemas and test vectors are copied/versioned contract artefacts. They are not shared runtime libraries and must remain independently buildable.
- An Enterprise customer may optionally deploy Public AI on a workstation, but that is a customer choice and does not create a trust relationship or remote execution permission.

## Supported integration posture

1. **Independent baseline:** each app operates alone. No discovery, auto-enrollment, background pairing, or network call to the other product.
2. **Optional explicit handoff:** a future user/admin may export a bounded task request or result using a documented, versioned format. Export/import must be user initiated, previewed, scoped, and auditable.
3. **Contract compatibility:** consumers negotiate an explicit schema version and supported feature set. Unknown required fields, unsupported versions, ambiguous enum values, or lossy conversions fail closed.
4. **No implied authority:** a task-contract document is not authentication, tenant membership, device trust, user consent, admin approval, a lease, or permission to execute.
5. **Enterprise-only authority:** Enterprise identity, tenant, device trust, administrator approval and owner consent are enforced only by the Enterprise service boundary. Public AI must not mint or impersonate those claims.
6. **No remote execution bridge:** Public AI local task execution is not an Enterprise worker. No remote dispatch, model transfer, endpoint wake, or Collective Defence action is enabled by schema parity.

## Contract and protocol separation

- The shared personal-enterprise task-contract v1 schema is an exchange contract only.
- Public peer envelope v2 and Enterprise WorkloadManifest v1 are distinct legacy protocols. They must not be treated as wire-compatible.
- No automatic v1-to-v2 adapter is permitted until field semantics, identity binding, consent, replay/idempotency, cancellation, receipt semantics and loss behavior are formally mapped and tested.
- Each product vendors and validates its own copy of shared contract artefacts; a hash mismatch blocks the optional handoff feature, not the standalone app.

## Integration sequence

A future optional integration must be delivered in separate reviewable gates:

1. Schema parity and version negotiation, including unknown-field and downgrade tests.
2. Loss-aware mapping specification; negative tests for unsupported semantics.
3. Explicit export/import UX with data minimisation, preview, user cancellation and local audit record.
4. Authenticated Enterprise intake using server-verified OIDC principal and tenant mapping.
5. Independent owner consent plus administrator approval bound to the exact task, device, data scope and expiry.
6. Atomic nonce/idempotency, consent state and lease admission in one authoritative transaction.
7. Authenticated transport and receiver-side authorization; no caller-supplied tenant or role authority.
8. Monotonic lifecycle status and cancellation, including replay and race tests.
9. Signed, tenant/worker-bound execution receipt and output byte/digest verification.
10. Deployment, recovery, observability, key custody, isolation and independent security acceptance.

Steps 4–10 are Enterprise service responsibilities and customer deployment gates. Steps 1–3 must not make either app depend on the other. Remote execution remains disabled until all gates pass.

## Acceptance rules

- CI builds/tests each repository independently with the other repository unavailable.
- Standalone smoke tests prove Public local-first flows work offline and Enterprise control-plane components build without Public AI.
- No shared runtime dependency, shared database, implicit credential exchange or implicit service discovery.
- Cross-product integration tests run only against explicit contract fixtures or a customer-configured test host.
- The integration status must distinguish schema parity, optional handoff, authenticated intake and remote execution; these are not interchangeable completion claims.
