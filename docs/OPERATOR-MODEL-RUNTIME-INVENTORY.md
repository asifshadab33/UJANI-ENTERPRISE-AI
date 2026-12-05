# Enterprise operator model/runtime inventory contract

The operator overview v1 response may include an additive `model_inventory` array.
Each entry is scoped to one device already present in the authenticated tenant
overview and carries a bounded observation timestamp, available-memory reading,
runtime metadata and installed-model metadata.

## Admission and freshness

- The control-plane service must obtain inventory only from an authenticated
  device/telemetry adapter. The DTO does not authenticate devices or signatures.
- Inventory must refer to a device in the same tenant overview; duplicate or
  foreign device identifiers are rejected.
- Overview, inventory and evidence timestamps are bounded to the same freshness
  window. Missing timestamps or unknown evidence remain unknown, never inferred.
- Per-device arrays are bounded (16 runtimes and 512 models); one overview
  accepts at most 100,000 model rows across the fleet.
- Model capabilities are allowlisted. Unknown capability metadata stays unknown.
- The serialized overview is capped at 8 MiB. It includes only complete
  per-device snapshots that fit the budget and reports total/returned device and
  model counts plus model_inventory_status. The console displays the first
  5,120 returned rows and labels a partial_response_budget result explicitly;
  no individual device snapshot is silently truncated.
- An absent or empty inventory means "not reported"; it does not prove that a
  device has no installed models or no AI capability.

## Privacy and authority

The contract intentionally has no fields for prompts, model contents,
process lists, personal files or credentials. A device/telemetry adapter must
remove local paths from both model_ref and display_name before publishing
inventory; the operator API and console reject path-like labels as a second
boundary. It is read-only operator visibility; it does not select or replace a
user's local model, authorize a workload, reserve resources, download models or
enable remote execution.

## Current implementation boundary

Enterprise main now contains the typed operator API DTO, tenant/device scoping,
validation, bounded overview serialization and read-only console rendering for
runtime/model availability, capabilities, estimated RAM fit and evidence
freshness. The RAM comparison is an estimate, not verified task compatibility.
The task-capability matcher is not yet surfaced as a task-specific operator result
or wired to admission, reservations or leases.

The production repository/telemetry adapter that populates these values from
authenticated device samples is not yet implemented; neither is device-side
runtime/model discovery or durable inventory persistence. Until that adapter
exists, the normal repository may return an empty array. Do not populate it from
UI-supplied or unauthenticated client data.


## Operator hardware and evidence presentation

The read-only console presents reported CPU, RAM, free storage and GPU/NPU accelerator summaries alongside runtime/model rows. It shows model, runtime and accelerator evidence freshness separately. A device snapshot with hardware/runtime metadata but no model rows remains visible as a hardware-only entry; an empty accelerator list is labelled "not reported", not interpreted as proof that the device has no accelerator. RAM comparison remains an estimate and is not a verified workload-fit or admission decision.


## Read-only task-match request/response contract

The Rust operator service now has a tenant-session-derived, read-only model-task-match operation and a bounded response DTO. The v1 request and response wire shapes are defined by `schemas/operator-model-task-match-request-v1.schema.json` and `schemas/operator-model-task-match-response-v1.schema.json`; CI validates both schemas and adversarial examples. The request deliberately excludes tenant and role fields, which must come from the authenticated server-side session. The response distinguishes `compatible`, `incompatible` and `unknown`; estimated or unknown evidence cannot be represented as compatible.

The customer-hosted Axum adapter now contains an opt-in `POST /api/v1/operator/model-task-match` handler through `router_with_model_task_match`. It reuses the strict bounded decoder and the existing `OperatorControlPlane::match_model_task_request` service method; tenant and role remain session-derived, and the response is the existing bounded v1 DTO. The default router does not register this endpoint. A host must explicitly inject the audited, tenant-scoped service before the route is exposed. The adapter applies same-origin, content-type, framing, body-size, timeout, concurrency and response-size limits.

This closes the HTTP handler/adapter seam only. It does **not** deploy an authenticated service or provide OIDC login, a production tenant-isolated inventory repository, live authenticated device inventory persistence, production audit/key/consent-anchor providers, TLS termination/deployment or operator-console UI wiring. Until those dependencies are supplied and independently tested, the endpoint must remain disabled in the deployed customer service. No client-supplied inventory, silent model selection, model installation, lease, admission or dispatch is enabled.


The operator console now exposes an optional read-only task-match check against the selected device/model from the current authenticated installed inventory. It sends only the model reference, device ID and bounded task requirements to the opt-in customer-hosted route. The console validates response identity, inventory timestamp, freshness, evidence confidence and reason codes. It cannot install, start, select, distribute or dispatch a model. The endpoint remains disabled unless the host explicitly injects the trusted service; this UI does not imply that a production identity, inventory, audit or key provider is deployed.
