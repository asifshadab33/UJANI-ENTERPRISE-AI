# UJANI Enterprise Operator Console (read-only preview)

This is the first browser application surface for the Enterprise control plane. It is deliberately read-only. It does not enroll/revoke devices, approve work, create leases, dispatch workloads, execute remote code, or change firewall/security controls.

## Current integration status

- The static console is implemented in plain HTML, CSS and JavaScript; it has no third-party runtime dependencies.
- It reads one same-origin endpoint: `GET /api/v1/operator/overview`.
- The Enterprise repository currently provides policy, trust and persistence libraries, not the authenticated HTTP control-plane service. Until that service is implemented and deployed, the console displays an unavailable state by default; only the explicit demo action loads synthetic records clearly labelled as non-live.
- This is not a production-ready Enterprise deployment. Authentication, tenant-scoped authorization, durable API service, key management, audit transactions, service monitoring and deployment hardening remain release gates.

## API contract v1

The endpoint must require an authenticated operator session and enforce tenant-scoped RBAC on the server. The browser sends same-origin cookies only; it does not accept arbitrary API URLs, API keys or cross-origin destinations.

Example response shape (contract only; not fixture data):

```json
{
  "schema_version": 1,
  "generated_at_unix_ms": 0,
  "server_time_unix_ms": 0,
  "fleet": {
    "registered_devices": 0,
    "trusted_consented_devices": 0,
    "online_fresh_devices": 0,
    "schedulable_devices": 0
  },
  "devices": [
    {
      "device_id": "opaque-device-id",
      "display_name": "Workstation",
      "platform": "linux",
      "trust_state": "enrolled",
      "availability": "schedulable",
      "remaining_cpu_millis": 1500,
      "remaining_memory_mb": 4096,
      "last_seen_unix_ms": 0
    }
  ],
  "workloads": [],
  "approvals": []
}
```

The `server_time_unix_ms` value is the control-plane's current UTC time captured for this response; it is distinct from `generated_at_unix_ms`, which is when the fleet snapshot was assembled. The console uses server time plus the browser's monotonic clock for snapshot freshness, so an incorrect operator-PC wall clock cannot make fresh data appear stale or stale data appear fresh. It compares the local wall clock only to display a warning; UJANI never changes the operator's OS clock. The API must supply a trusted, monitored service-time value and must not copy the snapshot timestamp into this field. The console re-fetches live data when it regains focus or becomes visible after suspension, serialising those refreshes to avoid overlapping requests. It recalculates the local clock-skew warning against the anchored control-plane time whenever freshness is evaluated. Synthetic demo mode is deliberately not replaced by an automatic resume refresh.

The counts are distinct: registered is not trusted; trusted is not necessarily online; online/fresh is not necessarily schedulable. Schedulable must be computed only from authenticated, non-revoked, owner-opted-in and administrator-approved devices with fresh telemetry, safe power/thermal state, user not paused/active, and capacity after OS reserves and active leases. Do not aggregate fleet RAM as if it were one model-sized memory pool.

The server must not expose secrets, prompts, local paths, employee activity details or raw telemetry in this overview. Return only the minimum operator-visible inventory and admission reason needed to administer the fleet.

### Optional model/runtime inventory v2 projection

The overview may include an optional `model_runtime_inventory_v2` member using the separately versioned projection schema. The console validates its bounded counts, exact field sets, evidence enums/timestamps, unique device/runtime/model references and same-device runtime links before rendering. The v2 view is independent of the legacy `model_inventory` member; absence means the service did not provide this projection, not that no models are installed.

The v2 view displays runtime/model metadata, capability declarations, hardware summaries, estimated RAM/storage requirements, evidence freshness and matching server-reported device headroom. RAM fit is compared with total reported RAM only and is explicitly advisory. The projection contains no lease rows, so the console does not invent per-lease reservation state or infer task compatibility. The authenticated projection source and HTTP service are not deployed by this repository baseline; a UI implementation does not make the API live.

## Security and deployment requirements

1. Serve over HTTPS behind the organization's identity provider; use secure, HttpOnly, SameSite session cookies and CSRF protection for any future state-changing routes.
2. Keep the API same-origin. Add server-side CSP, HSTS, frame denial, MIME sniffing protection and strict cache controls. The HTML CSP is defense-in-depth, not a substitute for response headers.
3. Apply tenant isolation and role checks on every server request; never trust client-side filtering.
4. Record authenticated operator reads and all future approval/administrative mutations in an append-only audit system with actor, tenant, scope, timestamp and outcome.
5. No state-changing actions belong in this read-only milestone. Any later approval action must be explicit, scoped, expiring and audited; remote execution remains disabled pending independent security review.

## Local static preview

Serve this directory with any static file server and open `index.html`.

- The page starts with no fleet records and does not invent live data.
- Device inventory supports case-insensitive search by device name, ID or platform and exact filters for observed trust/availability states. It renders at most 50 rows per page; the filters are presentation-only and do not alter policy or admission. Filters reset when a new snapshot is loaded so stale criteria cannot hide a changed fleet view.
- Select **Load demo data** to explore the read-only layout. The **DEMO DATA** view uses synthetic devices, model inventory, workloads and approvals only; every record is visibly labelled synthetic and cannot trigger a control-plane action.
- Select **Refresh live data** to leave demo mode and request the authenticated same-origin API. If the service is unavailable, the console clears the demo records and returns to the unavailable state.
- The model catalogue remains descriptive only; demo data never installs, approves or dispatches a model. Its same-origin JSON fetch rejects redirects, has a five-second timeout, and enforces a 256 KiB streaming response limit.

Synthetic security-provider examples are also shown only in the clearly labelled demo; they are not live product status or connected to an organisation.

## Security-provider posture panel

The read-only overview may include the optional `security_provider_inventory` v1 object described by `schemas/security-provider-inventory-v1.schema.json`. The console validates provider identity, category, health, evidence freshness, capabilities and update posture before rendering. Out-of-date antivirus/firewall findings are highlighted with the provider recommendation; stale or unknown evidence is never presented as healthy. If the control plane does not supply authenticated provider evidence, the panel explicitly says that no inventory is available. The console has no install, update, quarantine, isolation or provider-action controls.
