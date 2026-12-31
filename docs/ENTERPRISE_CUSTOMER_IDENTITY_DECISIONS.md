# Enterprise Customer Identity, Trust and Deployment Decisions

Status: provider-neutral architecture and customer decision record. No production OIDC provider, tenant mapping, KMS/HSM, consent anchor, TLS trust root or production host is configured by this document.

## Identity-provider recommendation

**Use the customer's existing OIDC identity provider. Do not mandate one vendor.** The Enterprise host should implement standards-based OpenID Connect discovery and Authorization Code flow with PKCE, and validate issuer, audience, signature, expiry, nonce and state using the provider's published metadata/JWKS. The customer remains authoritative for MFA, conditional access, user lifecycle and account recovery.

Provider examples that should be evaluated through the same OIDC conformance suite include Microsoft Entra ID, Okta, Keycloak, Ping Identity and Google Cloud Identity where the customer's tenant supports the required OIDC claims and policies. These are examples, not a committed compatibility certification.

For repeatable self-hosted development and CI, use a disposable **Keycloak test realm** as the reference test IdP. This is a test fixture only; it does not make Keycloak the production default. A production customer can select its existing provider after claim mapping and security review.

Do not implement password grant, accept unsigned/unverified JWT claims, trust tenant/role values supplied in URLs/headers/JSON, or treat a valid token as proof of device trust or workload consent.

## Required OIDC validation

- Discover metadata only from the configured, allowlisted issuer over TLS.
- Pin the expected issuer and audience; reject issuer aliases and token substitution.
- Use Authorization Code + PKCE; validate state and nonce; use secure, HttpOnly, SameSite cookies for browser sessions.
- Validate signing algorithm against an allowlist, key IDs and JWKS rotation; reject alg=none and unknown keys.
- Validate iss, aud, sub, exp, iat, nbf where present, nonce, authorized client and authentication context.
- Bind the authenticated sub to a server-owned user record and tenant membership. A stable subject is scoped to its issuer; do not treat sub alone as globally unique.
- Resolve roles and tenant membership server-side from the configured claim mapping or authoritative customer directory. Ignore caller-supplied tenant/role fields.
- Require customer IdP policy for MFA/conditional access on privileged roles; enforce required acr/amr values if the provider supplies them reliably.
- Define session idle/absolute expiry, refresh, logout/revocation behavior and clock-skew tolerance.
- Keep service-to-service/device authentication separate from human OIDC login. A user's OIDC token must not become a device key or worker lease.

## Suggested initial role model

Map customer groups/roles into a small application-owned vocabulary:
- enterprise_admin: tenant configuration, policy and approval administration.
- operator: read operational state and manage explicitly permitted workflows.
- auditor: read audit records and evidence; no mutation.
- device_owner: approve or revoke participation for devices they own, subject to tenant policy.

The customer controls the source groups and mapping. Deny unknown roles by default. Require separation of duties for administrator approval and device-owner consent; one identity must not satisfy both sides unless the customer explicitly adopts and documents an exception after risk review.

## Customer decisions required before production hosting

1. **OIDC issuer and client:** Which provider/tenant will be used? Supply the issuer URL, client registration process, redirect URI, expected audience and test tenant. Never send client secrets in an issue or chat; provision them through the deployment secret manager.
2. **Tenant model:** Which claim or directory attribute is the authoritative organisation/tenant ID? Is there one IdP tenant per customer, or multiple business tenants in one IdP?
3. **Role/group mapping:** Which groups map to administrator, operator, auditor and device owner? Who approves changes?
4. **MFA policy:** Which roles require phishing-resistant MFA or conditional access? What acr/amr evidence is available?
5. **User lifecycle:** How are joiners, movers, leavers, disabled accounts and emergency access handled? Is SCIM required in the first deployment or can lifecycle be refreshed from OIDC/directory APIs?
6. **Device trust:** Which endpoint OS versions are in scope? Where are device private keys stored (OS vault, TPM, Secure Enclave, HSM-backed service)? What is the enrollment, recovery, rotation and revocation owner?
7. **Key custody:** Which customer KMS/HSM or self-hosted key service will hold service signing/integrity keys? Define key administrator, rotation cadence, backup, disaster recovery and dual control. KMS/HSM custody alone does not provide a monotonic anti-rollback anchor.
8. **Independent consent anchor:** Which separately administered trust domain will provide atomic conditional append and independently verifiable monotonic receipts? It must not be merely another table in the same database or a second copy of the local hash chain.
9. **Transport trust:** Which DNS names, TLS certificate authority, mTLS roots, reverse proxy, outbound destinations and proxy rules are permitted? Who rotates certificates and handles compromise?
10. **Hosting:** VM, bare metal or Kubernetes? Which Linux distribution and versions? Which Windows/macOS endpoint versions? Who patches, backs up, monitors and restores the host?
11. **Data governance:** Which data classifications, residency region, retention periods, deletion policy, audit retention and backup encryption rules apply? Are task content and model prompts prohibited from central persistence?
12. **Availability and recovery:** Required RPO/RTO, maintenance windows, HA topology, offline behavior and fail-closed behavior during IdP, KMS or anchor outage?
13. **Workload scope:** Which device classes and workloads may eventually be eligible? What OS isolation profile, resource limits, egress allowlist and maximum task duration are required? Execution remains disabled until these are proven.
14. **Audit operations:** Where should security/audit events be forwarded (customer SIEM), what fields are allowed, who investigates alerts and what evidence retention is required?
15. **Independent assurance:** Which customer security team or independent assessor signs off threat model, OIDC claims, key custody, tenant isolation, consent and deployment before live use?

## Recommended implementation order

1. Keep the transport-independent policy core and DB tenant protections independent of any IdP SDK.
2. Define a narrow verified-principal interface: issuer, subject, tenant membership, role set, authentication context and token/session expiry. Only the HTTP host may construct it after cryptographic verification.
3. Add OIDC provider adapter behind configuration; run the same conformance suite against Keycloak in CI and customer-selected providers in acceptance.
4. Bind the verified principal to a bounded service-owned database transaction; derive tenant/role only on the server.
5. Add durable device enrollment, key rotation/revocation and authenticated device transport as a separate identity domain.
6. Implement owner consent and administrator approval, bound to task/device/scope/expiry and revocation version.
7. Add the independent monotonic consent checkpoint provider and fail closed on unavailable, stale, forked or rolled-back state.
8. Make replay/idempotency, consent and lease admission atomic; test races, retries, restarts and cross-tenant isolation.
9. Add read-only authenticated operator APIs and UI projection before any mutation endpoints.
10. Only after independent OS isolation, signed receipts, result digest verification, recovery and independent review may workload dispatch be considered.

## Safe defaults until customer decisions are supplied

- No production issuer, client ID, tenant claim or role mapping is assumed.
- No test IdP credentials are reused in production.
- No tenant is inferred from email domain, hostname, request header or user-editable profile field.
- No production key is stored in the application database or ordinary config file.
- No consent authority is inferred from an audit record or signed policy object alone.
- No device is schedulable merely because it enrolled or reported telemetry.
- Remote execution, Collective Defence mutation and automated endpoint actions remain disabled.
