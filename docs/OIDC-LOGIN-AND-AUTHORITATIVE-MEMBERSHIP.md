# Customer-selected OIDC login and authoritative membership

Status: protocol/security design plus PostgreSQL pre-tenant membership resolver migration. This document does not claim that an OIDC callback, token verifier, production SQL repository or deployable listener is implemented.

## Recommended login profile

Use OpenID Connect (OIDC) Authorization Code Flow with PKCE (S256), with the customer as the identity-provider administrator. The same integration supports Keycloak, Microsoft Entra ID and other conforming providers without embedding a provider-specific tenant or role model into UJANI.

Do not implement the implicit flow, resource-owner password flow, browser-held client secret, or a custom password database. Use a confidential server-side OIDC client. The operator console is same-origin and never receives the OIDC client secret, signing keys, database credentials or session-MAC key.

Per-customer configuration must pin:
- Exact HTTPS issuer URL (no wildcard issuer matching).
- OIDC client ID/audience and exact registered redirect URI.
- Discovery/JWKS endpoints obtained from issuer metadata and constrained to the configured provider origin/approved egress policy.
- Explicit signing algorithm allowlist (for example RS256 and ES256 where provider metadata/key type support them); reject `none`, algorithm/key-type confusion and unapproved algorithms.
- Required authentication assurance policy (configured `acr`/authentication context and, where appropriate, `auth_time`/MFA freshness).
- Allowed clock skew, bounded HTTP connect/total timeouts, response-size limits, redirect policy and JWKS refresh rate limits.

Discovery metadata issuer must exactly equal the configured issuer. Validate ID-token signature against a key whose `kid` and `kty` match; `iss`, `aud`, `azp` when applicable, `sub`, `exp`, `iat`, `nonce`, and required `auth_time`/`acr`. Never accept an ID token solely because TLS succeeded. On unknown `kid`, perform at most one bounded metadata/JWKS refresh and retry once; fail closed if still unknown or if the provider is unavailable. Cache keys with bounded lifetime and retain overlap only according to provider metadata and local policy.

## Browser login sequence

1. The server creates high-entropy, one-time `state`, `nonce` and PKCE verifier values using the OS CSPRNG. Persist them server-side with a short expiry and bind them to the initiating browser session.
2. Redirect to the configured issuer's authorization endpoint with `response_type=code`, `scope=openid profile` (add email only if the customer explicitly needs it), PKCE S256 challenge, state and nonce.
3. On callback, compare and consume state exactly once before exchanging the code. Exchange the code server-to-server using the verifier; never accept a browser-supplied ID token as the login result.
4. Validate the ID token and required authentication assurance. The immutable identity key is the exact `(iss, sub)` pair. Email, display name, group names and tenant hints are not identity keys.
5. Resolve `(iss, sub)` through `ujani_control.resolve_operator_membership`. Only a unique active membership is accepted. `not_found`, `ambiguous`, database error or disabled account all deny login; never choose the first tenant or trust IdP/browser role claims.
6. Mint a short-lived UJANI session using the customer-configured protected session key provider. Store revocation state durably. Set a host-only `__Host-` cookie with Secure, HttpOnly, SameSite=Strict, Path=/, no Domain; apply CSRF protection to state-changing browser routes and validate same-origin/Origin policy.
7. On each privileged request, verify session signature, expiry and durable revocation. Resolve current role/membership state according to the configured revalidation window; high-risk actions must recheck active membership and role in the same transaction as the action. Logout and account/tenant disablement revoke the UJANI session.

## Authoritative membership and PostgreSQL boundary

Migration 0021 indexes active operator subjects by exact issuer+subject but intentionally does not provide a service-safe cross-tenant read. Ordinary tenant tables FORCE RLS; the service must not receive direct SELECT over every tenant.

Migration 0024 adds one fixed, narrowly scoped SECURITY DEFINER resolver:
- A dedicated NOLOGIN, non-inheriting, non-BYPASSRLS function owner role owns only the resolver function. It has no role memberships and no login credential.
- The function has a fixed safe search_path, static SQL, bounded exact-match inputs and returns only not_found, unique, or ambiguous.
- It returns tenant-local subject and current role only for a unique active row. It never returns a tenant list.
- The service login receives schema USAGE and EXECUTE on this exact function, not SELECT on operator_subjects. PUBLIC execution is revoked.
- The host must map the result into the existing `OperatorMembershipRepository` contract and fail closed on ambiguity/outage.

The resolver role does not have BYPASSRLS. A dedicated SELECT-only RLS policy applies only when current_user is the NOLOGIN function owner; no login role is a member of it. This avoids a global RLS bypass. Review every future function change as a privileged code path.

## Remaining production implementation

This PR adds the database resolver and PostgreSQL regression coverage only. Still required:
- A maintained OIDC client/token-verification adapter and discovery/JWKS cache with rotation, timeout and negative tests.
- A one-time state/nonce/PKCE store and server-side authorization-code callback.
- An async PostgreSQL pool/repository that calls the resolver, maps status safely, and implements `OperatorMembershipRepository`.
- Session issuance/revocation wiring and CSRF-safe cookie endpoints.
- Real Keycloak and Entra ID integration tests using disposable test tenants, plus failure/rotation/outage tests.
- A deployable composition root, TLS/reverse-proxy policy, secret-provider wiring and readiness checks.

No IdP secret, database credential, customer issuer or role mapping is hard-coded. Remote execution and worker dispatch remain disabled.
