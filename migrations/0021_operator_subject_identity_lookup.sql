-- Migration 0021: index the pre-tenant identity-directory lookup.
--
-- The identity adapter resolves an immutable (issuer, IdP subject) before it
-- knows the tenant context needed for ordinary RLS-protected requests. This
-- index supports the narrow customer-hosted directory lookup. It deliberately
-- does not impose global uniqueness: a customer may model an IdP subject in
-- multiple tenants, but the session issuer must reject ambiguous active
-- memberships rather than choosing one arbitrarily.
CREATE INDEX IF NOT EXISTS operator_subjects_active_identity_lookup_idx
 ON ujani_control.operator_subjects (idp_issuer, idp_subject)
 INCLUDE (tenant_id, subject_id, role)
 WHERE enabled;

COMMENT ON INDEX ujani_control.operator_subjects_active_identity_lookup_idx IS
 'Supports pre-tenant lookup by immutable IdP issuer+subject. The repository must return exactly one active membership or fail closed on ambiguity.';
