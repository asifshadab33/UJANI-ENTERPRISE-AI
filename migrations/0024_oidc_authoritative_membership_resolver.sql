-- Migration 0024: narrow pre-tenant OIDC membership resolver.
--
-- The operator's immutable (issuer, subject) is known after OIDC verification,
-- but the tenant is not known until the authoritative directory lookup. Normal
-- tables FORCE RLS, so a service must not be given cross-tenant SELECT access.
-- This function is the only pre-tenant read surface: exact issuer+subject in,
-- zero/one/ambiguous status out. It returns no tenant list.
--
-- The NOLOGIN, non-BYPASSRLS owner is deliberately isolated and owns only this
-- SECURITY DEFINER function. The service login receives EXECUTE, not SELECT.
-- Never grant membership in ujani_identity_resolver to a login role.

DO $role$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'ujani_identity_resolver'
 ) THEN
  CREATE ROLE ujani_identity_resolver
   NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
 END IF;
END
$role$;

ALTER ROLE ujani_identity_resolver
 NOLOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;

DO $check_role$
DECLARE resolver_oid oid;
BEGIN
 SELECT oid INTO resolver_oid
 FROM pg_catalog.pg_roles
 WHERE rolname = 'ujani_identity_resolver';

 IF EXISTS (
  SELECT 1 FROM pg_catalog.pg_auth_members
  WHERE roleid = resolver_oid OR member = resolver_oid
 ) THEN
  RAISE EXCEPTION 'ujani_identity_resolver must have no role memberships'
   USING ERRCODE = '42501';
 END IF;

 IF EXISTS (
  SELECT 1 FROM pg_catalog.pg_roles
  WHERE oid = resolver_oid AND (rolcanlogin OR rolsuper OR rolbypassrls
    OR rolcreatedb OR rolcreaterole OR rolreplication OR rolinherit)
 ) THEN
  RAISE EXCEPTION 'ujani_identity_resolver role attributes are unsafe'
   USING ERRCODE = '42501';
 END IF;
END
$check_role$;

-- Reset any stale direct grants before assigning the resolver's minimal read surface.
REVOKE ALL PRIVILEGES ON SCHEMA ujani_control FROM ujani_identity_resolver;
REVOKE ALL PRIVILEGES ON ALL TABLES IN SCHEMA ujani_control FROM ujani_identity_resolver;
REVOKE ALL PRIVILEGES ON ALL SEQUENCES IN SCHEMA ujani_control FROM ujani_identity_resolver;
REVOKE ALL PRIVILEGES ON ALL FUNCTIONS IN SCHEMA ujani_control FROM ujani_identity_resolver;
GRANT USAGE ON SCHEMA ujani_control TO ujani_identity_resolver;
GRANT SELECT ON TABLE ujani_control.operator_subjects TO ujani_identity_resolver;

-- A dedicated SELECT-only RLS policy grants the function owner access to the
-- one directory table. Unlike BYPASSRLS, this does not disable row security
-- for any other table or operation.
DROP POLICY IF EXISTS operator_subjects_identity_resolver ON ujani_control.operator_subjects;
CREATE POLICY operator_subjects_identity_resolver
 ON ujani_control.operator_subjects
 FOR SELECT TO ujani_identity_resolver
 USING (current_user = 'ujani_identity_resolver');

CREATE OR REPLACE FUNCTION ujani_control.resolve_operator_membership(
 p_issuer text,
 p_idp_subject text
)
RETURNS TABLE (
 resolution text,
 tenant_id text,
 subject_id text,
 role text
)
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, ujani_control
AS $function$
DECLARE
 match_count integer;
 matched_tenant_id text;
 matched_subject_id text;
 matched_role text;
BEGIN
 IF p_issuer IS NULL OR octet_length(p_issuer) NOT BETWEEN 1 AND 512
    OR p_idp_subject IS NULL OR octet_length(p_idp_subject) NOT BETWEEN 1 AND 512
    OR p_issuer ~ '[[:cntrl:]]' OR p_idp_subject ~ '[[:cntrl:]]' THEN
  RAISE EXCEPTION 'invalid immutable identity key'
   USING ERRCODE = '22023';
 END IF;

 -- Resolve cardinality and values in one aggregate statement. This keeps
 -- the uniqueness decision and returned identity fields coupled and avoids
 -- repeating the indexed membership lookup.
 -- The partial index from migration 0021 bounds this lookup to active rows.
 -- Limit to two because the caller only needs unique versus ambiguous.
 SELECT count(*),
        min(candidates.tenant_id),
        min(candidates.subject_id),
        min(candidates.role)
 INTO match_count, matched_tenant_id, matched_subject_id, matched_role
 FROM (
  SELECT membership.tenant_id, membership.subject_id, membership.role
  FROM ujani_control.operator_subjects AS membership
  WHERE membership.enabled
    AND membership.idp_issuer = p_issuer
    AND membership.idp_subject = p_idp_subject
  LIMIT 2
 ) AS candidates;

 IF match_count = 0 THEN
  RETURN QUERY SELECT 'not_found'::text, NULL::text, NULL::text, NULL::text;
  RETURN;
 ELSIF match_count > 1 THEN
  RETURN QUERY SELECT 'ambiguous'::text, NULL::text, NULL::text, NULL::text;
  RETURN;
 END IF;

 RETURN QUERY SELECT 'unique'::text, matched_tenant_id, matched_subject_id, matched_role;
END
$function$;

ALTER FUNCTION ujani_control.resolve_operator_membership(text, text)
 OWNER TO ujani_identity_resolver;

-- The definer role is a single-purpose principal: it may own this one function
-- and no table, sequence, type, schema, or other routine.
DO $resolver_ownership$
DECLARE
 resolver_oid oid;
 resolver_function_oid oid;
BEGIN
 SELECT oid INTO resolver_oid
 FROM pg_catalog.pg_roles
 WHERE rolname = 'ujani_identity_resolver';
 SELECT p.oid INTO resolver_function_oid
 FROM pg_catalog.pg_proc AS p
 JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
 WHERE n.nspname = 'ujani_control'
   AND p.proname = 'resolve_operator_membership'
   AND p.proargtypes = '25 25'::oidvector;

 IF EXISTS (SELECT 1 FROM pg_catalog.pg_class WHERE relowner = resolver_oid)
    OR EXISTS (
      SELECT 1 FROM pg_catalog.pg_proc
      WHERE proowner = resolver_oid AND oid <> resolver_function_oid
    )
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_type WHERE typowner = resolver_oid)
    OR EXISTS (SELECT 1 FROM pg_catalog.pg_namespace WHERE nspowner = resolver_oid) THEN
  RAISE EXCEPTION 'ujani_identity_resolver must own only resolve_operator_membership'
   USING ERRCODE = '42501';
 END IF;
END
$resolver_ownership$;

REVOKE ALL ON FUNCTION ujani_control.resolve_operator_membership(text, text) FROM PUBLIC;
GRANT USAGE ON SCHEMA ujani_control TO ujani_service;
GRANT EXECUTE ON FUNCTION ujani_control.resolve_operator_membership(text, text) TO ujani_service;

COMMENT ON ROLE ujani_identity_resolver IS
 'NOLOGIN non-BYPASSRLS owner for one fixed SECURITY DEFINER pre-tenant membership resolver; SELECT-only RLS policy, no login or role memberships';
COMMENT ON FUNCTION ujani_control.resolve_operator_membership(text, text) IS
 'Returns only not_found, unique, or ambiguous for exact immutable IdP issuer+subject. Callable by trusted service only; no tenant enumeration.';
