-- Migration 0024 regression: the service can resolve one exact OIDC identity
-- before tenant context without gaining direct cross-tenant table access.
BEGIN;

INSERT INTO ujani_control.tenants (tenant_id, display_name)
VALUES ('resolver-test-a', 'Resolver Test A'), ('resolver-test-b', 'Resolver Test B')
ON CONFLICT (tenant_id) DO NOTHING;

SELECT pg_catalog.set_config('ujani.tenant_id', 'resolver-test-a', true);
INSERT INTO ujani_control.operator_subjects
 (tenant_id, subject_id, role, enabled, idp_issuer, idp_subject)
VALUES
 ('resolver-test-a', 'resolver-operator-a', 'viewer', true,
  'https://login.example.test/tenant', 'immutable-subject-22'),
 ('resolver-test-a', 'resolver-disabled', 'administrator', false,
  'https://login.example.test/tenant', 'disabled-subject-22')
ON CONFLICT (tenant_id, subject_id) DO UPDATE
 SET role = EXCLUDED.role, enabled = EXCLUDED.enabled,
     idp_issuer = EXCLUDED.idp_issuer, idp_subject = EXCLUDED.idp_subject;

SELECT pg_catalog.set_config('ujani.tenant_id', 'resolver-test-b', true);
INSERT INTO ujani_control.operator_subjects
 (tenant_id, subject_id, role, enabled, idp_issuer, idp_subject)
VALUES
 ('resolver-test-b', 'resolver-operator-b', 'administrator', true,
  'https://login.example.test/tenant', 'immutable-subject-22')
ON CONFLICT (tenant_id, subject_id) DO UPDATE
 SET role = EXCLUDED.role, enabled = EXCLUDED.enabled,
     idp_issuer = EXCLUDED.idp_issuer, idp_subject = EXCLUDED.idp_subject;

DO $privileges$
BEGIN
 IF pg_catalog.has_table_privilege(
  'ujani_service', 'ujani_control.operator_subjects', 'SELECT'
 ) THEN
  RAISE EXCEPTION 'service login received direct membership-table SELECT';
 END IF;
 IF NOT pg_catalog.has_function_privilege(
  'ujani_service',
  'ujani_control.resolve_operator_membership(text,text)',
  'EXECUTE'
 ) THEN
  RAISE EXCEPTION 'service login cannot execute the narrow membership resolver';
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_roles
  WHERE rolname = 'ujani_identity_resolver'
    AND NOT rolcanlogin
    AND NOT rolinherit
    AND NOT rolsuper
    AND NOT rolcreatedb
    AND NOT rolcreaterole
    AND NOT rolreplication
    AND NOT rolbypassrls
 ) THEN
  RAISE EXCEPTION 'resolver role must remain NOLOGIN, NOINHERIT, non-superuser and non-BYPASSRLS';
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_policies
  WHERE schemaname = 'ujani_control'
    AND tablename = 'operator_subjects'
    AND policyname = 'operator_subjects_identity_resolver'
    AND cmd = 'SELECT'
    AND roles = ARRAY['ujani_identity_resolver']::name[]
 ) THEN
  RAISE EXCEPTION 'resolver SELECT-only row-security policy is missing';
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_roles
  WHERE rolname = 'ujani_service'
    AND rolcanlogin
    AND NOT rolinherit
    AND NOT rolsuper
    AND NOT rolcreatedb
    AND NOT rolcreaterole
    AND NOT rolreplication
    AND NOT rolbypassrls
 ) THEN
  RAISE EXCEPTION 'service login must remain LOGIN, NOINHERIT and least-privileged';
 END IF;
 IF pg_catalog.has_function_privilege(
  'ujani_runtime',
  'ujani_control.resolve_operator_membership(text,text)',
  'EXECUTE'
 ) THEN
  RAISE EXCEPTION 'tenant runtime role must not execute the pre-tenant identity resolver';
 END IF;
 IF EXISTS (
  SELECT 1
  FROM pg_catalog.pg_auth_members AS membership
  JOIN pg_catalog.pg_roles AS resolver ON resolver.oid = membership.roleid
  JOIN pg_catalog.pg_roles AS member_role ON member_role.oid = membership.member
  WHERE resolver.rolname = 'ujani_identity_resolver'
 ) OR EXISTS (
  SELECT 1
  FROM pg_catalog.pg_auth_members AS membership
  JOIN pg_catalog.pg_roles AS resolver ON resolver.oid = membership.member
  WHERE resolver.rolname = 'ujani_identity_resolver'
 ) THEN
  RAISE EXCEPTION 'resolver BYPASSRLS role has an unexpected membership';
 END IF;
 IF EXISTS (
  SELECT 1
  FROM pg_catalog.pg_class
  WHERE relowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'ujani_identity_resolver')
 ) OR EXISTS (
  SELECT 1
  FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS n ON n.oid = p.pronamespace
  WHERE p.proowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'ujani_identity_resolver')
    AND NOT (
      n.nspname = 'ujani_control'
      AND p.proname = 'resolve_operator_membership'
      AND p.proargtypes = '25 25'::oidvector
    )
 ) OR EXISTS (
  SELECT 1
  FROM pg_catalog.pg_type
  WHERE typowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'ujani_identity_resolver')
 ) OR EXISTS (
  SELECT 1
  FROM pg_catalog.pg_namespace
  WHERE nspowner = (SELECT oid FROM pg_catalog.pg_roles WHERE rolname = 'ujani_identity_resolver')
 ) THEN
  RAISE EXCEPTION 'resolver role owns objects beyond its single SECURITY DEFINER function';
 END IF;
END
$privileges$;

DO $function_security$
DECLARE
 function_owner text;
 function_config text[];
 function_acl aclitem[];
BEGIN
 SELECT owner_role.rolname, p.proconfig, p.proacl
 INTO function_owner, function_config, function_acl
 FROM pg_catalog.pg_proc AS p
 JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = p.pronamespace
 JOIN pg_catalog.pg_roles AS owner_role ON owner_role.oid = p.proowner
 WHERE namespace.nspname = 'ujani_control'
   AND p.proname = 'resolve_operator_membership'
   AND p.proargtypes = '25 25'::oidvector;

 IF function_owner IS DISTINCT FROM 'ujani_identity_resolver' THEN
  RAISE EXCEPTION 'OIDC resolver function must be owned by the isolated resolver role';
 END IF;
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_proc AS p
  JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = p.pronamespace
  WHERE namespace.nspname = 'ujani_control'
    AND p.proname = 'resolve_operator_membership'
    AND p.prosecdef
 ) THEN
  RAISE EXCEPTION 'OIDC resolver must use SECURITY DEFINER';
 END IF;
 IF NOT (function_config @> ARRAY['search_path=pg_catalog, ujani_control']::text[]) THEN
  RAISE EXCEPTION 'OIDC resolver must pin its safe search_path';
 END IF;
 IF EXISTS (
  SELECT 1
  FROM pg_catalog.aclexplode(
   COALESCE(function_acl, pg_catalog.acldefault('f', (
    SELECT p.proowner FROM pg_catalog.pg_proc AS p
    JOIN pg_catalog.pg_namespace AS namespace ON namespace.oid = p.pronamespace
    WHERE namespace.nspname = 'ujani_control'
      AND p.proname = 'resolve_operator_membership'
      AND p.proargtypes = '25 25'::oidvector
   )))
  ) AS privilege
  WHERE privilege.grantee = 0
    AND privilege.privilege_type = 'EXECUTE'
 ) THEN
  RAISE EXCEPTION 'PUBLIC must not execute the OIDC membership resolver';
 END IF;
 IF NOT pg_catalog.has_function_privilege(
  'ujani_service',
  'ujani_control.resolve_operator_membership(text,text)',
  'EXECUTE'
 ) THEN
  RAISE EXCEPTION 'trusted service login must retain resolver EXECUTE';
 END IF;
END
$function_security$;

-- Execute exactly as the production service login, before any tenant GUC exists.
SET LOCAL ROLE ujani_service;

DO $service$
DECLARE resolved record;
BEGIN
 SELECT * INTO resolved
 FROM ujani_control.resolve_operator_membership(
  'https://login.example.test/tenant', 'immutable-subject-22'
 );
 IF resolved.resolution <> 'ambiguous'
    OR resolved.tenant_id IS NOT NULL
    OR resolved.subject_id IS NOT NULL
    OR resolved.role IS NOT NULL THEN
  RAISE EXCEPTION 'ambiguous identity lookup disclosed or selected a tenant';
 END IF;

 SELECT * INTO resolved
 FROM ujani_control.resolve_operator_membership(
  'https://login.example.test/tenant', 'missing-subject-22'
 );
 IF resolved.resolution <> 'not_found'
    OR resolved.tenant_id IS NOT NULL THEN
  RAISE EXCEPTION 'unknown identity did not return a non-enumerating not_found result';
 END IF;

 SELECT * INTO resolved
 FROM ujani_control.resolve_operator_membership(
  'https://login.example.test/tenant', 'disabled-subject-22'
 );
 IF resolved.resolution <> 'not_found' THEN
  RAISE EXCEPTION 'disabled membership was accepted by identity resolver';
 END IF;

 BEGIN
  PERFORM 1 FROM ujani_control.operator_subjects;
  RAISE EXCEPTION 'service login read membership table directly without tenant context';
 EXCEPTION WHEN insufficient_privilege THEN
  NULL;
 END;

 -- Issuer is part of the immutable identity key; matching subject alone is insufficient.
 SELECT * INTO resolved
 FROM ujani_control.resolve_operator_membership(
  'https://different-issuer.example.test/tenant', 'immutable-subject-22'
 );
 IF resolved.resolution <> 'not_found'
    OR resolved.tenant_id IS NOT NULL THEN
  RAISE EXCEPTION 'identity from a different issuer was accepted';
 END IF;

 BEGIN
  PERFORM * FROM ujani_control.resolve_operator_membership('', 'immutable-subject-22');
  RAISE EXCEPTION 'empty issuer was accepted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM * FROM ujani_control.resolve_operator_membership('https://login.example.test/tenant', '');
  RAISE EXCEPTION 'empty subject was accepted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM * FROM ujani_control.resolve_operator_membership(
   'https://login.example.test/tenant' || chr(10), 'immutable-subject-22'
  );
  RAISE EXCEPTION 'control character in issuer was accepted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM * FROM ujani_control.resolve_operator_membership(
   'https://login.example.test/tenant', 'immutable-subject-22' || chr(10)
  );
  RAISE EXCEPTION 'control character in subject was accepted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM * FROM ujani_control.resolve_operator_membership(
   repeat('i', 513), 'immutable-subject-22'
  );
  RAISE EXCEPTION 'oversized issuer was accepted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM * FROM ujani_control.resolve_operator_membership(
   'https://login.example.test/tenant', repeat('s', 513)
  );
  RAISE EXCEPTION 'oversized subject was accepted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 -- PostgreSQL length(text) counts characters, not UTF-8 bytes. Enforce the
 -- documented 512-byte limit for multibyte issuer and subject values too.
 BEGIN
  PERFORM * FROM ujani_control.resolve_operator_membership(
   repeat('é', 257), 'immutable-subject-22'
  );
  RAISE EXCEPTION 'multibyte issuer exceeding 512 bytes was accepted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM * FROM ujani_control.resolve_operator_membership(
   'https://login.example.test/tenant', repeat('é', 257)
  );
  RAISE EXCEPTION 'multibyte subject exceeding 512 bytes was accepted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;
END
$service$;

RESET ROLE;

-- Remove one active membership using migration-owner authority. The resolver
-- must now return the authoritative tenant-local identity and current role.
SELECT pg_catalog.set_config('ujani.tenant_id', 'resolver-test-b', true);
UPDATE ujani_control.operator_subjects
 SET enabled = false
 WHERE tenant_id = 'resolver-test-b'
   AND subject_id = 'resolver-operator-b';

SET LOCAL ROLE ujani_service;
DO $unique$
DECLARE resolved record;
BEGIN
 SELECT * INTO resolved
 FROM ujani_control.resolve_operator_membership(
  'https://login.example.test/tenant', 'immutable-subject-22'
 );
 IF resolved.resolution <> 'unique'
    OR resolved.tenant_id <> 'resolver-test-a'
    OR resolved.subject_id <> 'resolver-operator-a'
    OR resolved.role <> 'viewer' THEN
  RAISE EXCEPTION 'unique authoritative membership was not resolved correctly';
 END IF;
END
$unique$;

RESET ROLE;
ROLLBACK;
