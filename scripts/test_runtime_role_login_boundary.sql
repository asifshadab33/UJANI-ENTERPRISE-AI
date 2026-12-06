-- Run after migrations 0001-0020, then seed a legacy ADMIN OPTION and rerun
-- after forward migration 0023 on disposable PostgreSQL 16/17 databases. When
-- validating the combined chain, apply migration 0022 before migration 0023.
-- The second run proves delegation is removed without breaking SET ROLE.
-- Also verifies that an untrusted principal cannot invoke tenant routines after
-- setting the caller-writable custom GUC. Tenant identity remains service-derived.

DO $setup$
BEGIN
 IF NOT EXISTS (
  SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'ujani_untrusted_test'
 ) THEN
  EXECUTE 'CREATE ROLE ujani_untrusted_test LOGIN NOINHERIT NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS';
 END IF;
END;
$setup$;

DO $roles$
DECLARE
 v_runtime_can_login boolean;
 v_service_can_login boolean;
 v_admin_option boolean;
BEGIN
 SELECT rolcanlogin INTO v_runtime_can_login
 FROM pg_catalog.pg_roles WHERE rolname = 'ujani_runtime';
 SELECT rolcanlogin INTO v_service_can_login
 FROM pg_catalog.pg_roles WHERE rolname = 'ujani_service';

 IF v_runtime_can_login IS DISTINCT FROM false THEN
  RAISE EXCEPTION 'ujani_runtime must be NOLOGIN';
 END IF;
 IF v_service_can_login IS DISTINCT FROM true THEN
  RAISE EXCEPTION 'ujani_service must be the dedicated LOGIN role';
 END IF;
 IF NOT pg_catalog.pg_has_role('ujani_service', 'ujani_runtime', 'MEMBER') THEN
  RAISE EXCEPTION 'trusted service cannot assume runtime role';
 END IF;
 SELECT admin_option INTO v_admin_option
 FROM pg_catalog.pg_auth_members
 WHERE roleid = 'ujani_runtime'::regrole
   AND member = 'ujani_service'::regrole;
 IF v_admin_option IS DISTINCT FROM false THEN
  RAISE EXCEPTION 'ujani_service must not hold ADMIN OPTION for ujani_runtime';
 END IF;
 IF EXISTS (
  SELECT 1 FROM pg_catalog.pg_auth_members
  WHERE roleid = 'ujani_runtime'::regrole
    AND member <> 'ujani_service'::regrole
 ) THEN
  RAISE EXCEPTION 'a principal other than ujani_service can assume ujani_runtime';
 END IF;
 IF EXISTS (
  SELECT 1 FROM pg_catalog.pg_auth_members
  WHERE roleid = 'ujani_service'::regrole
 ) THEN
  RAISE EXCEPTION 'ujani_service is assumable by another role';
 END IF;
 IF EXISTS (
  SELECT 1
  FROM pg_catalog.pg_db_role_setting AS setting
  CROSS JOIN LATERAL unnest(setting.setconfig) AS config(value)
  WHERE setting.setdatabase = (
    SELECT oid FROM pg_catalog.pg_database WHERE datname = current_database()
  )
    AND (setting.setrole = 0::oid
      OR setting.setrole = 'ujani_runtime'::regrole
      OR setting.setrole = 'ujani_service'::regrole)
    AND (config.value LIKE 'ujani.tenant_id=%' OR config.value LIKE 'role=%')
 ) THEN
  RAISE EXCEPTION 'database/runtime/service has a default tenant or role context';
 END IF;
 IF pg_catalog.pg_has_role('ujani_untrusted_test', 'ujani_runtime', 'MEMBER') THEN
  RAISE EXCEPTION 'untrusted test principal can assume runtime role';
 END IF;
 IF pg_catalog.has_function_privilege(
  'ujani_service',
  'ujani_control.collective_defence_consent_is_current(text,text,text)',
  'EXECUTE'
 ) THEN
  RAISE EXCEPTION 'service must SET ROLE ujani_runtime instead of inheriting routine privileges';
 END IF;
 IF pg_catalog.has_function_privilege(
  'ujani_untrusted_test',
  'ujani_control.collective_defence_consent_is_current(text,text,text)',
  'EXECUTE'
 ) THEN
  RAISE EXCEPTION 'untrusted principal unexpectedly has consent routine EXECUTE';
 END IF;
 IF pg_catalog.has_table_privilege(
  'ujani_untrusted_test',
  'ujani_control.collective_defence_tenant_consent',
  'SELECT'
 ) THEN
  RAISE EXCEPTION 'untrusted principal unexpectedly has consent table SELECT';
 END IF;
END;
$roles$;

-- The trusted service can explicitly assume the NOLOGIN runtime role.
SET SESSION AUTHORIZATION ujani_service;
SET ROLE ujani_runtime;
DO $service$
BEGIN
 IF current_user <> 'ujani_runtime' THEN
  RAISE EXCEPTION 'trusted service did not enter the runtime role';
 END IF;
END;
$service$;
RESET ROLE;
RESET SESSION AUTHORIZATION;

-- An untrusted SQL client can set a custom GUC, but cannot invoke SECURITY
-- DEFINER consent routines or read tenant consent tables.
SET SESSION AUTHORIZATION ujani_untrusted_test;
DO $untrusted$
DECLARE
 v_execute_denied boolean := false;
 v_read_denied boolean := false;
 v_role_denied boolean := false;
BEGIN
 BEGIN
  EXECUTE 'SET ROLE ujani_runtime';
 EXCEPTION WHEN insufficient_privilege THEN
  v_role_denied := true;
 END;
 IF NOT v_role_denied THEN
  RAISE EXCEPTION 'untrusted principal unexpectedly assumed ujani_runtime';
 END IF;

 PERFORM pg_catalog.set_config('ujani.tenant_id', 'tenant-b', true);

 BEGIN
  PERFORM ujani_control.collective_defence_consent_is_current(
   'tenant-b', 'user-b', 'device-b'
  );
 EXCEPTION WHEN insufficient_privilege THEN
  v_execute_denied := true;
 END;
 IF NOT v_execute_denied THEN
  RAISE EXCEPTION 'untrusted principal invoked consent routine after setting tenant GUC';
 END IF;

 BEGIN
  PERFORM 1 FROM ujani_control.collective_defence_tenant_consent;
 EXCEPTION WHEN insufficient_privilege THEN
  v_read_denied := true;
 END;
 IF NOT v_read_denied THEN
  RAISE EXCEPTION 'untrusted principal read tenant consent table after setting tenant GUC';
 END IF;
END;
$untrusted$;
RESET SESSION AUTHORIZATION;

DROP ROLE ujani_untrusted_test;
