-- Migration 0022: prevent the trusted service login from delegating runtime-role membership.
--
-- Migration 0020 establishes exclusive membership, but a pre-existing
-- membership may carry ADMIN OPTION. Membership exclusivity alone does not
-- prevent the service login from granting ujani_runtime to another principal.
-- This forward-only migration removes that delegation privilege and verifies
-- the resulting catalog state. The migration owner must have authority to
-- revoke role-membership admin option.

DO $block$
DECLARE
 v_runtime_role_oid oid;
 v_service_role_oid oid;
BEGIN
 SELECT oid INTO v_runtime_role_oid
 FROM pg_catalog.pg_roles
 WHERE rolname = 'ujani_runtime';
 SELECT oid INTO v_service_role_oid
 FROM pg_catalog.pg_roles
 WHERE rolname = 'ujani_service';

 IF v_runtime_role_oid IS NULL OR v_service_role_oid IS NULL THEN
  RAISE EXCEPTION 'ujani_runtime and ujani_service must exist before migration 0022'
   USING ERRCODE = '42704';
 END IF;

 IF NOT EXISTS (
  SELECT 1
  FROM pg_catalog.pg_auth_members
  WHERE roleid = v_runtime_role_oid
    AND member = v_service_role_oid
 ) THEN
  RAISE EXCEPTION 'ujani_service must have the established ujani_runtime membership'
   USING ERRCODE = '42501';
 END IF;

 EXECUTE 'REVOKE ADMIN OPTION FOR ujani_runtime FROM ujani_service';

 IF EXISTS (
  SELECT 1
  FROM pg_catalog.pg_auth_members
  WHERE roleid = v_runtime_role_oid
    AND member = v_service_role_oid
    AND admin_option IS TRUE
 ) THEN
  RAISE EXCEPTION 'ujani_service must not hold ADMIN OPTION for ujani_runtime'
   USING ERRCODE = '42501';
 END IF;
END;
$block$;

COMMENT ON ROLE ujani_service IS
 'Trusted customer-hosted service login; may assume but must not delegate ujani_runtime';
