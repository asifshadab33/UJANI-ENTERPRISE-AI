-- Executed after migrations 0001 and 0021 against disposable PostgreSQL.
-- The test runs as the migration/test owner so it can exercise the narrow
-- pre-tenant lookup shape before any tenant GUC is available.
BEGIN;

INSERT INTO ujani_control.tenants (tenant_id, display_name)
VALUES ('identity-test-a', 'Identity Test A'), ('identity-test-b', 'Identity Test B')
ON CONFLICT (tenant_id) DO NOTHING;

INSERT INTO ujani_control.operator_subjects
 (tenant_id, subject_id, role, enabled, idp_issuer, idp_subject)
VALUES
 ('identity-test-a', 'operator-shared-a', 'viewer', true,
  'https://idp.example.test', 'shared-subject-01'),
 ('identity-test-b', 'operator-shared-b', 'administrator', true,
  'https://idp.example.test', 'shared-subject-01');

DO $test$
DECLARE
 active_memberships integer;
 index_exists boolean;
BEGIN
 SELECT EXISTS (
  SELECT 1 FROM pg_catalog.pg_indexes
  WHERE schemaname = 'ujani_control'
    AND indexname = 'operator_subjects_active_identity_lookup_idx'
 ) INTO index_exists;
 IF NOT index_exists THEN
  RAISE EXCEPTION 'active IdP identity lookup index is missing';
 END IF;

 SELECT count(*) INTO active_memberships
 FROM ujani_control.operator_subjects
 WHERE enabled
   AND idp_issuer = 'https://idp.example.test'
   AND idp_subject = 'shared-subject-01';
 IF active_memberships <> 2 THEN
  RAISE EXCEPTION 'expected two active tenant memberships to be visible to the directory resolver, got %',
   active_memberships;
 END IF;

 -- The authority-change trigger requires tenant context from the trusted
 -- migration/test harness; this value is never accepted from a browser request.
 PERFORM pg_catalog.set_config('ujani.tenant_id', 'identity-test-b', true);

 -- Ambiguity is a valid directory state but must never be silently resolved
 -- by choosing the first tenant or trusting an IdP/browser tenant claim.
 UPDATE ujani_control.operator_subjects
 SET enabled = false
 WHERE tenant_id = 'identity-test-b'
   AND subject_id = 'operator-shared-b';

 SELECT count(*) INTO active_memberships
 FROM ujani_control.operator_subjects
 WHERE enabled
   AND idp_issuer = 'https://idp.example.test'
   AND idp_subject = 'shared-subject-01';
 IF active_memberships <> 1 THEN
  RAISE EXCEPTION 'disabled membership was not excluded from active identity resolution';
 END IF;
END
$test$;

ROLLBACK;
