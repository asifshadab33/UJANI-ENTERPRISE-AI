-- Execute after migrations 0001, 0004, 0021 and 0022 against disposable PostgreSQL.
-- This exercises the function as ujani_runtime, not as the migration owner.
BEGIN;

INSERT INTO ujani_control.tenants (tenant_id, display_name)
VALUES ('operator-audit-test-a', 'Operator Audit Test A')
ON CONFLICT (tenant_id) DO NOTHING;

SELECT pg_catalog.set_config('ujani.tenant_id', 'operator-audit-test-a', true);
SET LOCAL ROLE ujani_runtime;

DO $test$
DECLARE
 v_now bigint := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
 v_first_sequence bigint;
 v_first_event_id uuid;
 v_first_digest bytea;
 v_replay_sequence bigint;
 v_replay_event_id uuid;
 v_replay_digest bytea;
 v_second_sequence bigint;
 v_second_digest bytea;
 v_count integer;
BEGIN
 SELECT sequence_id, appended_event_id, event_digest
 INTO v_first_sequence, v_first_event_id, v_first_digest
 FROM ujani_control.append_operator_overview_audit_event(
  '00000000-0000-4000-8000-000000000001',
  'operator-audit-test-a', 'operator-local-01', 'administrator',
  'read_succeeded', v_now
 );

 IF v_first_sequence <> 1 OR v_first_event_id <> '00000000-0000-4000-8000-000000000001'
    OR octet_length(v_first_digest) <> 32
    OR v_first_digest = decode(repeat('00', 32), 'hex') THEN
  RAISE EXCEPTION 'operator audit append did not return a database-computed first chain entry';
 END IF;

 -- Repeating the exact event UUID and immutable payload must return the
 -- original sequence/digest instead of appending a duplicate audit event.
 SELECT sequence_id, appended_event_id, event_digest
 INTO v_replay_sequence, v_replay_event_id, v_replay_digest
 FROM ujani_control.append_operator_overview_audit_event(
  '00000000-0000-4000-8000-000000000001',
  'operator-audit-test-a', 'operator-local-01', 'administrator',
  'read_succeeded', v_now
 );
 IF v_replay_sequence IS DISTINCT FROM v_first_sequence
    OR v_replay_event_id IS DISTINCT FROM v_first_event_id
    OR v_replay_digest IS DISTINCT FROM v_first_digest THEN
  RAISE EXCEPTION 'idempotent operator audit retry changed its original chain receipt';
 END IF;

 BEGIN
  PERFORM *
  FROM ujani_control.append_operator_overview_audit_event(
   '00000000-0000-4000-8000-000000000001',
   'operator-audit-test-a', 'operator-local-01', 'administrator',
   'repository_denied', v_now
  );
  RAISE EXCEPTION 'conflicting event UUID payload unexpectedly succeeded';
 EXCEPTION WHEN unique_violation THEN
  NULL;
 END;

 PERFORM ujani_control.append_operator_overview_audit_event(
  '00000000-0000-4000-8000-000000000002',
  'operator-audit-test-a', 'operator-local-01', 'administrator',
  'repository_denied', v_now
 );

 SELECT sequence_id, event_digest
 INTO v_second_sequence, v_second_digest
 FROM ujani_control.append_operator_overview_audit_event(
  '00000000-0000-4000-8000-000000000002',
  'operator-audit-test-a', 'operator-local-01', 'administrator',
  'repository_denied', v_now
 );

 IF v_second_sequence <> 2 OR octet_length(v_second_digest) <> 32 THEN
  RAISE EXCEPTION 'operator audit append did not advance the tenant chain';
 END IF;

 SELECT count(*) INTO v_count
 FROM ujani_control.audit_events
 WHERE tenant_id = 'operator-audit-test-a'
   AND event_type = 'operator.overview.read';
 IF v_count <> 2 THEN
  RAISE EXCEPTION 'operator audit writer did not persist exactly two events';
 END IF;

 BEGIN
  PERFORM *
  FROM ujani_control.append_operator_overview_audit_event(
   '00000000-0000-4000-8000-000000000003',
   'other-tenant', 'operator-local-01', 'administrator',
   'read_succeeded', v_now
  );
  RAISE EXCEPTION 'cross-tenant operator audit append unexpectedly succeeded';
 EXCEPTION WHEN insufficient_privilege THEN
  NULL;
 END;

 BEGIN
  PERFORM *
  FROM ujani_control.append_operator_overview_audit_event(
   '00000000-0000-4000-8000-000000000004',
   'operator-audit-test-a', 'operator-local-01', 'root',
   'read_succeeded', v_now
  );
  RAISE EXCEPTION 'invalid operator role unexpectedly persisted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM *
  FROM ujani_control.append_operator_overview_audit_event(
   '00000000-0000-4000-8000-000000000005',
   'operator-audit-test-a', 'operator-local-01', 'administrator',
   'made_up_outcome', v_now
  );
  RAISE EXCEPTION 'unknown operator audit outcome unexpectedly persisted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM *
  FROM ujani_control.append_operator_overview_audit_event(
   '00000000-0000-4000-8000-000000000006',
   'operator-audit-test-a', 'operator-local-01', 'administrator',
   'read_succeeded', v_now - 30001
  );
  RAISE EXCEPTION 'stale operator audit timestamp unexpectedly persisted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;

 BEGIN
  PERFORM *
  FROM ujani_control.append_operator_overview_audit_event(
   '00000000-0000-4000-8000-000000000007',
   'operator-audit-test-a', 'operator-local-01', 'administrator',
   'read_succeeded', v_now + 30001
  );
  RAISE EXCEPTION 'future operator audit timestamp unexpectedly persisted';
 EXCEPTION WHEN invalid_parameter_value THEN
  NULL;
 END;


END
$test$;

RESET ROLE;

-- Runtime writes are append-only by privilege, while the trigger independently
-- rejects mutation even when exercised by the privileged migration/test owner.
DO $append_only$
BEGIN
 IF pg_catalog.has_table_privilege('ujani_runtime', 'ujani_control.audit_events', 'UPDATE')
    OR pg_catalog.has_table_privilege('ujani_runtime', 'ujani_control.audit_events', 'DELETE') THEN
  RAISE EXCEPTION 'runtime role unexpectedly has audit mutation privileges';
 END IF;

 BEGIN
  UPDATE ujani_control.audit_events
  SET outcome = 'tampered'
  WHERE tenant_id = 'operator-audit-test-a' AND sequence_id = 1;
  RAISE EXCEPTION 'test sentinel: update unexpectedly succeeded';
 EXCEPTION WHEN raise_exception THEN
  IF SQLERRM <> 'UJANI audit events are append-only' THEN
   RAISE;
  END IF;
 END;

 BEGIN
  DELETE FROM ujani_control.audit_events
  WHERE tenant_id = 'operator-audit-test-a' AND sequence_id = 1;
  RAISE EXCEPTION 'test sentinel: delete unexpectedly succeeded';
 EXCEPTION WHEN raise_exception THEN
  IF SQLERRM <> 'UJANI audit events are append-only' THEN
   RAISE;
  END IF;
 END;
END
$append_only$;

-- The runtime principal may read only rows visible through forced tenant RLS
-- (needed for exact idempotent retry) and may insert. It must not mutate or truncate.
DO $verify_runtime_grants$
BEGIN
 IF NOT pg_catalog.has_table_privilege('ujani_runtime', 'ujani_control.audit_events', 'SELECT')
    OR NOT pg_catalog.has_table_privilege('ujani_runtime', 'ujani_control.audit_events', 'INSERT')
    OR pg_catalog.has_table_privilege('ujani_runtime', 'ujani_control.audit_events', 'UPDATE')
    OR pg_catalog.has_table_privilege('ujani_runtime', 'ujani_control.audit_events', 'DELETE')
    OR pg_catalog.has_table_privilege('ujani_runtime', 'ujani_control.audit_events', 'TRUNCATE')
    OR NOT pg_catalog.has_sequence_privilege(
      'ujani_runtime',
      pg_catalog.pg_get_serial_sequence('ujani_control.audit_events', 'sequence_id'),
      'USAGE'
    )
    OR pg_catalog.has_sequence_privilege(
      'ujani_runtime',
      pg_catalog.pg_get_serial_sequence('ujani_control.audit_events', 'sequence_id'),
      'SELECT'
    )
    OR pg_catalog.has_sequence_privilege(
      'ujani_runtime',
      pg_catalog.pg_get_serial_sequence('ujani_control.audit_events', 'sequence_id'),
      'UPDATE'
    ) THEN
  RAISE EXCEPTION 'runtime audit table/sequence grants are not least-privileged';
 END IF;
END
$verify_runtime_grants$;

-- Verify the chain link separately as the migration/test owner after runtime writes finish.
DO $verify_chain$
DECLARE
 v_first_digest bytea;
 v_second_previous bytea;
BEGIN
 SELECT event_digest INTO v_first_digest
 FROM ujani_control.audit_events
 WHERE tenant_id = 'operator-audit-test-a'
   AND event_id = '00000000-0000-4000-8000-000000000001';

 SELECT previous_digest INTO v_second_previous
 FROM ujani_control.audit_events
 WHERE tenant_id = 'operator-audit-test-a'
   AND event_id = '00000000-0000-4000-8000-000000000002';

 IF v_second_previous IS DISTINCT FROM v_first_digest THEN
  RAISE EXCEPTION 'operator audit append did not advance the tenant chain';
 END IF;
END
$verify_chain$;

ROLLBACK;
