-- Migration 0022: bounded, idempotent operator overview audit append boundary.
--
-- The function is SECURITY INVOKER: the caller's forced tenant RLS policy and
-- the audit hash-chain trigger remain authoritative. A stable event UUID is
-- supplied by the trusted sink so an uncertain commit can be retried safely.

CREATE OR REPLACE FUNCTION ujani_control.append_operator_overview_audit_event(
 p_event_id uuid,
 p_tenant_id text,
 p_actor_ref text,
 p_actor_role text,
 p_outcome text,
 p_occurred_at_unix_ms bigint
)
RETURNS TABLE (
 sequence_id bigint,
 appended_event_id uuid,
 event_digest bytea
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ujani_control
AS $function$
DECLARE
 v_context_tenant text;
 v_now_unix_ms bigint;
 v_sequence_id bigint;
 v_event_id uuid;
 v_event_digest bytea;
 v_existing_tenant text;
 v_existing_actor text;
 v_existing_role text;
 v_existing_type text;
 v_existing_outcome text;
 v_existing_occurred_at timestamptz;
 v_requested_occurred_at timestamptz;
BEGIN
 v_context_tenant := current_setting('ujani.tenant_id', true);
 IF v_context_tenant IS NULL OR v_context_tenant = ''
    OR p_tenant_id IS DISTINCT FROM v_context_tenant THEN
  RAISE EXCEPTION 'operator audit tenant context mismatch'
   USING ERRCODE = '42501';
 END IF;

 IF p_event_id IS NULL THEN
  RAISE EXCEPTION 'operator audit event ID is required'
   USING ERRCODE = '22023';
 END IF;
 IF p_actor_ref IS NULL OR length(p_actor_ref) NOT BETWEEN 1 AND 128 THEN
  RAISE EXCEPTION 'operator audit actor reference is invalid'
   USING ERRCODE = '22023';
 END IF;
 IF p_actor_role IS NULL OR p_actor_role NOT IN ('viewer', 'operator', 'administrator') THEN
  RAISE EXCEPTION 'operator audit actor role is invalid'
   USING ERRCODE = '22023';
 END IF;
 IF p_outcome IS NULL OR p_outcome NOT IN ('read_succeeded', 'repository_denied', 'invalid_overview') THEN
  RAISE EXCEPTION 'operator audit outcome is invalid'
   USING ERRCODE = '22023';
 END IF;

 v_now_unix_ms := floor(extract(epoch FROM clock_timestamp()) * 1000)::bigint;
 -- The operator overview read is a live request, not a delayed event queue.
 -- Bound client clock skew in both directions so callers cannot backdate or
 -- future-date audit evidence outside the explicitly tolerated 30-second window.
 IF p_occurred_at_unix_ms IS NULL
    OR p_occurred_at_unix_ms <= 0
    OR p_occurred_at_unix_ms < v_now_unix_ms - 30000
    OR p_occurred_at_unix_ms > v_now_unix_ms + 30000 THEN
  RAISE EXCEPTION 'operator audit event timestamp is invalid'
   USING ERRCODE = '22023';
 END IF;
 v_requested_occurred_at := to_timestamp(p_occurred_at_unix_ms::double precision / 1000.0);

 INSERT INTO ujani_control.audit_events AS inserted (
  tenant_id,
  event_id,
  actor_ref,
  actor_role,
  event_type,
  outcome,
  object_ref,
  occurred_at
 )
 VALUES (
  p_tenant_id,
  p_event_id,
  p_actor_ref,
  p_actor_role,
  'operator.overview.read',
  p_outcome,
  NULL,
  v_requested_occurred_at
 )
 ON CONFLICT (event_id) DO NOTHING
 RETURNING inserted.sequence_id, inserted.event_id, inserted.event_digest
 INTO v_sequence_id, v_event_id, v_event_digest;

 IF FOUND THEN
  RETURN QUERY SELECT v_sequence_id, v_event_id, v_event_digest;
  RETURN;
 END IF;

 -- An uncertain client commit may retry the same event UUID. Return the
 -- original chain position only when every immutable event field matches.
 SELECT
  existing.sequence_id,
  existing.event_id,
  existing.event_digest,
  existing.tenant_id,
  existing.actor_ref,
  existing.actor_role,
  existing.event_type,
  existing.outcome,
  existing.occurred_at
 INTO
  v_sequence_id,
  v_event_id,
  v_event_digest,
  v_existing_tenant,
  v_existing_actor,
  v_existing_role,
  v_existing_type,
  v_existing_outcome,
  v_existing_occurred_at
 FROM ujani_control.audit_events AS existing
 WHERE existing.event_id = p_event_id;

 IF NOT FOUND
    OR v_existing_tenant IS DISTINCT FROM p_tenant_id
    OR v_existing_actor IS DISTINCT FROM p_actor_ref
    OR v_existing_role IS DISTINCT FROM p_actor_role
    OR v_existing_type IS DISTINCT FROM 'operator.overview.read'
    OR v_existing_outcome IS DISTINCT FROM p_outcome
    OR v_existing_occurred_at IS DISTINCT FROM v_requested_occurred_at THEN
  RAISE EXCEPTION 'operator audit event ID conflicts with existing evidence'
   USING ERRCODE = '23505';
 END IF;

 RETURN QUERY SELECT v_sequence_id, v_event_id, v_event_digest;
END;
$function$;

REVOKE ALL ON FUNCTION ujani_control.append_operator_overview_audit_event(uuid,text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ujani_control.append_operator_overview_audit_event(uuid,text,text,text,text,bigint) TO ujani_runtime;

-- The SECURITY INVOKER function needs only tenant-scoped reads for exact
-- idempotent retry and inserts for append. Do not inherit the broad grants
-- used by earlier disposable integration-test setup.
REVOKE ALL ON TABLE ujani_control.audit_events FROM PUBLIC;
REVOKE ALL ON TABLE ujani_control.audit_events FROM ujani_runtime;
GRANT SELECT, INSERT ON TABLE ujani_control.audit_events TO ujani_runtime;
DO $grant_audit_sequence$
DECLARE
 v_sequence regclass := pg_catalog.pg_get_serial_sequence(
  'ujani_control.audit_events',
  'sequence_id'
 )::regclass;
BEGIN
 IF v_sequence IS NULL THEN
  RAISE EXCEPTION 'operator audit sequence is missing';
 END IF;
 EXECUTE pg_catalog.format(
  'REVOKE ALL ON SEQUENCE %s FROM PUBLIC',
  v_sequence
 );
 EXECUTE pg_catalog.format(
  'REVOKE ALL ON SEQUENCE %s FROM ujani_runtime',
  v_sequence
 );
 EXECUTE pg_catalog.format(
  'GRANT USAGE ON SEQUENCE %s TO ujani_runtime',
  v_sequence
 );
END
$grant_audit_sequence$;

COMMENT ON FUNCTION ujani_control.append_operator_overview_audit_event(uuid,text,text,text,text,bigint) IS
 'Idempotently appends one bounded operator overview audit event under caller tenant RLS and the database-computed append-only tenant hash chain.';
