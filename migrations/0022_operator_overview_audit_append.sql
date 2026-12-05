-- Migration 0022: bounded operator overview audit append boundary.
--
-- The function is SECURITY INVOKER: the caller's forced tenant RLS policy and
-- the audit hash-chain trigger remain authoritative. It accepts only the
-- operator audit outcomes represented by OperatorAuditOutcome and never
-- accepts a caller-supplied event type, event digest or sequence number.

CREATE OR REPLACE FUNCTION ujani_control.append_operator_overview_audit_event(
 p_tenant_id text,
 p_actor_ref text,
 p_actor_role text,
 p_outcome text,
 p_occurred_at_unix_ms bigint
)
RETURNS TABLE (
 sequence_id bigint,
 event_id uuid,
 event_digest bytea
)
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, ujani_control
AS $function$
DECLARE
 v_context_tenant text;
 v_now_unix_ms bigint;
BEGIN
 v_context_tenant := current_setting('ujani.tenant_id', true);
 IF v_context_tenant IS NULL OR v_context_tenant = ''
    OR p_tenant_id IS DISTINCT FROM v_context_tenant THEN
  RAISE EXCEPTION 'operator audit tenant context mismatch'
   USING ERRCODE = '42501';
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
 IF p_occurred_at_unix_ms IS NULL
    OR p_occurred_at_unix_ms <= 0
    OR p_occurred_at_unix_ms > v_now_unix_ms + 30000 THEN
  RAISE EXCEPTION 'operator audit event timestamp is invalid'
   USING ERRCODE = '22023';
 END IF;

 RETURN QUERY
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
  gen_random_uuid(),
  p_actor_ref,
  p_actor_role,
  'operator.overview.read',
  p_outcome,
  NULL,
  to_timestamp(p_occurred_at_unix_ms::double precision / 1000.0)
 )
 RETURNING
  inserted.sequence_id,
  inserted.event_id,
  inserted.event_digest;
END;
$function$;

REVOKE ALL ON FUNCTION ujani_control.append_operator_overview_audit_event(text,text,text,text,bigint) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION ujani_control.append_operator_overview_audit_event(text,text,text,text,bigint) TO ujani_runtime;

COMMENT ON FUNCTION ujani_control.append_operator_overview_audit_event(text,text,text,text,bigint) IS
 'Appends one bounded operator overview audit event under caller tenant RLS and the database-computed append-only tenant hash chain.';
