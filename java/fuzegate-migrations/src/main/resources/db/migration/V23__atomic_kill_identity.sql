-- D-G3-03b (ADR-0024 narrow decision record, provisional ENV-LOCAL): atomic kill-id deduplication
-- and scope binding.
--
-- V13's kill functions look for an earlier event with the same kill id BEFORE they take the
-- kill-state lock, and the tenant and run functions only look at their own event kinds. So two
-- overlapping calls with the same id could both pass the check (a second engagement event was
-- appended), and an id could be used for a tenant kill and then for a run kill, or for two tenants
-- at once (merged scopes).
--
-- Fix: every kill id is bound to exactly one scope (tenant, TENANT|RUN, scope id) in
-- kill_identities, as the first statement of each kill function. The primary key serializes
-- concurrent binders of the same id: the second waits for the first transaction, then either finds
-- the same scope (and later its recorded engagement: ALREADY_RECORDED) or a different scope, which
-- is refused with SQLSTATE FGK01 and never merged. Kill ids engaged before this migration keep their
-- scope in containment_events, which the binding also checks. Existing rows are not rewritten.
-- The waits stay bounded by each kill function's lock_timeout. V13 is not edited: the two functions
-- are replaced here with their V13 bodies plus the binding call, keeping their owner and grants.

CREATE TABLE fuzegate.kill_identities (
  kill_id   fuzegate.identifier PRIMARY KEY,
  tenant_id fuzegate.identifier NOT NULL,
  scope     text NOT NULL CHECK (scope IN ('TENANT', 'RUN')),
  scope_id  fuzegate.identifier NOT NULL,
  bound_at  timestamptz NOT NULL DEFAULT clock_timestamp(),
  CHECK (scope <> 'TENANT' OR scope_id = tenant_id)
);
CREATE TRIGGER kill_identities_append_only BEFORE UPDATE OR DELETE ON fuzegate.kill_identities
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER kill_identities_no_truncate BEFORE TRUNCATE ON fuzegate.kill_identities
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Binds a kill id to one scope, or refuses (FGK01). Called only from the kill functions below.
CREATE FUNCTION fuzegate.bind_kill_identity(
  p_kill_id text, p_tenant text, p_scope text, p_scope_id text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  b fuzegate.kill_identities%ROWTYPE;
BEGIN
  INSERT INTO fuzegate.kill_identities (kill_id, tenant_id, scope, scope_id)
  VALUES (p_kill_id, p_tenant, p_scope, p_scope_id)
  ON CONFLICT (kill_id) DO NOTHING;
  SELECT * INTO b FROM fuzegate.kill_identities k WHERE k.kill_id = p_kill_id;
  IF (b.tenant_id, b.scope, b.scope_id) IS DISTINCT FROM (p_tenant, p_scope, p_scope_id) THEN
    RAISE EXCEPTION 'fuzegate: a kill id names one scope' USING ERRCODE = 'FGK01';
  END IF;
  IF EXISTS (SELECT 1 FROM fuzegate.containment_events c
              WHERE c.kill_id = p_kill_id
                AND c.kind IN ('KILL_ENGAGED', 'KILL_ALREADY_HALTED', 'RUN_KILLED',
                               'RUN_ALREADY_STOPPED')
                AND (c.tenant_id, c.scope, c.scope_id)
                    IS DISTINCT FROM (p_tenant, p_scope, p_scope_id)) THEN
    RAISE EXCEPTION 'fuzegate: a kill id names one scope' USING ERRCODE = 'FGK01';
  END IF;
END
$$;

CREATE OR REPLACE FUNCTION fuzegate.engage_tenant_kill(
  p_kill_id text, p_tenant text, p_actor text, p_reason text, p_latched_at timestamptz)
RETURNS TABLE (outcome text, kill_generation bigint, engaged_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET lock_timeout = '3s' SET statement_timeout = '10s' AS $$
#variable_conflict use_column
DECLARE
  k fuzegate.kill_switches%ROWTYPE;
  e fuzegate.containment_events%ROWTYPE;
  v_outcome text;
  v_generation bigint;
BEGIN
  PERFORM fuzegate.bind_kill_identity(p_kill_id, p_tenant, 'TENANT', p_tenant);
  SELECT * INTO e FROM fuzegate.containment_events c
   WHERE c.kill_id = p_kill_id AND c.kind IN ('KILL_ENGAGED', 'KILL_ALREADY_HALTED')
   ORDER BY c.seq LIMIT 1;
  IF FOUND THEN
    IF e.tenant_id <> p_tenant OR e.scope <> 'TENANT' THEN
      RAISE EXCEPTION 'fuzegate: a kill id names one scope' USING ERRCODE = 'check_violation';
    END IF;
    RETURN QUERY SELECT 'ALREADY_RECORDED'::text, e.kill_generation, e.recorded_at;
    RETURN;
  END IF;
  SELECT * INTO k FROM fuzegate.kill_switches s WHERE s.tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN
    INSERT INTO fuzegate.kill_switches (tenant_id, generation, state, reason_code)
    VALUES (p_tenant, 0, 'HALTED', p_reason);
    v_generation := 0;
    v_outcome := 'ENGAGED';
  ELSIF k.state = 'HALTED' THEN
    v_generation := k.generation;
    v_outcome := 'ALREADY_HALTED';
  ELSE
    UPDATE fuzegate.kill_switches s
       SET generation = s.generation + 1, state = 'HALTED', reason_code = p_reason
     WHERE s.tenant_id = p_tenant;
    v_generation := k.generation + 1;
    v_outcome := 'ENGAGED';
  END IF;
  PERFORM fuzegate.append_containment_event(p_tenant, p_kill_id,
    CASE v_outcome WHEN 'ENGAGED' THEN 'KILL_ENGAGED' ELSE 'KILL_ALREADY_HALTED' END,
    'TENANT', p_tenant, v_generation, p_actor, fuzegate.containment_actor_type(p_actor), p_reason,
    jsonb_build_object('latched_at', fuzegate.evidence_time(p_latched_at)));
  RETURN QUERY SELECT v_outcome, v_generation, clock_timestamp();
END
$$;

CREATE OR REPLACE FUNCTION fuzegate.engage_run_kill(
  p_kill_id text, p_tenant text, p_run text, p_actor text, p_reason text, p_latched_at timestamptz)
RETURNS TABLE (outcome text, kill_generation bigint, engaged_at timestamptz)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET lock_timeout = '3s' SET statement_timeout = '10s' AS $$
#variable_conflict use_column
DECLARE
  u fuzegate.runs%ROWTYPE;
  e fuzegate.containment_events%ROWTYPE;
  v_outcome text;
  v_tenant_generation bigint;
BEGIN
  PERFORM fuzegate.bind_kill_identity(p_kill_id, p_tenant, 'RUN', p_run);
  SELECT * INTO e FROM fuzegate.containment_events c
   WHERE c.kill_id = p_kill_id AND c.kind IN ('RUN_KILLED', 'RUN_ALREADY_STOPPED')
   ORDER BY c.seq LIMIT 1;
  IF FOUND THEN
    IF e.tenant_id <> p_tenant OR e.scope <> 'RUN' OR e.scope_id <> p_run THEN
      RAISE EXCEPTION 'fuzegate: a kill id names one scope' USING ERRCODE = 'check_violation';
    END IF;
    RETURN QUERY SELECT 'ALREADY_RECORDED'::text, e.kill_generation, e.recorded_at;
    RETURN;
  END IF;
  SELECT * INTO u FROM fuzegate.runs r WHERE r.run_id = p_run AND r.tenant_id = p_tenant
     FOR UPDATE;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'NO_SUCH_RUN'::text, NULL::bigint, clock_timestamp();
    RETURN;
  END IF;
  IF u.status = 'ACTIVE' THEN
    UPDATE fuzegate.runs r SET status = 'REVOKED', ended_at = now() WHERE r.run_id = p_run;
    v_outcome := 'ENGAGED';
  ELSE
    v_outcome := 'ALREADY_STOPPED';
  END IF;
  INSERT INTO fuzegate.run_kills (run_id, tenant_id, kill_id, reason_code, killed_at)
  VALUES (p_run, p_tenant, p_kill_id, p_reason, clock_timestamp())
  ON CONFLICT (run_id) DO NOTHING;
  SELECT s.generation INTO v_tenant_generation FROM fuzegate.kill_switches s
   WHERE s.tenant_id = p_tenant;
  PERFORM fuzegate.append_containment_event(p_tenant, p_kill_id,
    CASE v_outcome WHEN 'ENGAGED' THEN 'RUN_KILLED' ELSE 'RUN_ALREADY_STOPPED' END,
    'RUN', p_run, v_tenant_generation, p_actor, fuzegate.containment_actor_type(p_actor), p_reason,
    jsonb_build_object('latched_at', fuzegate.evidence_time(p_latched_at),
                       'workload_id', u.workload_id::text, 'run_status_before', u.status));
  RETURN QUERY SELECT v_outcome, v_tenant_generation, clock_timestamp();
END
$$;

REVOKE ALL ON fuzegate.kill_identities FROM PUBLIC;
REVOKE ALL ON FUNCTION fuzegate.bind_kill_identity(text, text, text, text) FROM PUBLIC;
