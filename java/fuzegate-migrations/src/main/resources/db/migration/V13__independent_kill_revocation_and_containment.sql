-- FuzeGate V13 (Phase 11): the independent kill path, revocation and containment records. Runs as
-- fuzegate_migrator.
--
-- * Kill leases. A tenant's kill state is LIVE for dispatch only while the supervisor holds a
--   current lease on it: a lease names the kill generation it was renewed at and expires on its
--   own. The fence and the executor's pre-send check require one, so a supervisor that cannot
--   renew (it latched a kill it could not write, lost its database path, or stopped) makes every
--   dispatch fail closed once the lease runs out.
-- * Kill engagement is independent of the task evidence journal (Checkpoint C2 observation R2).
--   The kill switch no longer appends evidence in its own transaction. Every kill, run kill and
--   recovery is recorded in the containment journal instead: its own per-tenant hash chain whose
--   ordering point is a row that only the owner-run functions lock (not an advisory lock any role
--   could hold, observation R3). Containment events are mirrored into the tenant evidence stream
--   afterwards, when the journal accepts them.
-- * Run kill. A run is killed by revoking it (terminal): every path already requires an ACTIVE
--   run, and the fence now locks the run row, so a run kill and a fence are ordered like a tenant
--   kill and a fence. A killed run never resumes; more work needs a new run.
-- * Revocation after a kill (a separate transaction, retried until it succeeds): pending and
--   approved-but-unclaimed approvals of the scope are invalidated, their actions cancelled, and
--   every grant not yet behind a fenced dispatch is revoked. Holds of queued work are released by
--   the broker's ordinary sweeper and recovery; UNKNOWN holds and history are never touched.
-- * Recovery is a human operation: an operator with the recovery permission, at the current
--   generation, only after the kill's revocation completed. It moves the generation once more, so
--   nothing bound before the kill is ever current again.
-- * The supervisor writes kill state only through these functions (its direct INSERT and UPDATE
--   privileges on kill_switches are withdrawn), with short lock and statement timeouts.
--
-- Lock order, extended: tasks, kill switches, runs, approval requests, grants, actions, outbox.
-- The kill functions lock one kill-state row and then the containment head only.

------------------------------------------------------------------------------------------------
-- 1. Operators of the independent kill path (administrator-maintained registry)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.operators (
  issuer      text NOT NULL CHECK (issuer ~ '^https://[\x21-\x7e]{1,200}$'),
  subject     text NOT NULL CHECK (subject ~ '^[\x21-\x7e]{1,128}$'),
  tenant_id   fuzegate.identifier NOT NULL,
  operator_id fuzegate.identifier NOT NULL,
  may_kill    boolean NOT NULL,
  may_recover boolean NOT NULL,
  status      text NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer, subject, tenant_id),
  CHECK (may_kill OR may_recover)
);
CREATE TRIGGER operators_no_delete BEFORE DELETE ON fuzegate.operators
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 2. Kill leases
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.kill_leases (
  tenant_id  fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.kill_switches (tenant_id),
  generation bigint NOT NULL CHECK (generation >= 0),
  holder     fuzegate.identifier NOT NULL,
  renewed_at timestamptz NOT NULL,
  expires_at timestamptz NOT NULL,
  CHECK (expires_at > renewed_at AND expires_at <= renewed_at + interval '10 minutes')
);
CREATE TRIGGER kill_leases_no_delete BEFORE DELETE ON fuzegate.kill_leases
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

-- Whether the tenant's kill state permits dispatch at this generation right now: LIVE at exactly
-- that generation, with a lease renewed at that generation that has not expired.
CREATE FUNCTION fuzegate.kill_lease_current(p_tenant text, p_generation bigint) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM fuzegate.kill_switches k
                   JOIN fuzegate.kill_leases l ON l.tenant_id = k.tenant_id
                  WHERE k.tenant_id = p_tenant AND k.state = 'LIVE'
                    AND k.generation = p_generation AND l.generation = k.generation
                    AND l.expires_at > clock_timestamp())
$$;

-- Renews the lease of every LIVE tenant except the ones the supervisor has latched, at each
-- tenant's current generation. A lease is never renewed for a HALTED tenant.
CREATE FUNCTION fuzegate.renew_kill_leases(p_holder text, p_ttl_seconds integer,
                                           p_excluded text[])
RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET lock_timeout = '2s' SET statement_timeout = '5s' AS $$
DECLARE
  v_count integer;
  v_now timestamptz := clock_timestamp();
BEGIN
  IF p_ttl_seconds NOT BETWEEN 5 AND 600
     OR p_holder !~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$' THEN
    RAISE EXCEPTION 'fuzegate: a kill lease needs a holder and a lifetime of 5 to 600 seconds'
      USING ERRCODE = 'check_violation';
  END IF;
  INSERT INTO fuzegate.kill_leases (tenant_id, generation, holder, renewed_at, expires_at)
  SELECT k.tenant_id, k.generation, p_holder, v_now,
         v_now + make_interval(secs => p_ttl_seconds)
    FROM fuzegate.kill_switches k
   WHERE k.state = 'LIVE' AND NOT (k.tenant_id = ANY (COALESCE(p_excluded, ARRAY[]::text[])))
  ON CONFLICT (tenant_id) DO UPDATE
     SET generation = EXCLUDED.generation, holder = EXCLUDED.holder,
         renewed_at = EXCLUDED.renewed_at, expires_at = EXCLUDED.expires_at;
  GET DIAGNOSTICS v_count = ROW_COUNT;
  RETURN v_count;
END
$$;

------------------------------------------------------------------------------------------------
-- 3. Run kills (terminal) and the containment journal
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.run_kills (
  run_id      fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.runs (run_id),
  tenant_id   fuzegate.identifier NOT NULL,
  kill_id     fuzegate.identifier NOT NULL UNIQUE,
  reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  killed_at   timestamptz NOT NULL
);
CREATE TRIGGER run_kills_append_only BEFORE UPDATE OR DELETE ON fuzegate.run_kills
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER run_kills_no_truncate BEFORE TRUNCATE ON fuzegate.run_kills
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

CREATE TABLE fuzegate.containment_heads (
  tenant_id fuzegate.identifier PRIMARY KEY,
  head_seq  bigint NOT NULL CHECK (head_seq >= 0),
  head_hash fuzegate.digest NOT NULL
);
CREATE TRIGGER containment_heads_no_delete BEFORE DELETE ON fuzegate.containment_heads
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.containment_events (
  tenant_id            fuzegate.identifier NOT NULL,
  seq                  bigint NOT NULL CHECK (seq >= 1),
  event_id             fuzegate.identifier NOT NULL UNIQUE,
  kill_id              fuzegate.identifier,
  kind                 text NOT NULL CHECK (kind IN (
                         'KILL_ENGAGED', 'KILL_ALREADY_HALTED', 'RUN_KILLED', 'RUN_ALREADY_STOPPED',
                         'AUTHORITY_REVOKED', 'ACTUATOR_RESULT', 'JOB_CANCELLATION',
                         'CREDENTIAL_ROTATION', 'QUIESCENCE_REPORT', 'KILL_RECOVERED',
                         'TASK_STOP_REPORT')),
  scope                text NOT NULL CHECK (scope IN ('TENANT', 'RUN', 'TASK')),
  scope_id             fuzegate.identifier NOT NULL,
  kill_generation      bigint,
  actor                text NOT NULL CHECK (actor ~ '^[\x21-\x7e]{1,128}$'),
  actor_type           text NOT NULL CHECK (actor_type IN ('OPERATOR', 'SUPERVISOR', 'TASK_POLICY')),
  reason_code          text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  detail               jsonb NOT NULL CHECK (jsonb_typeof(detail) = 'object'
                                             AND octet_length(detail::text) <= 32768),
  prev_hash            fuzegate.digest NOT NULL,
  record_hash          fuzegate.digest NOT NULL,
  body                 bytea NOT NULL,
  recorded_at          timestamptz NOT NULL,
  evidence_mirrored_at timestamptz,
  PRIMARY KEY (tenant_id, seq),
  CHECK (record_hash = fuzegate.record_digest('fuzegate:containment:v1', body))
);
CREATE INDEX containment_events_kill ON fuzegate.containment_events (kill_id, kind);
CREATE INDEX containment_events_unmirrored ON fuzegate.containment_events (recorded_at)
  WHERE evidence_mirrored_at IS NULL;

-- Append-only, except that the mirror marks an event once as copied into the evidence journal.
CREATE FUNCTION fuzegate.check_containment_event_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.evidence_mirrored_at IS NOT NULL OR NEW.evidence_mirrored_at IS NULL
     OR (NEW.tenant_id, NEW.seq, NEW.event_id, NEW.kill_id, NEW.kind, NEW.scope, NEW.scope_id,
         NEW.kill_generation, NEW.actor, NEW.actor_type, NEW.reason_code, NEW.detail,
         NEW.prev_hash, NEW.record_hash, NEW.body, NEW.recorded_at)
        IS DISTINCT FROM
        (OLD.tenant_id, OLD.seq, OLD.event_id, OLD.kill_id, OLD.kind, OLD.scope, OLD.scope_id,
         OLD.kill_generation, OLD.actor, OLD.actor_type, OLD.reason_code, OLD.detail,
         OLD.prev_hash, OLD.record_hash, OLD.body, OLD.recorded_at) THEN
    RAISE EXCEPTION 'fuzegate: containment events are append-only (mirrored once)'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER containment_events_guarded_update BEFORE UPDATE ON fuzegate.containment_events
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_containment_event_update();
CREATE TRIGGER containment_events_no_delete BEFORE DELETE ON fuzegate.containment_events
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER containment_events_no_truncate BEFORE TRUNCATE ON fuzegate.containment_events
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Appends one event at the tenant's containment head (internal: called by the functions below).
-- The head row is the ordering point; only owner-run functions can lock it.
CREATE FUNCTION fuzegate.append_containment_event(
  p_tenant text, p_kill_id text, p_kind text, p_scope text, p_scope_id text, p_generation bigint,
  p_actor text, p_actor_type text, p_reason text, p_detail jsonb)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  h fuzegate.containment_heads%ROWTYPE;
  at timestamptz := date_trunc('milliseconds', clock_timestamp());
  v_event text := 'cev-' || gen_random_uuid()::text;
  doc jsonb;
  v_body bytea;
  v_hash text;
BEGIN
  INSERT INTO fuzegate.containment_heads (tenant_id, head_seq, head_hash)
  VALUES (p_tenant, 0, 'sha256:' || repeat('0', 64))
  ON CONFLICT DO NOTHING;
  SELECT * INTO h FROM fuzegate.containment_heads WHERE tenant_id = p_tenant FOR UPDATE;
  doc := jsonb_build_object(
    'schema_version', 'fuzegate.containment-event.v1',
    'tenant_id', p_tenant, 'seq', h.head_seq + 1, 'prev_hash', h.head_hash,
    'event_id', v_event, 'kill_id', p_kill_id, 'kind', p_kind, 'containment_scope', p_scope,
    'scope_id', p_scope_id, 'kill_generation', p_generation, 'actor', p_actor,
    'actor_type', p_actor_type, 'reason_code', p_reason,
    'db_role', session_user::text, 'recorded_at', fuzegate.evidence_time(at),
    -- The canonical body is flat: the (nested) detail is bound by the digest of its jsonb text,
    -- which PostgreSQL renders deterministically.
    'detail_digest', fuzegate.record_digest('fuzegate:containment-detail:v1',
                       convert_to(COALESCE(p_detail, '{}'::jsonb)::text, 'UTF8')));
  v_body := fuzegate.evidence_canonical(jsonb_strip_nulls(doc));
  v_hash := fuzegate.record_digest('fuzegate:containment:v1', v_body);
  INSERT INTO fuzegate.containment_events (tenant_id, seq, event_id, kill_id, kind, scope,
      scope_id, kill_generation, actor, actor_type, reason_code, detail, prev_hash, record_hash,
      body, recorded_at)
  VALUES (p_tenant, h.head_seq + 1, v_event, p_kill_id, p_kind, p_scope, p_scope_id, p_generation,
          p_actor, p_actor_type, p_reason, COALESCE(p_detail, '{}'::jsonb), h.head_hash, v_hash,
          v_body, at);
  UPDATE fuzegate.containment_heads SET head_seq = h.head_seq + 1, head_hash = v_hash
   WHERE tenant_id = p_tenant;
  RETURN v_event;
END
$$;

-- An engagement's actor is a registered operator, or the task-stop policy acting for a task.
CREATE FUNCTION fuzegate.containment_actor_type(p_actor text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN p_actor LIKE 'task-policy:%' THEN 'TASK_POLICY' ELSE 'OPERATOR' END
$$;

------------------------------------------------------------------------------------------------
-- 4. The C2-R2 fix: the kill switch appends no evidence in its own transaction
------------------------------------------------------------------------------------------------
DROP TRIGGER evidence_kill_switches ON fuzegate.kill_switches;

-- Copies unmirrored containment events into the tenant evidence stream (KILL_STATE for kill-state
-- changes, CONTAINMENT_EVENT otherwise), oldest first. It is the only link between the two
-- journals and runs in its own transaction: while the evidence journal refuses or stalls, it
-- fails or waits, and the kill path is unaffected.
CREATE FUNCTION fuzegate.mirror_containment_evidence(p_limit integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  e fuzegate.containment_events%ROWTYPE;
  v_count integer := 0;
BEGIN
  FOR e IN SELECT * FROM fuzegate.containment_events
            WHERE evidence_mirrored_at IS NULL
            ORDER BY tenant_id, seq
            LIMIT least(greatest(p_limit, 1), 256)
            FOR UPDATE SKIP LOCKED LOOP
    PERFORM fuzegate.append_evidence(e.tenant_id, 'TENANT', e.tenant_id,
      CASE WHEN e.kind IN ('KILL_ENGAGED', 'KILL_RECOVERED', 'RUN_KILLED') THEN 'KILL_STATE'
           ELSE 'CONTAINMENT_EVENT' END,
      jsonb_build_object(
        'kill_generation', e.kill_generation,
        'kill_state', CASE e.kind WHEN 'KILL_ENGAGED' THEN 'HALTED'
                                  WHEN 'KILL_RECOVERED' THEN 'LIVE'
                                  WHEN 'RUN_KILLED' THEN 'RUN_HALTED' ELSE NULL END,
        'containment_kind', e.kind, 'containment_scope', e.scope,
        'containment_scope_id', e.scope_id::text, 'containment_seq', e.seq,
        'containment_hash', e.record_hash::text, 'kill_id', e.kill_id::text,
        'actor_type', 'SUPERVISOR', 'reason_code', e.reason_code));
    UPDATE fuzegate.containment_events SET evidence_mirrored_at = clock_timestamp()
     WHERE tenant_id = e.tenant_id AND seq = e.seq;
    v_count := v_count + 1;
  END LOOP;
  RETURN v_count;
END
$$;

------------------------------------------------------------------------------------------------
-- 5. Engaging a kill: the linearization point
------------------------------------------------------------------------------------------------
-- Tenant kill: the kill-switch row moves to HALTED at the next generation. Its row lock orders it
-- against every fence (which holds the row FOR SHARE): a fence that has not locked it yet sees
-- HALTED; one that holds it commits first and is in flight (reported, never recalled). Replaying
-- the same kill id returns the recorded result.
CREATE FUNCTION fuzegate.engage_tenant_kill(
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

-- Run kill: the run is revoked (terminal). The fence locks the run row FOR SHARE, so the order is
-- the same as for a tenant kill.
CREATE FUNCTION fuzegate.engage_run_kill(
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

------------------------------------------------------------------------------------------------
-- 6. Revocation of outstanding unexecuted authority after a kill
------------------------------------------------------------------------------------------------
-- Every approval of the kill's scope that is not behind a fenced dispatch is invalidated (pending,
-- approved and unclaimed, or claimed by a committed but never fenced intent), and actions still
-- awaiting approval are cancelled. Unclaimed grants are revoked. A claimed grant cannot be revoked
-- (consumption is final, V9), so a claimed-but-unfenced grant is voided through its invalidated
-- approval, which the fence refuses (GRANT_NOT_CURRENT). Queued holds are released by the broker's
-- sweeper and recovery, which already refuse a halted tenant or an ended run; an UNKNOWN hold is
-- never released here. Pilot delegation placeholders do not exist (delegation is refused), which
-- the result states. The result is recorded as AUTHORITY_REVOKED, which recovery requires.
CREATE FUNCTION fuzegate.revoke_contained_authority(p_kill_id text, p_actor text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET lock_timeout = '5s' SET statement_timeout = '30s' AS $$
DECLARE
  e fuzegate.containment_events%ROWTYPE;
  q record;
  v_invalidated integer := 0;
  v_cancelled integer := 0;
  v_revoked integer := 0;
  v_voided integer := 0;
  v_result jsonb;
BEGIN
  SELECT * INTO e FROM fuzegate.containment_events c
   WHERE c.kill_id = p_kill_id AND c.kind IN ('KILL_ENGAGED', 'KILL_ALREADY_HALTED',
                                             'RUN_KILLED', 'RUN_ALREADY_STOPPED')
   ORDER BY c.seq LIMIT 1;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'fuzegate: no such kill' USING ERRCODE = 'no_data_found';
  END IF;
  SELECT c.detail INTO v_result FROM fuzegate.containment_events c
   WHERE c.kill_id = p_kill_id AND c.kind = 'AUTHORITY_REVOKED' ORDER BY c.seq LIMIT 1;
  IF FOUND THEN
    RETURN v_result || jsonb_build_object('replayed', true);
  END IF;
  FOR q IN SELECT r.approval_id, r.action_id, r.status FROM fuzegate.approval_requests r
            WHERE r.tenant_id = e.tenant_id
              AND (e.scope = 'TENANT' OR r.run_id = e.scope_id)
              AND (r.status = 'PENDING'
                   OR (r.status = 'APPROVED' AND NOT EXISTS (
                         SELECT 1 FROM fuzegate.approval_grants g
                           JOIN fuzegate.executor_dispatches d
                             ON d.intent_id = g.consumed_by_attempt_id
                          WHERE g.approval_id = r.approval_id)))
            ORDER BY r.approval_id
            FOR UPDATE OF r LOOP
    UPDATE fuzegate.approval_requests SET status = 'INVALIDATED', status_reason = 'KILLED'
     WHERE approval_id = q.approval_id;
    v_invalidated := v_invalidated + 1;
    UPDATE fuzegate.actions SET state = 'CANCELLED', state_version = state_version + 1,
                                updated_at = now()
     WHERE action_id = q.action_id AND state = 'AWAITING_APPROVAL';
    IF FOUND THEN
      INSERT INTO fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,
                                                 reason_code, occurred_at)
      VALUES (q.action_id,
              COALESCE((SELECT max(h.seq) FROM fuzegate.action_state_history h
                         WHERE h.action_id = q.action_id), 0) + 1,
              'AWAITING_APPROVAL', 'CANCELLED', 'SUPERVISOR', 'KILLED', now());
      v_cancelled := v_cancelled + 1;
    END IF;
  END LOOP;
  UPDATE fuzegate.approval_grants g SET revoked_at = now(), revocation_reason = 'KILLED'
   WHERE g.tenant_id = e.tenant_id AND g.revoked_at IS NULL AND g.consumed_by_attempt_id IS NULL
     AND (e.scope = 'TENANT' OR EXISTS (SELECT 1 FROM fuzegate.approval_requests r
                                         WHERE r.approval_id = g.approval_id
                                           AND r.run_id = e.scope_id));
  GET DIAGNOSTICS v_revoked = ROW_COUNT;
  SELECT count(*) INTO v_voided FROM fuzegate.approval_grants g
    JOIN fuzegate.approval_requests r ON r.approval_id = g.approval_id
   WHERE g.tenant_id = e.tenant_id AND g.consumed_by_attempt_id IS NOT NULL
     AND r.status = 'INVALIDATED' AND r.status_reason = 'KILLED'
     AND (e.scope = 'TENANT' OR r.run_id = e.scope_id)
     AND NOT EXISTS (SELECT 1 FROM fuzegate.executor_dispatches d
                      WHERE d.intent_id = g.consumed_by_attempt_id);
  v_result := jsonb_build_object(
    'approvals_invalidated', v_invalidated,
    'actions_cancelled_awaiting_approval', v_cancelled,
    'grants_revoked', v_revoked,
    'claimed_unfenced_grants_voided', v_voided,
    'delegation_placeholders', 'NONE_SUPPORTED',
    'replayed', false);
  PERFORM fuzegate.append_containment_event(e.tenant_id, p_kill_id, 'AUTHORITY_REVOKED',
    e.scope, e.scope_id, e.kill_generation, p_actor, 'SUPERVISOR', 'KILL_REVOCATION', v_result);
  RETURN v_result;
END
$$;

------------------------------------------------------------------------------------------------
-- 7. Recording containment results and reports
------------------------------------------------------------------------------------------------
-- The supervisor records what its actuators, cancellations, rotations and verifications found.
-- Only result kinds; a kill-state change is never recorded this way.
CREATE FUNCTION fuzegate.record_containment_event(
  p_tenant text, p_kill_id text, p_kind text, p_scope text, p_scope_id text, p_actor text,
  p_actor_type text, p_reason text, p_detail jsonb)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET lock_timeout = '3s' SET statement_timeout = '10s' AS $$
DECLARE
  v_generation bigint;
BEGIN
  IF p_kind NOT IN ('ACTUATOR_RESULT', 'JOB_CANCELLATION', 'CREDENTIAL_ROTATION',
                    'QUIESCENCE_REPORT', 'TASK_STOP_REPORT')
     OR p_actor_type NOT IN ('SUPERVISOR', 'TASK_POLICY') THEN
    RAISE EXCEPTION 'fuzegate: only containment results are recorded this way'
      USING ERRCODE = 'check_violation';
  END IF;
  IF p_kill_id IS NOT NULL AND NOT EXISTS (
       SELECT 1 FROM fuzegate.containment_events c
        WHERE c.kill_id = p_kill_id AND c.tenant_id = p_tenant
          AND c.kind IN ('KILL_ENGAGED', 'KILL_ALREADY_HALTED', 'RUN_KILLED',
                         'RUN_ALREADY_STOPPED')) THEN
    RAISE EXCEPTION 'fuzegate: no such kill for this tenant' USING ERRCODE = 'no_data_found';
  END IF;
  SELECT s.generation INTO v_generation FROM fuzegate.kill_switches s WHERE s.tenant_id = p_tenant;
  RETURN fuzegate.append_containment_event(p_tenant, p_kill_id, p_kind, p_scope, p_scope_id,
    v_generation, p_actor, p_actor_type, p_reason, p_detail);
END
$$;

-- Per-action facts for a quiescence and blast-radius report: every action of the scope that is
-- not settled before the cut, with its state at the cut (from gap-free history), its state now,
-- its fence and outcome, its provider job, hold and grant. Classification is done by the caller.
CREATE FUNCTION fuzegate.containment_facts(p_tenant text, p_run text, p_task text,
                                           p_cut timestamptz)
RETURNS TABLE (action_id text, task_id text, run_id text, operation text, executor_id text,
               state_now text, state_at_cut text, fenced_at timestamptz, outcome text,
               outcome_source text, recorded_at timestamptz, job_status text,
               job_cancellable boolean, reservation_state text, grant_revoked boolean,
               outbox_status text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT a.action_id::text, a.task_id::text, r.run_id::text, a.operation,
         COALESCE(d.executor_id::text, o.executor_id::text),
         a.state,
         COALESCE((SELECT h.to_state FROM fuzegate.action_state_history h
                    WHERE h.action_id = a.action_id AND h.occurred_at <= p_cut
                    ORDER BY h.seq DESC LIMIT 1), 'PROPOSED'),
         d.fenced_at, d.outcome, rc.source, d.recorded_at, j.status, j.cancellable, r.state,
         (SELECT bool_or(g.revoked_at IS NOT NULL) FROM fuzegate.approval_grants g
           WHERE g.action_id = a.action_id),
         o.status
    FROM fuzegate.actions a
    LEFT JOIN fuzegate.reservations r ON r.action_id = a.action_id
    LEFT JOIN fuzegate.executor_dispatches d ON d.action_id = a.action_id
    LEFT JOIN fuzegate.outcome_receipts rc ON rc.receipt_id = d.receipt_id
    LEFT JOIN fuzegate.provider_jobs j ON j.action_id = a.action_id
    LEFT JOIN fuzegate.dispatch_outbox o ON o.action_id = a.action_id
   WHERE a.tenant_id = p_tenant
     AND (p_task IS NULL OR a.task_id = p_task)
     AND (p_run IS NULL OR r.run_id = p_run
          OR EXISTS (SELECT 1 FROM fuzegate.approval_requests q
                      WHERE q.action_id = a.action_id AND q.run_id = p_run))
     AND a.state NOT IN ('PROPOSED', 'VALIDATED')
     AND NOT (a.state IN ('SUCCEEDED', 'FAILED_NO_EFFECT', 'RECONCILED', 'CANCELLED', 'DENIED')
              AND a.updated_at <= p_cut
              AND NOT EXISTS (SELECT 1 FROM fuzegate.reservations x
                               WHERE x.action_id = a.action_id AND x.state = 'HELD_UNKNOWN'))
   ORDER BY a.action_id
   LIMIT 10000
$$;

-- Task stop state for the supervisor's reports (it has no direct access to task state): one task,
-- or the stopped tasks whose stop has not been reported at their current generation.
CREATE FUNCTION fuzegate.task_stop_state(p_tenant text, p_task text)
RETURNS TABLE (tenant_id text, task_id text, lifecycle_state text, lifecycle_generation bigint,
               changed_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT t.tenant_id::text, t.task_id::text, t.lifecycle_state, t.lifecycle_generation,
         t.updated_at
    FROM fuzegate.tasks t WHERE t.tenant_id = p_tenant AND t.task_id = p_task
$$;

CREATE FUNCTION fuzegate.unreported_task_stops(p_limit integer)
RETURNS TABLE (tenant_id text, task_id text, lifecycle_state text, lifecycle_generation bigint,
               changed_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT t.tenant_id::text, t.task_id::text, t.lifecycle_state, t.lifecycle_generation,
         t.updated_at
    FROM fuzegate.tasks t
   WHERE t.lifecycle_state IN ('PAUSED', 'COMPLETED', 'EXPIRED', 'REVOKED')
     AND NOT EXISTS (SELECT 1 FROM fuzegate.containment_events e
                      WHERE e.kind = 'TASK_STOP_REPORT' AND e.scope = 'TASK'
                        AND e.scope_id = t.task_id AND e.tenant_id = t.tenant_id
                        AND (e.detail ->> 'lifecycle_generation')::bigint
                            = t.lifecycle_generation)
   ORDER BY t.updated_at
   LIMIT least(greatest(p_limit, 1), 64)
$$;

-- The runs a task was ever assigned to (the task-stop policy contains them).
CREATE FUNCTION fuzegate.task_bound_runs(p_tenant text, p_task text)
RETURNS TABLE (run_id text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT DISTINCT b.run_id::text FROM fuzegate.task_bindings b
   WHERE b.tenant_id = p_tenant AND b.task_id = p_task ORDER BY 1
$$;

------------------------------------------------------------------------------------------------
-- 8. Human recovery
------------------------------------------------------------------------------------------------
-- Only an active operator with the recovery permission for this tenant, at the generation the
-- operator reviewed, and only after the kill's revocation was recorded. The generation moves once
-- more, so nothing bound before the kill is ever current again. Workloads stay stopped: resuming
-- work needs new runs from trusted infrastructure.
CREATE FUNCTION fuzegate.recover_tenant_kill(
  p_recovery_id text, p_tenant text, p_expected_generation bigint, p_issuer text,
  p_subject text, p_reason text)
RETURNS TABLE (outcome text, kill_generation bigint)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp
SET lock_timeout = '3s' SET statement_timeout = '10s' AS $$
#variable_conflict use_column
DECLARE
  k fuzegate.kill_switches%ROWTYPE;
  e fuzegate.containment_events%ROWTYPE;
  v_operator text;
BEGIN
  SELECT o.operator_id INTO v_operator FROM fuzegate.operators o
   WHERE o.issuer = p_issuer AND o.subject = p_subject AND o.tenant_id = p_tenant
     AND o.status = 'ACTIVE' AND o.may_recover;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'NOT_AUTHORIZED'::text, NULL::bigint;
    RETURN;
  END IF;
  SELECT * INTO k FROM fuzegate.kill_switches s WHERE s.tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND OR k.state <> 'HALTED' THEN
    RETURN QUERY SELECT 'NOT_HALTED'::text, k.generation;
    RETURN;
  END IF;
  IF k.generation <> p_expected_generation THEN
    RETURN QUERY SELECT 'GENERATION_MOVED'::text, k.generation;
    RETURN;
  END IF;
  SELECT * INTO e FROM fuzegate.containment_events c
   WHERE c.tenant_id = p_tenant AND c.scope = 'TENANT' AND c.kind = 'KILL_ENGAGED'
     AND c.kill_generation = k.generation
   ORDER BY c.seq DESC LIMIT 1;
  IF NOT FOUND OR NOT EXISTS (SELECT 1 FROM fuzegate.containment_events c
                               WHERE c.kill_id = e.kill_id AND c.kind = 'AUTHORITY_REVOKED') THEN
    RETURN QUERY SELECT 'REVOCATION_INCOMPLETE'::text, k.generation;
    RETURN;
  END IF;
  UPDATE fuzegate.kill_switches s
     SET generation = s.generation + 1, state = 'LIVE', reason_code = p_reason
   WHERE s.tenant_id = p_tenant;
  PERFORM fuzegate.append_containment_event(p_tenant, e.kill_id, 'KILL_RECOVERED', 'TENANT',
    p_tenant, k.generation + 1, v_operator, 'OPERATOR', p_reason,
    jsonb_build_object('recovery_id', p_recovery_id, 'recovered_from_generation', k.generation));
  RETURN QUERY SELECT 'RECOVERED'::text, k.generation + 1;
END
$$;

------------------------------------------------------------------------------------------------
-- 9. The dispatch fence, now also requiring a current kill lease and locking the run
------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fuzegate.fence_executor_dispatch(
  p_intent_id text, p_executor_id text, p_envelope_digest text, p_kill_generation bigint,
  p_policy_revision bigint, p_policy_digest text, p_claim_owner text, p_claim_token bigint)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i fuzegate.execution_intents%ROWTYPE;
  a fuzegate.actions%ROWTYPE;
  k fuzegate.kill_switches%ROWTYPE;
  r fuzegate.reservations%ROWTYPE;
  g fuzegate.approval_grants%ROWTYPE;
  o fuzegate.dispatch_outbox%ROWTYPE;
  v_state text;
  v_environment text;
  v_revision bigint;
  v_bundle text;
  v_status text;
BEGIN
  SELECT * INTO i FROM fuzegate.execution_intents WHERE intent_id = p_intent_id;
  IF NOT FOUND THEN
    RETURN 'PREREQUISITE_MISSING';
  END IF;
  IF i.envelope_digest <> p_envelope_digest THEN
    RETURN 'ENVELOPE_MISMATCH';
  END IF;
  IF NOT fuzegate.task_is_current(i.tenant_id, i.task_id, i.contract_version,
                                  i.lifecycle_generation) THEN
    SELECT lifecycle_state INTO v_state FROM fuzegate.tasks
     WHERE task_id = i.task_id AND tenant_id = i.tenant_id;
    RETURN CASE WHEN v_state IS DISTINCT FROM 'ACTIVE' THEN 'TASK_NOT_ACTIVE' ELSE 'TASK_STALE' END;
  END IF;
  SELECT * INTO k FROM fuzegate.kill_switches WHERE tenant_id = i.tenant_id FOR SHARE;
  IF NOT FOUND THEN
    RETURN 'KILL_STATE_UNAVAILABLE';
  END IF;
  IF k.state <> 'LIVE' THEN
    RETURN 'KILLED';
  END IF;
  IF k.generation <> p_kill_generation THEN
    RETURN 'KILL_GENERATION_STALE';
  END IF;
  -- Phase 11: the supervisor's lease on this generation must still be running.
  IF NOT EXISTS (SELECT 1 FROM fuzegate.kill_leases l
                  WHERE l.tenant_id = i.tenant_id AND l.generation = k.generation
                    AND l.expires_at > clock_timestamp()) THEN
    RETURN 'KILL_LEASE_EXPIRED';
  END IF;
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = i.reservation_id;
  IF NOT FOUND OR r.action_id <> i.action_id OR r.tenant_id <> i.tenant_id
     OR r.state <> 'HELD' OR r.expires_at <= now() THEN
    RETURN 'RESERVATION_NOT_HELD';
  END IF;
  -- Phase 11: the run row is locked, so a run kill and this fence are ordered.
  PERFORM 1 FROM fuzegate.runs u WHERE u.run_id = r.run_id FOR SHARE;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.runs u
                  WHERE u.run_id = r.run_id AND u.tenant_id = r.tenant_id
                    AND u.workload_id = r.workload_id AND u.initiating_principal = r.principal_id
                    AND u.status = 'ACTIVE' AND u.expires_at > now()) THEN
    RETURN 'RUN_NOT_ACTIVE';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.workloads w
                  WHERE w.workload_id = r.workload_id AND w.tenant_id = r.tenant_id
                    AND w.status = 'ACTIVE') THEN
    RETURN 'WORKLOAD_REVOKED';
  END IF;
  SELECT environment INTO v_environment FROM fuzegate.task_contract_versions
   WHERE task_id = i.task_id AND contract_version = i.contract_version;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.task_bindings b
                  WHERE b.task_id = i.task_id AND b.tenant_id = i.tenant_id
                    AND b.workload_id = r.workload_id AND b.run_id = r.run_id
                    AND b.initiating_principal = r.principal_id
                    AND b.environment = v_environment AND b.revoked_at IS NULL
                    AND (b.expires_at IS NULL OR b.expires_at > now())) THEN
    RETURN 'ASSIGNMENT_REVOKED';
  END IF;
  SELECT revision, bundle_digest INTO v_revision, v_bundle FROM fuzegate.policy_activations
   WHERE tenant_id = i.tenant_id AND environment = v_environment
   ORDER BY revision DESC LIMIT 1;
  IF NOT FOUND THEN
    RETURN 'POLICY_UNAVAILABLE';
  END IF;
  IF v_revision <> p_policy_revision OR v_bundle <> p_policy_digest THEN
    RETURN 'POLICY_STALE';
  END IF;
  IF i.grant_id IS NOT NULL THEN
    SELECT * INTO g FROM fuzegate.approval_grants WHERE grant_id = i.grant_id;
    SELECT q.status INTO v_status FROM fuzegate.approval_requests q
     WHERE q.approval_id = g.approval_id FOR SHARE;
    SELECT * INTO g FROM fuzegate.approval_grants WHERE grant_id = i.grant_id FOR SHARE;
    IF v_status IS DISTINCT FROM 'APPROVED' OR g.revoked_at IS NOT NULL
       OR g.consumed_by_attempt_id IS DISTINCT FROM i.intent_id
       OR g.executor_id <> p_executor_id OR g.action_id <> i.action_id
       OR NOT EXISTS (SELECT 1 FROM fuzegate.execution_attempts e
                       WHERE e.attempt_id = i.intent_id AND e.grant_id = g.grant_id
                         AND e.executor_id = p_executor_id
                         AND e.attempt_number = i.attempt_number) THEN
      RETURN 'GRANT_NOT_CURRENT';
    END IF;
  END IF;
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = i.action_id FOR UPDATE;
  IF a.tenant_id <> i.tenant_id
     OR (a.task_id, a.contract_version, a.contract_digest, a.lifecycle_generation)
        IS DISTINCT FROM
        (i.task_id, i.contract_version, i.contract_digest, i.lifecycle_generation) THEN
    RETURN 'ENVELOPE_MISMATCH';
  END IF;
  IF a.state <> 'INTENT_COMMITTED'
     OR EXISTS (SELECT 1 FROM fuzegate.executor_dispatches d WHERE d.action_id = a.action_id) THEN
    RETURN 'ALREADY_DISPATCHED';
  END IF;
  SELECT * INTO o FROM fuzegate.dispatch_outbox WHERE intent_id = i.intent_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'PREREQUISITE_MISSING';
  END IF;
  IF o.executor_id <> p_executor_id THEN
    RETURN 'WRONG_EXECUTOR';
  END IF;
  IF o.status <> 'CLAIMED' OR o.claim_owner IS DISTINCT FROM p_claim_owner
     OR o.claim_token IS DISTINCT FROM p_claim_token OR o.lease_expires_at <= now() THEN
    RETURN 'CLAIM_STALE';
  END IF;
  UPDATE fuzegate.actions
     SET state = 'DISPATCHING', state_version = state_version + 1, updated_at = now()
   WHERE action_id = a.action_id;
  INSERT INTO fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,
                                             reason_code, occurred_at)
  VALUES (a.action_id,
          COALESCE((SELECT max(h.seq) FROM fuzegate.action_state_history h
                     WHERE h.action_id = a.action_id), 0) + 1,
          'INTENT_COMMITTED', 'DISPATCHING', 'EXECUTOR', 'DISPATCH_FENCED', now());
  INSERT INTO fuzegate.executor_dispatches (intent_id, action_id, tenant_id, executor_id, fenced_at,
                                            claim_owner, claim_token)
  VALUES (i.intent_id, a.action_id, a.tenant_id, p_executor_id, now(), p_claim_owner,
          p_claim_token);
  RETURN 'FENCED';
END
$$;

-- The executor's last check immediately before it sends a fenced request: the task still ACTIVE at
-- the bound version and generation, the tenant still LIVE at the bound kill generation with a
-- current lease, and the run still ACTIVE. Read-only; anything other than CLEAR (or a failure to
-- ask) means the request is not sent. It narrows the in-flight window; the fence stays the ordering
-- point.
CREATE FUNCTION fuzegate.presend_check(p_intent_id text, p_kill_generation bigint) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i fuzegate.execution_intents%ROWTYPE;
  k fuzegate.kill_switches%ROWTYPE;
BEGIN
  SELECT * INTO i FROM fuzegate.execution_intents WHERE intent_id = p_intent_id;
  IF NOT FOUND THEN
    RETURN 'PREREQUISITE_MISSING';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.tasks t
                  WHERE t.task_id = i.task_id AND t.tenant_id = i.tenant_id
                    AND t.lifecycle_state = 'ACTIVE'
                    AND t.lifecycle_generation = i.lifecycle_generation
                    AND t.current_contract_version = i.contract_version) THEN
    RETURN 'TASK_NOT_ACTIVE';
  END IF;
  SELECT * INTO k FROM fuzegate.kill_switches WHERE tenant_id = i.tenant_id;
  IF NOT FOUND THEN
    RETURN 'KILL_STATE_UNAVAILABLE';
  END IF;
  IF k.state <> 'LIVE' THEN
    RETURN 'KILLED';
  END IF;
  IF k.generation <> p_kill_generation THEN
    RETURN 'KILL_GENERATION_STALE';
  END IF;
  IF NOT fuzegate.kill_lease_current(i.tenant_id, p_kill_generation) THEN
    RETURN 'KILL_LEASE_EXPIRED';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.reservations r JOIN fuzegate.runs u ON u.run_id = r.run_id
                  WHERE r.reservation_id = i.reservation_id AND u.status = 'ACTIVE'
                    AND u.expires_at > now()) THEN
    RETURN 'RUN_NOT_ACTIVE';
  END IF;
  RETURN 'CLEAR';
END
$$;

------------------------------------------------------------------------------------------------
-- 10. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.operators, fuzegate.kill_leases, fuzegate.run_kills,
              fuzegate.containment_heads, fuzegate.containment_events FROM PUBLIC;
REVOKE ALL ON FUNCTION
  fuzegate.kill_lease_current(text, bigint),
  fuzegate.renew_kill_leases(text, integer, text[]),
  fuzegate.append_containment_event(text, text, text, text, text, bigint, text, text, text, jsonb),
  fuzegate.mirror_containment_evidence(integer),
  fuzegate.engage_tenant_kill(text, text, text, text, timestamptz),
  fuzegate.engage_run_kill(text, text, text, text, text, timestamptz),
  fuzegate.revoke_contained_authority(text, text),
  fuzegate.record_containment_event(text, text, text, text, text, text, text, text, jsonb),
  fuzegate.containment_facts(text, text, text, timestamptz),
  fuzegate.recover_tenant_kill(text, text, bigint, text, text, text),
  fuzegate.presend_check(text, bigint),
  fuzegate.task_stop_state(text, text),
  fuzegate.unreported_task_stops(integer),
  fuzegate.task_bound_runs(text, text)
  FROM PUBLIC;

-- The supervisor changes kill state only through the kill functions (each records its event).
REVOKE INSERT, UPDATE ON fuzegate.kill_switches FROM fuzegate_supervisor;
GRANT SELECT ON fuzegate.operators, fuzegate.kill_leases, fuzegate.run_kills,
                fuzegate.containment_events, fuzegate.containment_heads
  TO fuzegate_supervisor;
-- It still has no direct access to task, run, action, grant or reservation state: it reads what
-- it reports through the reviewed functions below.
GRANT EXECUTE ON FUNCTION
  fuzegate.renew_kill_leases(text, integer, text[]),
  fuzegate.mirror_containment_evidence(integer),
  fuzegate.engage_tenant_kill(text, text, text, text, timestamptz),
  fuzegate.engage_run_kill(text, text, text, text, text, timestamptz),
  fuzegate.revoke_contained_authority(text, text),
  fuzegate.record_containment_event(text, text, text, text, text, text, text, text, jsonb),
  fuzegate.containment_facts(text, text, text, timestamptz),
  fuzegate.recover_tenant_kill(text, text, bigint, text, text, text),
  fuzegate.task_stop_state(text, text),
  fuzegate.unreported_task_stops(integer),
  fuzegate.task_bound_runs(text, text)
  TO fuzegate_supervisor;

-- The executor and the broker read the lease; the executor asks the pre-send question.
GRANT SELECT ON fuzegate.kill_leases TO fuzegate_executor, fuzegate_broker;
GRANT EXECUTE ON FUNCTION fuzegate.kill_lease_current(text, bigint),
                          fuzegate.presend_check(text, bigint)
  TO fuzegate_executor;
GRANT EXECUTE ON FUNCTION fuzegate.kill_lease_current(text, bigint) TO fuzegate_broker;
