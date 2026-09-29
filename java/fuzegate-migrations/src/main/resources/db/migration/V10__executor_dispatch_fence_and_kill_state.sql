-- FuzeGate V10 (Phase 8): the credential-owning executor's dispatch fence, its durable dispatch
-- records and the kill state it must see before every dispatch. Runs as fuzegate_migrator.
--
-- * The executor role gains read access to exactly the durable records an execution envelope
--   references (action, task and contract version, assignment, run, workload, decision,
--   reservation, idempotency record, intent, grant, attempt, approval status, policy activation,
--   kill state) and nothing else. It gains no INSERT or UPDATE privilege on any table.
-- * It writes only through two owner-run functions (so it needs neither write privileges nor
--   row-lock privileges on tasks or kill state):
--   - fuzegate.fence_executor_dispatch re-checks, under row locks, everything that can change
--     after the executor's own verification (task ACTIVE at the bound version and generation;
--     assignment, run and workload; kill generation; held reservation; grant consumed by this very
--     attempt and still approved; current policy activation; the action still INTENT_COMMITTED) and
--     then moves the action INTENT_COMMITTED -> DISPATCHING once, recording the dispatch. It is
--     the ordering point: a pause, amendment, revocation or kill that commits before it is seen; one
--     that commits after it cannot recall a request already on its way to the provider.
--   - fuzegate.record_executor_outcome moves a fenced action to its outcome once, with its
--     receipt.
-- * kill_switches holds the tenant kill generation (Phase 8 liveness interface). A missing row
--   means the kill state is unavailable, and the executor denies. Phase 11's supervisor writes it.
-- * Lock order is the V9 order extended: tasks, kill switches, approval requests, grants, actions.

------------------------------------------------------------------------------------------------
-- 1. Tenant kill state
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.kill_switches (
  tenant_id   fuzegate.identifier PRIMARY KEY,
  generation  bigint NOT NULL CHECK (generation >= 0),
  state       text NOT NULL CHECK (state IN ('LIVE', 'HALTED')),
  reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  updated_at  timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION fuzegate.check_kill_switch() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.generation <> 0 THEN
      RAISE EXCEPTION 'fuzegate: a kill switch starts at generation 0'
        USING ERRCODE = 'check_violation';
    END IF;
  ELSE
    IF NEW.tenant_id <> OLD.tenant_id THEN
      RAISE EXCEPTION 'fuzegate: a kill switch''s tenant is immutable'
        USING ERRCODE = 'check_violation';
    END IF;
    -- Every change (halt, resume, re-issue) moves the generation by exactly one, so a binding to
    -- an earlier generation is stale forever.
    IF NEW.generation <> OLD.generation + 1 THEN
      RAISE EXCEPTION 'fuzegate: every kill-state change increments the generation by one'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER kill_switches_checked BEFORE INSERT OR UPDATE ON fuzegate.kill_switches
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_kill_switch();
CREATE TRIGGER kill_switches_no_delete BEFORE DELETE ON fuzegate.kill_switches
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 2. Executor dispatch records: one fenced dispatch per action, one recorded outcome
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.executor_dispatches (
  intent_id   fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.execution_intents (intent_id),
  action_id   fuzegate.identifier NOT NULL UNIQUE REFERENCES fuzegate.actions (action_id),
  tenant_id   fuzegate.identifier NOT NULL,
  executor_id fuzegate.identifier NOT NULL,
  fenced_at   timestamptz NOT NULL,
  outcome     text CHECK (outcome IN ('SUCCEEDED', 'FAILED_NO_EFFECT', 'UNKNOWN')),
  receipt_id  fuzegate.identifier REFERENCES fuzegate.outcome_receipts (receipt_id),
  recorded_at timestamptz,
  CHECK ((outcome IS NULL) = (receipt_id IS NULL) AND (outcome IS NULL) = (recorded_at IS NULL))
);

CREATE FUNCTION fuzegate.check_executor_dispatch_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.outcome IS NOT NULL
     OR (NEW.intent_id, NEW.action_id, NEW.tenant_id, NEW.executor_id, NEW.fenced_at)
        IS DISTINCT FROM
        (OLD.intent_id, OLD.action_id, OLD.tenant_id, OLD.executor_id, OLD.fenced_at) THEN
    RAISE EXCEPTION 'fuzegate: a dispatch records its outcome once and nothing else changes'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER executor_dispatches_outcome_once BEFORE UPDATE ON fuzegate.executor_dispatches
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_executor_dispatch_update();
CREATE TRIGGER executor_dispatches_no_delete BEFORE DELETE ON fuzegate.executor_dispatches
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

-- One executor receipt per intent (reconciliation may add more later).
CREATE UNIQUE INDEX outcome_receipts_one_executor_receipt ON fuzegate.outcome_receipts (intent_id)
  WHERE source <> 'RECONCILIATION';

------------------------------------------------------------------------------------------------
-- 3. The dispatch fence
------------------------------------------------------------------------------------------------
CREATE FUNCTION fuzegate.fence_executor_dispatch(
  p_intent_id text, p_executor_id text, p_envelope_digest text, p_kill_generation bigint,
  p_policy_revision bigint, p_policy_digest text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i fuzegate.execution_intents%ROWTYPE;
  a fuzegate.actions%ROWTYPE;
  k fuzegate.kill_switches%ROWTYPE;
  r fuzegate.reservations%ROWTYPE;
  g fuzegate.approval_grants%ROWTYPE;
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
  -- Task first (FOR SHARE, inside task_is_current): a pause or new version waits for this
  -- transaction, or has already committed and is seen here.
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
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = i.reservation_id;
  IF NOT FOUND OR r.action_id <> i.action_id OR r.tenant_id <> i.tenant_id
     OR r.state <> 'HELD' OR r.expires_at <= now() THEN
    RETURN 'RESERVATION_NOT_HELD';
  END IF;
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
  UPDATE fuzegate.actions
     SET state = 'DISPATCHING', state_version = state_version + 1, updated_at = now()
   WHERE action_id = a.action_id;
  INSERT INTO fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,
                                             reason_code, occurred_at)
  VALUES (a.action_id,
          COALESCE((SELECT max(h.seq) FROM fuzegate.action_state_history h
                     WHERE h.action_id = a.action_id), 0) + 1,
          'INTENT_COMMITTED', 'DISPATCHING', 'EXECUTOR', 'DISPATCH_FENCED', now());
  INSERT INTO fuzegate.executor_dispatches (intent_id, action_id, tenant_id, executor_id, fenced_at)
  VALUES (i.intent_id, a.action_id, a.tenant_id, p_executor_id, now());
  RETURN 'FENCED';
END
$$;

------------------------------------------------------------------------------------------------
-- 4. Recording the outcome of a fenced dispatch
------------------------------------------------------------------------------------------------
CREATE FUNCTION fuzegate.record_executor_outcome(
  p_intent_id text, p_executor_id text, p_outcome text, p_source text, p_receipt_id text,
  p_receipt_body bytea)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  d fuzegate.executor_dispatches%ROWTYPE;
  i fuzegate.execution_intents%ROWTYPE;
  a fuzegate.actions%ROWTYPE;
  body jsonb;
BEGIN
  SELECT * INTO d FROM fuzegate.executor_dispatches WHERE intent_id = p_intent_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'NOT_FENCED';
  END IF;
  IF d.executor_id <> p_executor_id THEN
    RETURN 'WRONG_EXECUTOR';
  END IF;
  IF d.outcome IS NOT NULL THEN
    RETURN 'ALREADY_RECORDED';
  END IF;
  IF p_outcome NOT IN ('SUCCEEDED', 'FAILED_NO_EFFECT', 'UNKNOWN')
     OR p_source NOT IN ('PROVIDER_RESPONSE', 'EXECUTOR_PRE_SEND_CHECK')
     OR (p_source = 'EXECUTOR_PRE_SEND_CHECK' AND p_outcome <> 'FAILED_NO_EFFECT') THEN
    RAISE EXCEPTION 'fuzegate: an executor records SUCCEEDED, FAILED_NO_EFFECT or UNKNOWN, and a pre-send refusal only FAILED_NO_EFFECT'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO i FROM fuzegate.execution_intents WHERE intent_id = p_intent_id;
  body := convert_from(p_receipt_body, 'UTF8')::jsonb;
  IF body ->> 'receipt_id' IS DISTINCT FROM p_receipt_id
     OR body ->> 'intent_id' IS DISTINCT FROM i.intent_id
     OR body ->> 'action_id' IS DISTINCT FROM i.action_id
     OR body ->> 'tenant_id' IS DISTINCT FROM i.tenant_id
     OR body ->> 'outcome' IS DISTINCT FROM p_outcome
     OR body ->> 'source' IS DISTINCT FROM p_source
     OR (body ->> 'lifecycle_generation')::bigint IS DISTINCT FROM i.lifecycle_generation
     OR body -> 'task' ->> 'task_id' IS DISTINCT FROM i.task_id
     OR (body -> 'task' ->> 'contract_version')::integer IS DISTINCT FROM i.contract_version
     OR body -> 'task' ->> 'contract_digest' IS DISTINCT FROM i.contract_digest THEN
    RAISE EXCEPTION 'fuzegate: the receipt does not describe this dispatch'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = d.action_id FOR UPDATE;
  IF a.state <> 'DISPATCHING' THEN
    RETURN 'ACTION_NOT_DISPATCHING';
  END IF;
  UPDATE fuzegate.actions
     SET state = p_outcome, state_version = state_version + 1, updated_at = now()
   WHERE action_id = a.action_id;
  INSERT INTO fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,
                                             reason_code, occurred_at)
  VALUES (a.action_id,
          COALESCE((SELECT max(h.seq) FROM fuzegate.action_state_history h
                     WHERE h.action_id = a.action_id), 0) + 1,
          'DISPATCHING', p_outcome, 'EXECUTOR',
          CASE p_source WHEN 'PROVIDER_RESPONSE' THEN 'PROVIDER_OUTCOME' ELSE 'PRE_SEND_REFUSAL' END,
          now());
  INSERT INTO fuzegate.outcome_receipts (receipt_id, intent_id, action_id, tenant_id, task_id,
      contract_version, contract_digest, lifecycle_generation, outcome, source, recorded_at,
      canonical_body)
  VALUES (p_receipt_id, i.intent_id, i.action_id, i.tenant_id, i.task_id, i.contract_version,
          i.contract_digest, i.lifecycle_generation, p_outcome, p_source, now(), p_receipt_body);
  UPDATE fuzegate.executor_dispatches
     SET outcome = p_outcome, receipt_id = p_receipt_id, recorded_at = now()
   WHERE intent_id = p_intent_id;
  RETURN 'RECORDED';
END
$$;

------------------------------------------------------------------------------------------------
-- 5. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.kill_switches, fuzegate.executor_dispatches FROM PUBLIC;
REVOKE ALL ON FUNCTION fuzegate.fence_executor_dispatch(text, text, text, bigint, bigint, text),
                       fuzegate.record_executor_outcome(text, text, text, text, text, bytea)
  FROM PUBLIC;

GRANT SELECT ON fuzegate.actions, fuzegate.tasks, fuzegate.task_contract_versions,
                fuzegate.task_bindings, fuzegate.runs, fuzegate.workloads, fuzegate.decisions,
                fuzegate.reservations, fuzegate.idempotency_records, fuzegate.execution_intents,
                fuzegate.approval_grants, fuzegate.policy_activations, fuzegate.kill_switches,
                fuzegate.executor_dispatches, fuzegate.outcome_receipts
  TO fuzegate_executor;
GRANT SELECT (approval_id, tenant_id, action_id, status) ON fuzegate.approval_requests
  TO fuzegate_executor;
GRANT EXECUTE ON FUNCTION
  fuzegate.fence_executor_dispatch(text, text, text, bigint, bigint, text),
  fuzegate.record_executor_outcome(text, text, text, text, text, bytea)
  TO fuzegate_executor;

-- The broker (Phase 10) and the supervisor read kill state; only the supervisor writes it.
GRANT SELECT ON fuzegate.kill_switches TO fuzegate_broker, fuzegate_supervisor;
GRANT INSERT ON fuzegate.kill_switches TO fuzegate_supervisor;
GRANT UPDATE (generation, state, reason_code, updated_at) ON fuzegate.kill_switches
  TO fuzegate_supervisor;
GRANT SELECT ON fuzegate.executor_dispatches TO fuzegate_broker;
