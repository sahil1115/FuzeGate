-- FuzeGate V12 (Phase 10): the complete action transaction, reconciliation and response release.
-- Runs as fuzegate_migrator.
--
-- * The atomic dispatch-ready commit now compares the latest decision's whole security binding
--   (action digest, task binding and generation, policy reference, trusted risk revision) with the
--   execution envelope before anything is written (Checkpoint C2 observation R1). A mismatch
--   consumes no grant and creates no outbox entry.
-- * A refusal the executor reports as permanent parks the outbox entry (it is never claimed by the
--   worker again), and recovery abandons it at once: the action is cancelled and its reservation
--   released. Only never-fenced intents are ever abandoned, so nothing possibly sent is released
--   (Checkpoint C2 observation R4, second part).
-- * The broker writes its own decisions and the write-once action binding (its Phase 10 steps),
--   through the existing triggers.
-- * Reconciliation records authoritative evidence through one function: an UNKNOWN action becomes
--   RECONCILED only with a RECONCILIATION receipt, as the RECONCILER actor, never resent.
-- * Asynchronous provider jobs are recorded durably with their provider job id, owner (the
--   executor that submitted them), cancellation capability and deadline.
-- * Response release is separate from the effect: an effect can be SUCCEEDED (or RECONCILED) while
--   its response is WITHHELD, and a released result is stored once, digest in the evidence.
-- * A task's execution state is reported separately from its reconciliation status.

------------------------------------------------------------------------------------------------
-- 1. The atomic commit compares the latest decision's security binding (C2 R1)
------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fuzegate.commit_dispatch_intent(
  p_order_body bytea, p_intent_body bytea, p_grant_payload_digest text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  ord jsonb;
  it jsonb;
  env jsonb;
  st jsonb;
  db jsonb;
  v_intent text;
  v_action text;
  v_tenant text;
  v_task text;
  v_version integer;
  v_cdigest text;
  v_generation bigint;
  v_executor text;
  v_reservation text;
  v_grant text;
  v_attempt integer;
  v_expected integer;
  v_status text;
  v_state text;
  v_environment text;
  v_revision bigint;
  v_bundle text;
  prior fuzegate.execution_intents%ROWTYPE;
  k fuzegate.kill_switches%ROWTYPE;
  d fuzegate.decisions%ROWTYPE;
  g fuzegate.approval_grants%ROWTYPE;
  a fuzegate.actions%ROWTYPE;
  r fuzegate.reservations%ROWTYPE;
BEGIN
  ord := convert_from(p_order_body, 'UTF8')::jsonb;
  it := convert_from(p_intent_body, 'UTF8')::jsonb;
  env := it -> 'envelope';
  st := env -> 'state';
  IF ord ->> 'schema_version' IS DISTINCT FROM 'fuzegate.dispatch-order.v1'
     OR ord -> 'intent' IS DISTINCT FROM it
     OR ord -> 'action' ->> 'action_id' IS DISTINCT FROM env ->> 'action_id'
     OR it ->> 'envelope_digest' IS NULL OR env IS NULL OR st IS NULL THEN
    RETURN 'ORDER_MISMATCH';
  END IF;
  v_intent := it ->> 'intent_id';
  v_action := env ->> 'action_id';
  v_tenant := env ->> 'tenant_id';
  v_task := env -> 'task' ->> 'task_id';
  v_version := (env -> 'task' ->> 'contract_version')::integer;
  v_cdigest := env -> 'task' ->> 'contract_digest';
  v_generation := (st ->> 'task_lifecycle_generation')::bigint;
  v_executor := env ->> 'executor_id';
  v_reservation := env ->> 'reservation_id';
  v_grant := env ->> 'grant_id';
  v_attempt := (it ->> 'attempt_number')::integer;

  -- A retry after a lost commit reply finds its own intent and outbox entry: nothing new.
  SELECT * INTO prior FROM fuzegate.execution_intents WHERE intent_id = v_intent;
  IF FOUND THEN
    IF prior.canonical_body = p_intent_body
       AND EXISTS (SELECT 1 FROM fuzegate.dispatch_outbox o
                    WHERE o.intent_id = v_intent AND o.order_body = p_order_body) THEN
      RETURN 'ALREADY_COMMITTED';
    END IF;
    RETURN 'INTENT_CONFLICT';
  END IF;

  -- Lock order: task (FOR SHARE, so a pause or new version waits or has already won) ...
  IF NOT fuzegate.task_is_current(v_tenant, v_task, v_version, v_generation) THEN
    SELECT lifecycle_state INTO v_state FROM fuzegate.tasks
     WHERE task_id = v_task AND tenant_id = v_tenant;
    RETURN CASE WHEN v_state IS DISTINCT FROM 'ACTIVE' THEN 'TASK_NOT_ACTIVE' ELSE 'TASK_STALE' END;
  END IF;
  -- ... kill state ...
  SELECT * INTO k FROM fuzegate.kill_switches WHERE tenant_id = v_tenant FOR SHARE;
  IF NOT FOUND THEN
    RETURN 'KILL_STATE_UNAVAILABLE';
  END IF;
  IF k.state <> 'LIVE' THEN
    RETURN 'KILLED';
  END IF;
  IF k.generation IS DISTINCT FROM (st ->> 'kill_generation')::bigint THEN
    RETURN 'KILL_GENERATION_STALE';
  END IF;
  -- ... the authorization that decided: its outcome and its whole security binding (C2 R1) ...
  SELECT * INTO d FROM fuzegate.decisions
   WHERE action_id = v_action ORDER BY evaluated_at DESC, decision_id DESC LIMIT 1;
  IF NOT FOUND THEN
    RETURN 'AUTHORIZATION_MISSING';
  END IF;
  IF d.outcome = 'DENY' THEN
    RETURN 'AUTHORIZATION_DENIED';
  END IF;
  db := convert_from(d.canonical_body, 'UTF8')::jsonb;
  IF d.tenant_id IS DISTINCT FROM v_tenant
     OR d.action_digest IS DISTINCT FROM env ->> 'action_digest'
     OR (d.task_id, d.contract_version, d.contract_digest, d.lifecycle_generation)
        IS DISTINCT FROM (v_task, v_version, v_cdigest, v_generation)
     OR db -> 'policy' IS DISTINCT FROM st -> 'policy'
     OR (db ->> 'risk_revision')::bigint IS DISTINCT FROM (st ->> 'risk_revision')::bigint THEN
    RETURN 'AUTHORIZATION_MISMATCH';
  END IF;
  IF d.outcome = 'REQUIRE_APPROVAL' AND v_grant IS NULL THEN
    RETURN 'GRANT_MISSING';
  END IF;
  IF d.outcome = 'ALLOW' AND v_grant IS NOT NULL THEN
    RETURN 'GRANT_UNEXPECTED';
  END IF;
  IF v_grant IS NULL AND p_grant_payload_digest IS NOT NULL THEN
    RETURN 'GRANT_UNEXPECTED';
  END IF;
  -- ... then the approval request and grant ...
  IF v_grant IS NOT NULL THEN
    SELECT * INTO g FROM fuzegate.approval_grants WHERE grant_id = v_grant;
    IF NOT FOUND THEN
      RETURN 'PREREQUISITE_MISSING';
    END IF;
    SELECT q.status INTO v_status FROM fuzegate.approval_requests q
     WHERE q.approval_id = g.approval_id FOR SHARE;
    SELECT * INTO g FROM fuzegate.approval_grants WHERE grant_id = v_grant FOR UPDATE;
    IF g.payload_digest IS DISTINCT FROM p_grant_payload_digest
       OR g.tenant_id <> v_tenant OR g.action_id <> v_action OR g.executor_id <> v_executor
       OR g.envelope_digest IS DISTINCT FROM env ->> 'approval_envelope_digest'
       OR g.action_digest IS DISTINCT FROM env ->> 'action_digest'
       OR (g.task_id, g.contract_version, g.contract_digest, g.lifecycle_generation)
          IS DISTINCT FROM (v_task, v_version, v_cdigest, v_generation) THEN
      RETURN 'GRANT_MISMATCH';
    END IF;
    IF v_status IS DISTINCT FROM 'APPROVED' OR g.revoked_at IS NOT NULL THEN
      RETURN 'GRANT_NOT_CURRENT';
    END IF;
    IF g.consumed_by_attempt_id IS NOT NULL AND g.consumed_by_attempt_id <> v_intent THEN
      RETURN 'GRANT_CONSUMED';
    END IF;
    IF g.consumed_by_attempt_id IS NULL AND g.expires_at <= now() THEN
      RETURN 'GRANT_EXPIRED';
    END IF;
  END IF;
  -- ... the action ...
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = v_action FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'PREREQUISITE_MISSING';
  END IF;
  IF a.tenant_id <> v_tenant OR a.action_digest IS DISTINCT FROM env ->> 'action_digest'
     OR (a.task_id, a.contract_version, a.contract_digest, a.lifecycle_generation)
        IS DISTINCT FROM (v_task, v_version, v_cdigest, v_generation) THEN
    RETURN 'ENVELOPE_MISMATCH';
  END IF;
  -- The order's resolved action is this action's (its digest is bound through the envelope above
  -- and re-derived by the executor from these very bytes).
  IF ord -> 'action' ->> 'request_digest' IS DISTINCT FROM a.request_digest THEN
    RETURN 'ORDER_MISMATCH';
  END IF;
  IF a.state <> 'RESERVED' THEN
    RETURN 'ACTION_NOT_RESERVED';
  END IF;
  -- ... the reservation it binds ...
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = v_reservation FOR SHARE;
  IF NOT FOUND OR r.action_id <> v_action OR r.tenant_id <> v_tenant OR r.state <> 'HELD'
     OR r.expires_at <= now() THEN
    RETURN 'RESERVATION_NOT_HELD';
  END IF;
  -- ... the policy that is active now and the committed downstream key.
  SELECT environment INTO v_environment FROM fuzegate.task_contract_versions
   WHERE task_id = v_task AND contract_version = v_version;
  SELECT revision, bundle_digest INTO v_revision, v_bundle FROM fuzegate.policy_activations
   WHERE tenant_id = v_tenant AND environment = v_environment ORDER BY revision DESC LIMIT 1;
  IF NOT FOUND THEN
    RETURN 'POLICY_UNAVAILABLE';
  END IF;
  IF v_revision IS DISTINCT FROM (st -> 'policy' ->> 'revision')::bigint
     OR v_bundle IS DISTINCT FROM st -> 'policy' ->> 'bundle_digest' THEN
    RETURN 'POLICY_STALE';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.idempotency_records i
                  WHERE i.action_id = v_action
                    AND i.downstream_key = env ->> 'provider_idempotency_key') THEN
    RETURN 'IDEMPOTENCY_RECORD_MISMATCH';
  END IF;
  -- The attempt: a fresh claim, or this same attempt's earlier claim (a crash between a claim and
  -- this commit). Its number must be the intent's.
  IF v_grant IS NOT NULL AND g.consumed_by_attempt_id IS NOT NULL THEN
    SELECT e.attempt_number INTO v_expected FROM fuzegate.execution_attempts e
     WHERE e.attempt_id = v_intent AND e.grant_id = v_grant AND e.executor_id = v_executor;
  ELSE
    SELECT COALESCE(max(n), 0) + 1 INTO v_expected FROM (
      SELECT e.attempt_number AS n FROM fuzegate.execution_attempts e WHERE e.action_id = v_action
      UNION ALL
      SELECT i.attempt_number FROM fuzegate.execution_intents i WHERE i.action_id = v_action) x;
  END IF;
  IF v_expected IS DISTINCT FROM v_attempt THEN
    RETURN 'ATTEMPT_MISMATCH';
  END IF;

  -- Everything holds: write the attempt and claim, the intent, the grant binding, the action's
  -- transition and the outbox entry, all in this transaction.
  IF v_grant IS NOT NULL AND g.consumed_by_attempt_id IS NULL THEN
    INSERT INTO fuzegate.execution_attempts (attempt_id, tenant_id, action_id, attempt_number,
        grant_id, executor_id, task_id, contract_version, contract_digest, lifecycle_generation,
        envelope_digest, claimed_by)
    VALUES (v_intent, v_tenant, v_action, v_attempt, v_grant, v_executor, v_task, v_version,
            v_cdigest, v_generation, g.envelope_digest, session_user);
    UPDATE fuzegate.approval_grants SET consumed_by_attempt_id = v_intent
     WHERE grant_id = v_grant;
  END IF;
  INSERT INTO fuzegate.execution_intents (intent_id, action_id, attempt_number, tenant_id, task_id,
      contract_version, contract_digest, lifecycle_generation, envelope_digest, reservation_id,
      grant_id, provider_idempotency_key, committed_at, canonical_body)
  VALUES (v_intent, v_action, v_attempt, v_tenant, v_task, v_version, v_cdigest, v_generation,
          it ->> 'envelope_digest', v_reservation, v_grant, env ->> 'provider_idempotency_key',
          (it ->> 'committed_at')::timestamptz, p_intent_body);
  IF v_grant IS NOT NULL THEN
    UPDATE fuzegate.approval_grants SET consumed_by_intent_id = v_intent WHERE grant_id = v_grant;
  END IF;
  UPDATE fuzegate.actions
     SET state = 'INTENT_COMMITTED', state_version = state_version + 1, updated_at = now()
   WHERE action_id = v_action;
  INSERT INTO fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,
                                             reason_code, occurred_at)
  VALUES (v_action,
          COALESCE((SELECT max(h.seq) FROM fuzegate.action_state_history h
                     WHERE h.action_id = v_action), 0) + 1,
          'RESERVED', 'INTENT_COMMITTED', 'BROKER', 'INTENT_COMMITTED', now());
  INSERT INTO fuzegate.dispatch_outbox (intent_id, action_id, tenant_id, task_id, executor_id,
                                        order_body, order_digest, status)
  VALUES (v_intent, v_action, v_tenant, v_task, v_executor, p_order_body,
          fuzegate.record_digest('fuzegate:dispatch-order:v1', p_order_body), 'PENDING');
  RETURN 'COMMITTED';
END
$$;

------------------------------------------------------------------------------------------------
-- 2. Permanent executor refusals park the entry and are abandoned promptly (C2 R4)
------------------------------------------------------------------------------------------------
-- Refusals that no retry of the same intent can overcome: the bound state moved on, the binding
-- does not match, or the authority behind it is gone. Mirrors
-- dev.fuzegate.executor.dispatch.DispatchRefusal#permanent (checked by PermanentRefusalsIT).
CREATE FUNCTION fuzegate.dispatch_refusal_is_permanent(p_reason text) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT COALESCE(p_reason = ANY (ARRAY[
    'UNSUPPORTED_OPERATION', 'WRONG_EXECUTOR', 'ENVELOPE_EXPIRED', 'DESTINATION_MISMATCH',
    'ENVELOPE_MISMATCH', 'ACTION_MISMATCH', 'TASK_NOT_ACTIVE', 'TASK_STALE',
    'TASK_CONTRACT_MISMATCH', 'ENVIRONMENT_MISMATCH', 'ASSIGNMENT_REVOKED', 'RUN_NOT_ACTIVE',
    'WORKLOAD_REVOKED', 'AUTHORIZATION_MISSING', 'AUTHORIZATION_DENIED', 'AUTHORIZATION_MISMATCH',
    'POLICY_STALE', 'RESERVATION_NOT_HELD', 'IDEMPOTENCY_RECORD_MISMATCH', 'RESEND_WINDOW_CLOSED',
    'GRANT_MISSING', 'GRANT_UNEXPECTED', 'GRANT_NOT_CURRENT', 'GRANT_NOT_CLAIMED_BY_ATTEMPT',
    'GRANT_BINDING_MISMATCH', 'GRANT_INVALID', 'KILLED', 'KILL_GENERATION_STALE',
    'SCOPE_CHANGED', 'SCOPE_REJECTED', 'TARGET_VERSION_STALE']), false)
$$;

-- Gives an unfenced claim back. A permanent refusal parks the entry (it is never due again, so
-- no worker claims it); recovery then abandons it. A fenced claim is kept, as before.
CREATE OR REPLACE FUNCTION fuzegate.release_dispatch_claim(
  p_intent_id text, p_owner text, p_claim_token bigint, p_reason text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  o fuzegate.dispatch_outbox%ROWTYPE;
  v_reason text;
BEGIN
  SELECT * INTO o FROM fuzegate.dispatch_outbox WHERE intent_id = p_intent_id FOR UPDATE;
  IF NOT FOUND OR o.status <> 'CLAIMED' OR o.claim_owner <> p_owner
     OR o.claim_token <> p_claim_token THEN
    RETURN 'NOT_OWNER';
  END IF;
  -- A fenced claim is never given back: whether its request left is for recovery to decide.
  IF EXISTS (SELECT 1 FROM fuzegate.executor_dispatches d WHERE d.intent_id = p_intent_id) THEN
    RETURN 'FENCED';
  END IF;
  v_reason := CASE WHEN p_reason ~ '^[A-Z][A-Z0-9_]{1,63}$' THEN p_reason ELSE 'RELEASED' END;
  UPDATE fuzegate.dispatch_outbox
     SET status = 'PENDING', claim_owner = NULL, lease_expires_at = NULL,
         available_at = CASE WHEN fuzegate.dispatch_refusal_is_permanent(v_reason)
                             THEN 'infinity'::timestamptz
                             ELSE now() + make_interval(secs => least(5 * o.claims, 60)) END,
         last_reason = v_reason
   WHERE intent_id = p_intent_id;
  RETURN CASE WHEN fuzegate.dispatch_refusal_is_permanent(v_reason) THEN 'PARKED'
              ELSE 'RELEASED' END;
END
$$;

-- Why a committed, never-fenced intent can never be dispatched (NULL while it still can). A
-- permanent executor refusal is one more such reason.
CREATE OR REPLACE FUNCTION fuzegate.intent_undispatchable(p_intent_id text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i fuzegate.execution_intents%ROWTYPE;
  t fuzegate.tasks%ROWTYPE;
  k fuzegate.kill_switches%ROWTYPE;
  r fuzegate.reservations%ROWTYPE;
  g fuzegate.approval_grants%ROWTYPE;
  o fuzegate.dispatch_outbox%ROWTYPE;
  st jsonb;
  v_environment text;
  v_revision bigint;
BEGIN
  SELECT * INTO i FROM fuzegate.execution_intents WHERE intent_id = p_intent_id;
  SELECT * INTO o FROM fuzegate.dispatch_outbox WHERE intent_id = p_intent_id;
  IF o.status = 'PENDING' AND fuzegate.dispatch_refusal_is_permanent(o.last_reason) THEN
    RETURN left('REFUSED_' || o.last_reason, 64);
  END IF;
  st := convert_from(i.canonical_body, 'UTF8')::jsonb -> 'envelope';
  IF (st ->> 'not_after')::timestamptz <= now() THEN
    RETURN 'ENVELOPE_EXPIRED';
  END IF;
  SELECT * INTO t FROM fuzegate.tasks WHERE task_id = i.task_id;
  IF t.lifecycle_generation IS DISTINCT FROM i.lifecycle_generation
     OR t.current_contract_version IS DISTINCT FROM i.contract_version THEN
    RETURN 'TASK_CHANGED';
  END IF;
  IF t.lifecycle_state IN ('COMPLETED', 'EXPIRED', 'REVOKED') THEN
    RETURN 'TASK_ENDED';
  END IF;
  SELECT * INTO k FROM fuzegate.kill_switches WHERE tenant_id = i.tenant_id;
  IF FOUND AND k.generation <> (st -> 'state' ->> 'kill_generation')::bigint THEN
    RETURN 'KILL_GENERATION_CHANGED';
  END IF;
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = i.reservation_id;
  IF r.state <> 'HELD' OR r.expires_at <= now() THEN
    RETURN 'RESERVATION_ENDED';
  END IF;
  SELECT environment INTO v_environment FROM fuzegate.task_contract_versions
   WHERE task_id = i.task_id AND contract_version = i.contract_version;
  SELECT revision INTO v_revision FROM fuzegate.policy_activations
   WHERE tenant_id = i.tenant_id AND environment = v_environment ORDER BY revision DESC LIMIT 1;
  IF v_revision IS DISTINCT FROM (st -> 'state' -> 'policy' ->> 'revision')::bigint THEN
    RETURN 'POLICY_CHANGED';
  END IF;
  IF i.grant_id IS NOT NULL THEN
    SELECT * INTO g FROM fuzegate.approval_grants WHERE grant_id = i.grant_id;
    IF g.revoked_at IS NOT NULL
       OR NOT EXISTS (SELECT 1 FROM fuzegate.approval_requests q
                       WHERE q.approval_id = g.approval_id AND q.status = 'APPROVED') THEN
      RETURN 'GRANT_NOT_CURRENT';
    END IF;
  END IF;
  RETURN NULL;
END
$$;

------------------------------------------------------------------------------------------------
-- 2b. The resolved action the broker bound (write-once), for continuation after approval or a crash
------------------------------------------------------------------------------------------------
-- The broker's continuation (after approval latency, or after a crash) rebuilds nothing from the
-- agent: it reloads this canonical ResolvedAction, whose digest must be the action's write-once
-- action digest (the broker re-derives and compares it on every load).
CREATE TABLE fuzegate.resolved_actions (
  action_id      fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.actions (action_id),
  tenant_id      fuzegate.identifier NOT NULL,
  action_digest  fuzegate.digest NOT NULL,
  canonical_body bytea NOT NULL CHECK (octet_length(canonical_body) <= 65536),
  recorded_at    timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION fuzegate.check_resolved_action_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM fuzegate.actions a
                  WHERE a.action_id = NEW.action_id AND a.tenant_id = NEW.tenant_id
                    AND a.action_digest = NEW.action_digest) THEN
    RAISE EXCEPTION 'fuzegate: a resolved action repeats its action''s tenant and digest'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.recorded_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER resolved_actions_checked_insert BEFORE INSERT ON fuzegate.resolved_actions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_resolved_action_insert();
CREATE TRIGGER resolved_actions_append_only BEFORE UPDATE OR DELETE ON fuzegate.resolved_actions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER resolved_actions_no_truncate BEFORE TRUNCATE ON fuzegate.resolved_actions
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

------------------------------------------------------------------------------------------------
-- 3. Asynchronous provider jobs: durable id, owner, cancellation capability and deadline
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.provider_jobs (
  action_id            fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.actions (action_id),
  intent_id            fuzegate.identifier NOT NULL UNIQUE
                         REFERENCES fuzegate.execution_intents (intent_id),
  tenant_id            fuzegate.identifier NOT NULL,
  task_id              fuzegate.identifier NOT NULL,
  contract_version     integer NOT NULL,
  contract_digest      fuzegate.digest NOT NULL,
  lifecycle_generation bigint NOT NULL,
  job_id               text NOT NULL CHECK (job_id ~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$'),
  owner_executor       fuzegate.identifier NOT NULL,
  cancellable          boolean NOT NULL,
  deadline             timestamptz NOT NULL,
  status               text NOT NULL CHECK (status IN ('PENDING', 'OVERDUE', 'SUCCEEDED', 'FAILED')),
  recorded_at          timestamptz NOT NULL DEFAULT now(),
  last_checked_at      timestamptz,
  UNIQUE (tenant_id, job_id)
);

CREATE FUNCTION fuzegate.check_provider_job_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.action_id, NEW.intent_id, NEW.tenant_id, NEW.task_id, NEW.contract_version,
      NEW.contract_digest, NEW.lifecycle_generation, NEW.job_id, NEW.owner_executor,
      NEW.cancellable, NEW.deadline, NEW.recorded_at)
     IS DISTINCT FROM
     (OLD.action_id, OLD.intent_id, OLD.tenant_id, OLD.task_id, OLD.contract_version,
      OLD.contract_digest, OLD.lifecycle_generation, OLD.job_id, OLD.owner_executor,
      OLD.cancellable, OLD.deadline, OLD.recorded_at)
     OR NOT (NEW.status = OLD.status
             OR (OLD.status IN ('PENDING', 'OVERDUE') AND NEW.status IN ('OVERDUE', 'SUCCEEDED', 'FAILED')
                 AND NOT (OLD.status = 'OVERDUE' AND NEW.status = 'OVERDUE'))) THEN
    RAISE EXCEPTION 'fuzegate: a provider job only moves from pending toward its outcome'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER provider_jobs_guarded_update BEFORE UPDATE ON fuzegate.provider_jobs
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_provider_job_update();
CREATE TRIGGER provider_jobs_no_delete BEFORE DELETE ON fuzegate.provider_jobs
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER provider_jobs_no_truncate BEFORE TRUNCATE ON fuzegate.provider_jobs
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

CREATE FUNCTION fuzegate.evidence_provider_job() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.status = OLD.status THEN
    RETURN NULL;
  END IF;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id,
    CASE TG_OP WHEN 'INSERT' THEN 'PROVIDER_JOB_RECORDED' ELSE 'PROVIDER_JOB_' || NEW.status END,
    fuzegate.evidence_action_fields(NEW.action_id)
      || fuzegate.evidence_task_binding(NEW.task_id, NEW.contract_version, NEW.contract_digest,
                                        NEW.lifecycle_generation)
      || jsonb_build_object(
      'intent_id', NEW.intent_id::text, 'job_digest',
      fuzegate.record_digest('fuzegate:record:v1', convert_to(NEW.job_id, 'UTF8')),
      'owner_executor', NEW.owner_executor::text, 'cancellable', NEW.cancellable,
      'deadline', fuzegate.evidence_time(NEW.deadline), 'job_status', NEW.status,
      'actor_type', fuzegate.evidence_service(),
      'reason_code', CASE TG_OP WHEN 'INSERT' THEN 'PROVIDER_ACCEPTED_ASYNC'
                                ELSE 'JOB_' || NEW.status END));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_provider_jobs AFTER INSERT OR UPDATE ON fuzegate.provider_jobs
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_provider_job();

-- Records the provider job of a fenced dispatch whose provider accepted it asynchronously. The
-- executor calls it after recording its (UNKNOWN) outcome; the reconciler calls it when a lookup
-- finds a job that was never recorded (a crash between the two). Idempotent for the same job.
CREATE FUNCTION fuzegate.record_provider_job(
  p_intent_id text, p_job_id text, p_cancellable boolean, p_deadline timestamptz)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i fuzegate.execution_intents%ROWTYPE;
  dsp fuzegate.executor_dispatches%ROWTYPE;
  j fuzegate.provider_jobs%ROWTYPE;
BEGIN
  SELECT * INTO i FROM fuzegate.execution_intents WHERE intent_id = p_intent_id;
  IF NOT FOUND THEN
    RETURN 'NO_INTENT';
  END IF;
  SELECT * INTO dsp FROM fuzegate.executor_dispatches WHERE intent_id = p_intent_id;
  IF NOT FOUND THEN
    RETURN 'NOT_FENCED'; -- nothing was sent, so there is no job
  END IF;
  -- The owner is the executor that fenced (and so submitted) the dispatch.
  SELECT * INTO j FROM fuzegate.provider_jobs WHERE action_id = i.action_id;
  IF FOUND THEN
    RETURN CASE WHEN j.job_id = p_job_id THEN 'ALREADY_RECORDED' ELSE 'JOB_CONFLICT' END;
  END IF;
  INSERT INTO fuzegate.provider_jobs (action_id, intent_id, tenant_id, task_id, contract_version,
      contract_digest, lifecycle_generation, job_id, owner_executor, cancellable, deadline, status)
  VALUES (i.action_id, i.intent_id, i.tenant_id, i.task_id, i.contract_version, i.contract_digest,
          i.lifecycle_generation, p_job_id, dsp.executor_id, p_cancellable, p_deadline, 'PENDING');
  RETURN 'RECORDED';
END
$$;

-- The reconciler's view of a pending job: still pending (and past its deadline: OVERDUE, never
-- released), or finished. A finished job is resolved through record_reconciliation.
CREATE FUNCTION fuzegate.observe_provider_job(p_action_id text, p_status text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  j fuzegate.provider_jobs%ROWTYPE;
  v_status text;
BEGIN
  SELECT * INTO j FROM fuzegate.provider_jobs WHERE action_id = p_action_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'NO_JOB';
  END IF;
  IF p_status NOT IN ('PENDING', 'SUCCEEDED', 'FAILED') THEN
    RAISE EXCEPTION 'fuzegate: unknown job status %', p_status USING ERRCODE = 'check_violation';
  END IF;
  v_status := CASE WHEN p_status = 'PENDING' AND j.deadline <= now() THEN 'OVERDUE'
                   ELSE p_status END;
  IF j.status IN ('SUCCEEDED', 'FAILED') OR (v_status = j.status) THEN
    UPDATE fuzegate.provider_jobs SET last_checked_at = now() WHERE action_id = p_action_id;
    RETURN j.status;
  END IF;
  UPDATE fuzegate.provider_jobs SET status = v_status, last_checked_at = now()
   WHERE action_id = p_action_id;
  RETURN v_status;
END
$$;

------------------------------------------------------------------------------------------------
-- 4. Reconciliation: authoritative evidence resolves UNKNOWN (RECONCILER), never a resend
------------------------------------------------------------------------------------------------
-- Records the reconciliation receipt of an UNKNOWN action and moves it to RECONCILED as the
-- RECONCILER. The receipt body is the canonical OutcomeReceipt (source RECONCILIATION) and must
-- describe exactly this intent and action. The ledger is settled or released afterwards by the
-- broker (the reservation trigger requires this receipt). Idempotent.
CREATE FUNCTION fuzegate.record_reconciliation(
  p_intent_id text, p_outcome text, p_receipt_id text, p_receipt_body bytea)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i fuzegate.execution_intents%ROWTYPE;
  a fuzegate.actions%ROWTYPE;
  b jsonb;
  v_seq integer;
BEGIN
  IF p_outcome NOT IN ('SUCCEEDED', 'FAILED_NO_EFFECT') THEN
    RETURN 'OUTCOME_NOT_AUTHORITATIVE';
  END IF;
  SELECT * INTO i FROM fuzegate.execution_intents WHERE intent_id = p_intent_id;
  IF NOT FOUND THEN
    RETURN 'NO_INTENT';
  END IF;
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = i.action_id FOR UPDATE;
  IF EXISTS (SELECT 1 FROM fuzegate.outcome_receipts r
              WHERE r.action_id = i.action_id AND r.source = 'RECONCILIATION') THEN
    RETURN 'ALREADY_RECONCILED';
  END IF;
  IF a.state <> 'UNKNOWN' THEN
    RETURN 'NOT_UNKNOWN';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.executor_dispatches d WHERE d.intent_id = p_intent_id) THEN
    RETURN 'NOT_FENCED';
  END IF;
  b := convert_from(p_receipt_body, 'UTF8')::jsonb;
  IF b ->> 'receipt_id' IS DISTINCT FROM p_receipt_id
     OR b ->> 'intent_id' IS DISTINCT FROM p_intent_id
     OR b ->> 'action_id' IS DISTINCT FROM i.action_id
     OR b ->> 'action_digest' IS DISTINCT FROM a.action_digest
     OR b ->> 'tenant_id' IS DISTINCT FROM i.tenant_id
     OR b -> 'task' ->> 'task_id' IS DISTINCT FROM i.task_id
     OR (b -> 'task' ->> 'contract_version')::integer IS DISTINCT FROM i.contract_version
     OR b -> 'task' ->> 'contract_digest' IS DISTINCT FROM i.contract_digest
     OR (b ->> 'lifecycle_generation')::bigint IS DISTINCT FROM i.lifecycle_generation
     OR b ->> 'outcome' IS DISTINCT FROM p_outcome
     OR b ->> 'source' IS DISTINCT FROM 'RECONCILIATION' THEN
    RETURN 'RECEIPT_MISMATCH';
  END IF;
  INSERT INTO fuzegate.outcome_receipts (receipt_id, intent_id, action_id, tenant_id, task_id,
      contract_version, contract_digest, lifecycle_generation, outcome, source, recorded_at,
      canonical_body)
  VALUES (p_receipt_id, p_intent_id, i.action_id, i.tenant_id, i.task_id, i.contract_version,
          i.contract_digest, i.lifecycle_generation, p_outcome, 'RECONCILIATION',
          (b ->> 'recorded_at')::timestamptz, p_receipt_body);
  v_seq := COALESCE((SELECT max(h.seq) FROM fuzegate.action_state_history h
                      WHERE h.action_id = a.action_id), 0) + 1;
  UPDATE fuzegate.actions
     SET state = 'RECONCILED', state_version = state_version + 1, updated_at = now()
   WHERE action_id = a.action_id;
  INSERT INTO fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,
                                             reason_code, occurred_at)
  VALUES (a.action_id, v_seq, 'UNKNOWN', 'RECONCILED', 'RECONCILER',
          'RECONCILED_' || p_outcome, now());
  UPDATE fuzegate.provider_jobs
     SET status = CASE p_outcome WHEN 'SUCCEEDED' THEN 'SUCCEEDED' ELSE 'FAILED' END,
         last_checked_at = now()
   WHERE action_id = a.action_id AND status IN ('PENDING', 'OVERDUE');
  RETURN 'RECONCILED';
END
$$;

------------------------------------------------------------------------------------------------
-- 5. Response release, separate from the effect
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.action_responses (
  action_id            fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.actions (action_id),
  tenant_id            fuzegate.identifier NOT NULL,
  task_id              fuzegate.identifier NOT NULL,
  contract_version     integer NOT NULL,
  contract_digest      fuzegate.digest NOT NULL,
  lifecycle_generation bigint NOT NULL,
  release_status       text NOT NULL CHECK (release_status IN ('RELEASED', 'WITHHELD')),
  reason_code          text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  result_body          bytea,
  result_digest        fuzegate.digest,
  recorded_at          timestamptz NOT NULL DEFAULT now(),
  CHECK ((release_status = 'RELEASED') = (result_body IS NOT NULL)),
  CHECK ((result_body IS NULL) = (result_digest IS NULL)),
  CHECK (result_body IS NULL OR octet_length(result_body) <= 2048)
);
CREATE TRIGGER action_responses_append_only BEFORE UPDATE OR DELETE ON fuzegate.action_responses
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER action_responses_no_truncate BEFORE TRUNCATE ON fuzegate.action_responses
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

CREATE FUNCTION fuzegate.evidence_action_response() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id,
    'RESPONSE_' || NEW.release_status,
    fuzegate.evidence_action_fields(NEW.action_id)
      || fuzegate.evidence_task_binding(NEW.task_id, NEW.contract_version, NEW.contract_digest,
                                        NEW.lifecycle_generation)
      || jsonb_build_object(
      'release_status', NEW.release_status, 'result_digest', NEW.result_digest::text,
      'actor_type', fuzegate.evidence_service(), 'reason_code', NEW.reason_code));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_action_responses AFTER INSERT ON fuzegate.action_responses
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_action_response();

-- Releases or withholds the response of an action whose effect is established and settled. The
-- effect's state never changes here; a withheld response is final until a privileged
-- declassification (Phase 12), which this function does not offer. Idempotent.
CREATE FUNCTION fuzegate.release_action_response(
  p_action_id text, p_status text, p_reason text, p_result_body bytea)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  a fuzegate.actions%ROWTYPE;
  x fuzegate.action_responses%ROWTYPE;
  v_reservation text;
  v_success boolean;
BEGIN
  IF p_status NOT IN ('RELEASED', 'WITHHELD') THEN
    RAISE EXCEPTION 'fuzegate: unknown release status %', p_status USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = p_action_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'NO_ACTION';
  END IF;
  SELECT * INTO x FROM fuzegate.action_responses WHERE action_id = p_action_id;
  IF FOUND THEN
    RETURN 'ALREADY_' || x.release_status;
  END IF;
  v_success := a.state = 'SUCCEEDED'
    OR (a.state = 'RECONCILED' AND EXISTS (
          SELECT 1 FROM fuzegate.outcome_receipts r
           WHERE r.action_id = p_action_id AND r.source = 'RECONCILIATION'
             AND r.outcome = 'SUCCEEDED'));
  SELECT state INTO v_reservation FROM fuzegate.reservations WHERE action_id = p_action_id;
  IF NOT v_success OR v_reservation IS DISTINCT FROM 'SETTLED' THEN
    RETURN 'NOT_RELEASABLE';
  END IF;
  IF a.release_status = 'NOT_APPLICABLE' THEN
    UPDATE fuzegate.actions SET release_status = 'PENDING' WHERE action_id = p_action_id;
  END IF;
  UPDATE fuzegate.actions SET release_status = p_status WHERE action_id = p_action_id;
  INSERT INTO fuzegate.action_responses (action_id, tenant_id, task_id, contract_version,
      contract_digest, lifecycle_generation, release_status, reason_code, result_body,
      result_digest)
  VALUES (a.action_id, a.tenant_id, a.task_id, a.contract_version, a.contract_digest,
          a.lifecycle_generation, p_status, p_reason,
          CASE WHEN p_status = 'RELEASED' THEN p_result_body END,
          CASE WHEN p_status = 'RELEASED'
               THEN fuzegate.record_digest('fuzegate:action-result:v1', p_result_body) END);
  RETURN p_status;
END
$$;

------------------------------------------------------------------------------------------------
-- 6. A task's execution state, separate from its reconciliation status
------------------------------------------------------------------------------------------------
CREATE VIEW fuzegate.task_execution_status AS
SELECT t.tenant_id, t.task_id, t.root_task_id, t.lifecycle_state, t.lifecycle_generation,
       t.current_contract_version,
       t.lifecycle_state = 'ACTIVE' AS accepts_new_effects,
       count(a.action_id) FILTER (WHERE a.state IN ('PROPOSED', 'VALIDATED', 'AWAITING_APPROVAL',
                                                     'READY', 'RESERVED')) AS queued,
       count(a.action_id) FILTER (WHERE a.state = 'INTENT_COMMITTED') AS committed_unsent,
       count(a.action_id) FILTER (WHERE a.state IN ('DISPATCHING', 'CANCEL_REQUESTED')) AS in_flight,
       count(a.action_id) FILTER (WHERE a.state = 'UNKNOWN') AS unknown,
       count(a.action_id) FILTER (WHERE a.state IN ('SUCCEEDED', 'RECONCILED')) AS established,
       count(r.reservation_id) FILTER (WHERE r.state IN ('HELD', 'HELD_UNKNOWN')) AS holds,
       CASE WHEN count(a.action_id) FILTER (WHERE a.state IN ('INTENT_COMMITTED', 'DISPATCHING',
                                                              'CANCEL_REQUESTED', 'UNKNOWN')) > 0
                 OR count(r.reservation_id) FILTER (WHERE r.state = 'HELD_UNKNOWN') > 0
            THEN 'OUTSTANDING' ELSE 'SETTLED' END AS reconciliation_status
  FROM fuzegate.tasks t
  LEFT JOIN fuzegate.actions a ON a.task_id = t.task_id AND a.tenant_id = t.tenant_id
  LEFT JOIN fuzegate.reservations r ON r.action_id = a.action_id
 GROUP BY t.tenant_id, t.task_id, t.root_task_id, t.lifecycle_state, t.lifecycle_generation,
          t.current_contract_version;

------------------------------------------------------------------------------------------------
-- 6b. Successor tasks (Phase 10): sequential succession of a terminal lineage only
------------------------------------------------------------------------------------------------
-- The pilot still refuses delegated work, child runs and concurrent descendant tasks (V6). A task
-- whose root is another task is admitted only as a successor: the root exists in the same tenant
-- and every task of that lineage is terminal (COMPLETED, EXPIRED or REVOKED), so a lineage never
-- has two live tasks. The root row is locked, so two successors cannot both be admitted. The
-- successor keeps the root, so aggregate limits keyed by the root lineage carry over.
CREATE OR REPLACE FUNCTION fuzegate.check_task_lineage() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.root_task_id IS DISTINCT FROM NEW.task_id THEN
    PERFORM 1 FROM fuzegate.tasks r
     WHERE r.task_id = NEW.root_task_id AND r.tenant_id = NEW.tenant_id
       FOR UPDATE;
    IF NOT FOUND
       OR EXISTS (SELECT 1 FROM fuzegate.tasks t
                   WHERE t.root_task_id = NEW.root_task_id
                     AND t.lifecycle_state NOT IN ('COMPLETED', 'EXPIRED', 'REVOKED')) THEN
      RAISE EXCEPTION 'fuzegate: delegated or concurrent descendant tasks are not supported in the pilot'
        USING ERRCODE = 'feature_not_supported';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

------------------------------------------------------------------------------------------------
-- 7. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.provider_jobs, fuzegate.action_responses, fuzegate.resolved_actions
  FROM PUBLIC;
REVOKE ALL ON FUNCTION
  fuzegate.dispatch_refusal_is_permanent(text),
  fuzegate.record_provider_job(text, text, boolean, timestamptz),
  fuzegate.observe_provider_job(text, text),
  fuzegate.record_reconciliation(text, text, text, bytea),
  fuzegate.release_action_response(text, text, text, bytea)
  FROM PUBLIC;
REVOKE ALL ON fuzegate.task_execution_status FROM PUBLIC;

-- The broker's own Phase 10 steps: its decisions and the write-once action binding (the V2
-- trigger keeps the binding write-once; the V6 trigger keeps its transitions its own).
GRANT INSERT ON fuzegate.decisions TO fuzegate_broker;
GRANT SELECT ON fuzegate.decisions TO fuzegate_broker;
GRANT UPDATE (action_digest, task_id, contract_version, contract_digest, lifecycle_generation)
  ON fuzegate.actions TO fuzegate_broker;
GRANT SELECT ON fuzegate.provider_jobs, fuzegate.action_responses, fuzegate.task_execution_status
  TO fuzegate_broker;
GRANT SELECT, INSERT ON fuzegate.resolved_actions TO fuzegate_broker;
GRANT EXECUTE ON FUNCTION
  fuzegate.dispatch_refusal_is_permanent(text),
  fuzegate.record_provider_job(text, text, boolean, timestamptz),
  fuzegate.observe_provider_job(text, text),
  fuzegate.record_reconciliation(text, text, text, bytea),
  fuzegate.release_action_response(text, text, text, bytea)
  TO fuzegate_broker;
-- The executor records the job its provider accepted; it reads the permanence rule.
GRANT EXECUTE ON FUNCTION
  fuzegate.dispatch_refusal_is_permanent(text),
  fuzegate.record_provider_job(text, text, boolean, timestamptz)
  TO fuzegate_executor;
GRANT SELECT ON fuzegate.provider_jobs TO fuzegate_executor;
-- The control plane and the supervisor see execution and reconciliation status per task. The
-- control plane reads confirmed effects and their orders as completion evidence.
GRANT SELECT ON fuzegate.task_execution_status TO fuzegate_control, fuzegate_supervisor;
GRANT SELECT ON fuzegate.dispatch_outbox, fuzegate.side_effect_ledger TO fuzegate_control;
