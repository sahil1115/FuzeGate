-- FuzeGate V2 (Phase 2): persisted state-machine specification, Task Contract storage with a
-- separate lifecycle state/generation, and task-bound action records. Runs as fuzegate_migrator.
--
-- * Contract bodies are stored as RFC 8785 canonical bytes (bytea), never as jsonb, so the stored
--   bytes are exactly the bytes that were digested.
-- * The transition tables mirror dev.fuzegate.domain.action.ActionStateMachine and
--   dev.fuzegate.domain.task.TaskLifecycle; PersistedStateMachineIT proves they are identical.
-- * Triggers enforce transitions, generation increments and append-only history even for the
--   owning role. They are defence in depth, not a substitute for the Java checks.
-- * No runtime role is granted any privilege on these tables yet: services start using them in
--   Phases 3, 6, 7, 9 and 10, which grant exactly what they need.

------------------------------------------------------------------------------------------------
-- Shared helpers
------------------------------------------------------------------------------------------------
CREATE FUNCTION fuzegate.forbid_mutation() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'fuzegate: % on % is not allowed (append-only)', TG_OP, TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE DOMAIN fuzegate.digest AS text CHECK (VALUE ~ '^sha256:[0-9a-f]{64}$');
CREATE DOMAIN fuzegate.identifier AS text
  CHECK (VALUE ~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$');

------------------------------------------------------------------------------------------------
-- 1. Persisted state-machine specification
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.action_state_transitions (
  from_state         text NOT NULL,
  to_state           text NOT NULL,
  actor              text NOT NULL,
  guard              text NOT NULL,
  reservation_effect text NOT NULL,
  PRIMARY KEY (from_state, to_state, actor)
);

INSERT INTO fuzegate.action_state_transitions (from_state, to_state, actor, guard, reservation_effect) VALUES
  ('PROPOSED', 'VALIDATED', 'BROKER', 'NONE', 'NONE'),
  ('PROPOSED', 'DENIED', 'BROKER', 'NONE', 'NONE'),
  ('VALIDATED', 'AWAITING_APPROVAL', 'BROKER', 'NONE', 'NONE'),
  ('VALIDATED', 'READY', 'BROKER', 'NONE', 'NONE'),
  ('VALIDATED', 'DENIED', 'BROKER', 'NONE', 'NONE'),
  ('AWAITING_APPROVAL', 'READY', 'BROKER', 'NONE', 'NONE'),
  ('AWAITING_APPROVAL', 'DENIED', 'BROKER', 'NONE', 'NONE'),
  ('AWAITING_APPROVAL', 'DENIED', 'APPROVAL_SERVICE', 'NONE', 'NONE'),
  ('AWAITING_APPROVAL', 'DENIED', 'EXPIRY_TIMER', 'NONE', 'NONE'),
  ('AWAITING_APPROVAL', 'CANCELLED', 'BROKER', 'NONE', 'NONE'),
  ('AWAITING_APPROVAL', 'CANCELLED', 'SUPERVISOR', 'NONE', 'NONE'),
  ('READY', 'RESERVED', 'BROKER', 'NONE', 'HOLD'),
  ('READY', 'DENIED', 'BROKER', 'NONE', 'NONE'),
  ('READY', 'CANCELLED', 'BROKER', 'NONE', 'NONE'),
  ('READY', 'CANCELLED', 'SUPERVISOR', 'NONE', 'NONE'),
  ('READY', 'CANCELLED', 'EXPIRY_TIMER', 'NONE', 'NONE'),
  ('RESERVED', 'INTENT_COMMITTED', 'BROKER', 'NONE', 'NONE'),
  ('RESERVED', 'DENIED', 'BROKER', 'NONE', 'RELEASE'),
  ('RESERVED', 'CANCELLED', 'BROKER', 'NONE', 'RELEASE'),
  ('RESERVED', 'CANCELLED', 'SUPERVISOR', 'NONE', 'RELEASE'),
  ('RESERVED', 'CANCELLED', 'EXPIRY_TIMER', 'NONE', 'RELEASE'),
  ('INTENT_COMMITTED', 'DISPATCHING', 'EXECUTOR', 'DISPATCH_PERMITTED_AND_FENCED', 'NONE'),
  ('INTENT_COMMITTED', 'CANCELLED', 'BROKER', 'NO_EFFECT_ESTABLISHED', 'RELEASE'),
  ('INTENT_COMMITTED', 'CANCELLED', 'SUPERVISOR', 'NO_EFFECT_ESTABLISHED', 'RELEASE'),
  ('DISPATCHING', 'SUCCEEDED', 'EXECUTOR', 'NONE', 'SETTLE'),
  ('DISPATCHING', 'FAILED_NO_EFFECT', 'EXECUTOR', 'NO_EFFECT_ESTABLISHED', 'RELEASE'),
  ('DISPATCHING', 'UNKNOWN', 'EXECUTOR', 'NONE', 'HOLD_UNKNOWN'),
  ('DISPATCHING', 'UNKNOWN', 'RECONCILER', 'NONE', 'HOLD_UNKNOWN'),
  ('DISPATCHING', 'CANCEL_REQUESTED', 'BROKER', 'NONE', 'NONE'),
  ('DISPATCHING', 'CANCEL_REQUESTED', 'SUPERVISOR', 'NONE', 'NONE'),
  ('CANCEL_REQUESTED', 'CANCELLED', 'EXECUTOR', 'NO_EFFECT_ESTABLISHED', 'RELEASE'),
  ('CANCEL_REQUESTED', 'CANCELLED', 'RECONCILER', 'NO_EFFECT_ESTABLISHED', 'RELEASE'),
  ('CANCEL_REQUESTED', 'CANCELLED', 'BROKER', 'NO_EFFECT_ESTABLISHED', 'RELEASE'),
  ('CANCEL_REQUESTED', 'SUCCEEDED', 'EXECUTOR', 'NONE', 'SETTLE'),
  ('CANCEL_REQUESTED', 'SUCCEEDED', 'RECONCILER', 'NONE', 'SETTLE'),
  ('CANCEL_REQUESTED', 'FAILED_NO_EFFECT', 'EXECUTOR', 'NO_EFFECT_ESTABLISHED', 'RELEASE'),
  ('CANCEL_REQUESTED', 'FAILED_NO_EFFECT', 'RECONCILER', 'NO_EFFECT_ESTABLISHED', 'RELEASE'),
  ('CANCEL_REQUESTED', 'UNKNOWN', 'EXECUTOR', 'NONE', 'HOLD_UNKNOWN'),
  ('CANCEL_REQUESTED', 'UNKNOWN', 'RECONCILER', 'NONE', 'HOLD_UNKNOWN'),
  ('UNKNOWN', 'RECONCILED', 'RECONCILER', 'AUTHORITATIVE_EVIDENCE', 'RESOLVE');

-- from_state 'NONE' denotes creation.
CREATE TABLE fuzegate.task_lifecycle_transitions (
  from_state  text NOT NULL,
  to_state    text NOT NULL,
  actor       text NOT NULL,
  requirement text NOT NULL,
  PRIMARY KEY (from_state, to_state, actor)
);

INSERT INTO fuzegate.task_lifecycle_transitions (from_state, to_state, actor, requirement) VALUES
  ('NONE', 'DRAFT', 'MODEL', 'NONE'),
  ('NONE', 'DRAFT', 'AGENT', 'NONE'),
  ('NONE', 'DRAFT', 'TRUSTED_WORKFLOW', 'NONE'),
  ('NONE', 'DRAFT', 'AUTHORIZED_HUMAN', 'NONE'),
  ('DRAFT', 'ACTIVE', 'TRUSTED_WORKFLOW', 'ACTIVATION_AUTHORIZED'),
  ('DRAFT', 'ACTIVE', 'AUTHORIZED_HUMAN', 'ACTIVATION_AUTHORIZED'),
  ('DRAFT', 'REVOKED', 'TRUSTED_WORKFLOW', 'NONE'),
  ('DRAFT', 'REVOKED', 'AUTHORIZED_HUMAN', 'NONE'),
  ('DRAFT', 'REVOKED', 'POLICY', 'NONE'),
  ('DRAFT', 'REVOKED', 'SUPERVISOR', 'NONE'),
  ('DRAFT', 'EXPIRED', 'SYSTEM_CLOCK', 'TRUSTED_TIME'),
  ('ACTIVE', 'PAUSED', 'AUTHORIZED_HUMAN', 'NONE'),
  ('ACTIVE', 'PAUSED', 'SUPERVISOR', 'NONE'),
  ('ACTIVE', 'PAUSED', 'POLICY', 'NONE'),
  ('PAUSED', 'ACTIVE', 'AUTHORIZED_HUMAN', 'AUTHORIZED_AND_FRESHLY_VALIDATED'),
  ('PAUSED', 'ACTIVE', 'TRUSTED_WORKFLOW', 'AUTHORIZED_AND_FRESHLY_VALIDATED'),
  ('ACTIVE', 'COMPLETED', 'TRUSTED_WORKFLOW', 'TRUSTED_COMPLETION_EVIDENCE'),
  ('ACTIVE', 'COMPLETED', 'AUTHORIZED_HUMAN', 'NONE'),
  ('PAUSED', 'COMPLETED', 'TRUSTED_WORKFLOW', 'TRUSTED_COMPLETION_EVIDENCE'),
  ('PAUSED', 'COMPLETED', 'AUTHORIZED_HUMAN', 'NONE'),
  ('ACTIVE', 'EXPIRED', 'SYSTEM_CLOCK', 'TRUSTED_TIME'),
  ('PAUSED', 'EXPIRED', 'SYSTEM_CLOCK', 'TRUSTED_TIME'),
  ('ACTIVE', 'REVOKED', 'AUTHORIZED_HUMAN', 'NONE'),
  ('ACTIVE', 'REVOKED', 'SUPERVISOR', 'NONE'),
  ('ACTIVE', 'REVOKED', 'POLICY', 'NONE'),
  ('PAUSED', 'REVOKED', 'AUTHORIZED_HUMAN', 'NONE'),
  ('PAUSED', 'REVOKED', 'SUPERVISOR', 'NONE'),
  ('PAUSED', 'REVOKED', 'POLICY', 'NONE');

CREATE TRIGGER action_state_transitions_immutable
  BEFORE UPDATE OR DELETE ON fuzegate.action_state_transitions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER task_lifecycle_transitions_immutable
  BEFORE UPDATE OR DELETE ON fuzegate.task_lifecycle_transitions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 2. Task Contracts: immutable versions, separate current lifecycle state
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.task_contract_versions (
  task_id          fuzegate.identifier NOT NULL,
  contract_version integer NOT NULL CHECK (contract_version >= 1),
  tenant_id        fuzegate.identifier NOT NULL,
  contract_digest  fuzegate.digest NOT NULL,
  schema_version   text NOT NULL,
  environment      text NOT NULL CHECK (environment IN ('SANDBOX', 'STAGING', 'PRODUCTION')),
  canonical_body   bytea NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (task_id, contract_version),
  UNIQUE (tenant_id, task_id, contract_version)
);
CREATE TRIGGER task_contract_versions_append_only
  BEFORE UPDATE OR DELETE ON fuzegate.task_contract_versions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.tasks (
  task_id                  fuzegate.identifier PRIMARY KEY,
  tenant_id                fuzegate.identifier NOT NULL,
  root_task_id             fuzegate.identifier NOT NULL,
  current_contract_version integer NOT NULL,
  lifecycle_state          text NOT NULL
    CHECK (lifecycle_state IN ('DRAFT', 'ACTIVE', 'PAUSED', 'COMPLETED', 'EXPIRED', 'REVOKED')),
  lifecycle_generation     bigint NOT NULL CHECK (lifecycle_generation >= 1),
  updated_at               timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, task_id),
  FOREIGN KEY (tenant_id, task_id, current_contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);

CREATE FUNCTION fuzegate.check_task_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.task_id <> OLD.task_id OR NEW.tenant_id <> OLD.tenant_id
     OR NEW.root_task_id <> OLD.root_task_id THEN
    RAISE EXCEPTION 'fuzegate: task identity, tenant and lineage are immutable'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.lifecycle_state IN ('COMPLETED', 'EXPIRED', 'REVOKED') THEN
    RAISE EXCEPTION 'fuzegate: terminal task % cannot change', OLD.task_id
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.lifecycle_state <> OLD.lifecycle_state THEN
    IF NOT EXISTS (SELECT 1 FROM fuzegate.task_lifecycle_transitions t
                   WHERE t.from_state = OLD.lifecycle_state AND t.to_state = NEW.lifecycle_state) THEN
      RAISE EXCEPTION 'fuzegate: task transition % -> % not allowed', OLD.lifecycle_state, NEW.lifecycle_state
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  IF NEW.current_contract_version <> OLD.current_contract_version
     AND NEW.current_contract_version <> OLD.current_contract_version + 1 THEN
    RAISE EXCEPTION 'fuzegate: contract versions advance by exactly one'
      USING ERRCODE = 'check_violation';
  END IF;
  IF (NEW.lifecycle_state <> OLD.lifecycle_state
      OR NEW.current_contract_version <> OLD.current_contract_version)
     AND NEW.lifecycle_generation <> OLD.lifecycle_generation + 1 THEN
    RAISE EXCEPTION 'fuzegate: every lifecycle or version change increments the generation by one'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.lifecycle_state = OLD.lifecycle_state
     AND NEW.current_contract_version = OLD.current_contract_version
     AND NEW.lifecycle_generation <> OLD.lifecycle_generation THEN
    RAISE EXCEPTION 'fuzegate: the generation changes only with a lifecycle or version change'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER tasks_guarded_update BEFORE UPDATE ON fuzegate.tasks
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_task_update();
CREATE TRIGGER tasks_no_delete BEFORE DELETE ON fuzegate.tasks
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE FUNCTION fuzegate.check_task_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.lifecycle_state IS DISTINCT FROM 'DRAFT' OR NEW.lifecycle_generation IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'fuzegate: tasks are created as DRAFT at generation 1'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER tasks_created_as_draft BEFORE INSERT ON fuzegate.tasks
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_task_insert();

CREATE TABLE fuzegate.task_lifecycle_events (
  event_id         fuzegate.identifier PRIMARY KEY,
  tenant_id        fuzegate.identifier NOT NULL,
  task_id          fuzegate.identifier NOT NULL,
  contract_version integer NOT NULL,
  from_state       text,
  to_state         text NOT NULL,
  from_generation  bigint NOT NULL CHECK (from_generation >= 0),
  to_generation    bigint NOT NULL,
  actor_type       text NOT NULL,
  actor_id         fuzegate.identifier,
  reason_code      text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  evidence_ref     fuzegate.identifier,
  occurred_at      timestamptz NOT NULL,
  canonical_body   bytea NOT NULL,
  CHECK (to_generation = from_generation + 1),
  CHECK ((from_state IS NULL) = (from_generation = 0)),
  UNIQUE (task_id, to_generation),
  FOREIGN KEY (tenant_id, task_id) REFERENCES fuzegate.tasks (tenant_id, task_id)
);

CREATE FUNCTION fuzegate.check_task_event() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM fuzegate.task_lifecycle_transitions t
                 WHERE t.from_state = COALESCE(NEW.from_state, 'NONE')
                   AND t.to_state = NEW.to_state
                   AND t.actor = NEW.actor_type) THEN
    RAISE EXCEPTION 'fuzegate: actor % may not move a task % -> %',
      NEW.actor_type, COALESCE(NEW.from_state, 'NONE'), NEW.to_state
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER task_lifecycle_events_permitted BEFORE INSERT ON fuzegate.task_lifecycle_events
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_task_event();
CREATE TRIGGER task_lifecycle_events_append_only
  BEFORE UPDATE OR DELETE ON fuzegate.task_lifecycle_events
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.task_bindings (
  binding_id           fuzegate.identifier PRIMARY KEY,
  tenant_id            fuzegate.identifier NOT NULL,
  task_id              fuzegate.identifier NOT NULL,
  workload_id          fuzegate.identifier NOT NULL,
  run_id               fuzegate.identifier NOT NULL,
  initiating_principal fuzegate.identifier NOT NULL,
  environment          text NOT NULL CHECK (environment IN ('SANDBOX', 'STAGING', 'PRODUCTION')),
  bound_by_type        text NOT NULL CHECK (bound_by_type IN ('TRUSTED_WORKFLOW', 'AUTHORIZED_HUMAN')),
  bound_by_id          fuzegate.identifier NOT NULL,
  bound_at             timestamptz NOT NULL,
  expires_at           timestamptz,
  revoked_at           timestamptz,
  canonical_body       bytea NOT NULL,
  UNIQUE (task_id, workload_id, run_id),
  FOREIGN KEY (tenant_id, task_id) REFERENCES fuzegate.tasks (tenant_id, task_id)
);

CREATE FUNCTION fuzegate.check_binding_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL
     OR (NEW.binding_id, NEW.tenant_id, NEW.task_id, NEW.workload_id, NEW.run_id,
         NEW.initiating_principal, NEW.environment, NEW.bound_by_type, NEW.bound_by_id,
         NEW.bound_at, NEW.expires_at, NEW.canonical_body)
        IS DISTINCT FROM
        (OLD.binding_id, OLD.tenant_id, OLD.task_id, OLD.workload_id, OLD.run_id,
         OLD.initiating_principal, OLD.environment, OLD.bound_by_type, OLD.bound_by_id,
         OLD.bound_at, OLD.expires_at, OLD.canonical_body) THEN
    RAISE EXCEPTION 'fuzegate: a binding can only be revoked, once'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER task_bindings_revoke_only BEFORE UPDATE ON fuzegate.task_bindings
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_binding_update();
CREATE TRIGGER task_bindings_no_delete BEFORE DELETE ON fuzegate.task_bindings
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.task_change_requests (
  change_id                 fuzegate.identifier PRIMARY KEY,
  tenant_id                 fuzegate.identifier NOT NULL,
  task_id                   fuzegate.identifier NOT NULL,
  base_contract_version     integer NOT NULL,
  base_contract_digest      fuzegate.digest NOT NULL,
  base_lifecycle_generation bigint NOT NULL,
  proposed_contract_digest  fuzegate.digest NOT NULL,
  requested_by_type         text NOT NULL,
  status                    text NOT NULL
    CHECK (status IN ('PROPOSED', 'APPROVED', 'REJECTED', 'SUPERSEDED', 'WITHDRAWN')),
  created_at                timestamptz NOT NULL,
  canonical_body            bytea NOT NULL,
  FOREIGN KEY (tenant_id, task_id, base_contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);

------------------------------------------------------------------------------------------------
-- 3. Actions and their task-bound records
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.actions (
  action_id            fuzegate.identifier PRIMARY KEY,
  tenant_id            fuzegate.identifier NOT NULL,
  operation            text NOT NULL CHECK (operation IN ('support.read', 'refund.create', 'customer.reply')),
  request_id           fuzegate.identifier NOT NULL,
  idempotency_key      fuzegate.identifier NOT NULL,
  request_digest       fuzegate.digest NOT NULL,
  action_digest        fuzegate.digest,
  task_id              fuzegate.identifier,
  contract_version     integer,
  contract_digest      fuzegate.digest,
  lifecycle_generation bigint,
  state                text NOT NULL CHECK (state IN ('PROPOSED', 'VALIDATED', 'DENIED',
                         'AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED', 'DISPATCHING',
                         'SUCCEEDED', 'FAILED_NO_EFFECT', 'UNKNOWN', 'CANCEL_REQUESTED', 'CANCELLED',
                         'RECONCILED')),
  release_status       text NOT NULL DEFAULT 'NOT_APPLICABLE'
    CHECK (release_status IN ('NOT_APPLICABLE', 'PENDING', 'RELEASED', 'WITHHELD')),
  state_version        bigint NOT NULL DEFAULT 1,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, operation, idempotency_key),
  -- Beyond PROPOSED/DENIED an action is always resolved and bound to a trusted task version.
  CHECK (state IN ('PROPOSED', 'DENIED')
         OR (action_digest IS NOT NULL AND task_id IS NOT NULL AND contract_version IS NOT NULL
             AND contract_digest IS NOT NULL AND lifecycle_generation IS NOT NULL)),
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);

CREATE FUNCTION fuzegate.check_action_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.state IS DISTINCT FROM 'PROPOSED' OR NEW.state_version IS DISTINCT FROM 1 THEN
    RAISE EXCEPTION 'fuzegate: actions are created as PROPOSED at state_version 1'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER actions_created_as_proposed BEFORE INSERT ON fuzegate.actions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_action_insert();

CREATE FUNCTION fuzegate.check_action_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.action_id, NEW.tenant_id, NEW.operation, NEW.request_id, NEW.idempotency_key,
      NEW.request_digest, NEW.created_at)
     IS DISTINCT FROM
     (OLD.action_id, OLD.tenant_id, OLD.operation, OLD.request_id, OLD.idempotency_key,
      OLD.request_digest, OLD.created_at) THEN
    RAISE EXCEPTION 'fuzegate: action identity and request are immutable'
      USING ERRCODE = 'check_violation';
  END IF;
  -- The resolved action and its task binding are written once and never rebound.
  IF (OLD.action_digest IS NOT NULL AND NEW.action_digest IS DISTINCT FROM OLD.action_digest)
     OR (OLD.task_id IS NOT NULL AND
         (NEW.task_id, NEW.contract_version, NEW.contract_digest, NEW.lifecycle_generation)
         IS DISTINCT FROM
         (OLD.task_id, OLD.contract_version, OLD.contract_digest, OLD.lifecycle_generation)) THEN
    RAISE EXCEPTION 'fuzegate: action digest and task binding are write-once'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.state <> OLD.state THEN
    IF NOT EXISTS (SELECT 1 FROM fuzegate.action_state_transitions t
                   WHERE t.from_state = OLD.state AND t.to_state = NEW.state) THEN
      RAISE EXCEPTION 'fuzegate: action transition % -> % not allowed', OLD.state, NEW.state
        USING ERRCODE = 'check_violation';
    END IF;
    IF NEW.state_version <> OLD.state_version + 1 THEN
      RAISE EXCEPTION 'fuzegate: state_version must increment with each transition'
        USING ERRCODE = 'check_violation';
    END IF;
  ELSIF NEW.state_version <> OLD.state_version THEN
    RAISE EXCEPTION 'fuzegate: state_version changes only with a transition'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.release_status <> OLD.release_status THEN
    IF NOT ((OLD.release_status = 'NOT_APPLICABLE' AND NEW.release_status = 'PENDING'
             AND NEW.state IN ('SUCCEEDED', 'RECONCILED'))
            OR (OLD.release_status = 'PENDING' AND NEW.release_status IN ('RELEASED', 'WITHHELD'))
            OR (OLD.release_status = 'WITHHELD' AND NEW.release_status = 'RELEASED')) THEN
      RAISE EXCEPTION 'fuzegate: release status % -> % not allowed', OLD.release_status, NEW.release_status
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER actions_guarded_update BEFORE UPDATE ON fuzegate.actions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_action_update();
CREATE TRIGGER actions_no_delete BEFORE DELETE ON fuzegate.actions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.action_state_history (
  action_id   fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  seq         bigint NOT NULL CHECK (seq >= 1),
  from_state  text NOT NULL,
  to_state    text NOT NULL,
  actor       text NOT NULL,
  reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  occurred_at timestamptz NOT NULL,
  PRIMARY KEY (action_id, seq),
  FOREIGN KEY (from_state, to_state, actor)
    REFERENCES fuzegate.action_state_transitions (from_state, to_state, actor)
);
CREATE TRIGGER action_state_history_append_only
  BEFORE UPDATE OR DELETE ON fuzegate.action_state_history
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

-- Every trusted record below binds the task id, immutable contract version/digest and, where it
-- applies, the lifecycle generation (TINV-11). canonical_body holds the RFC 8785 bytes.
CREATE TABLE fuzegate.decisions (
  decision_id          fuzegate.identifier PRIMARY KEY,
  action_id            fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  tenant_id            fuzegate.identifier NOT NULL,
  action_digest        fuzegate.digest NOT NULL,
  task_id              fuzegate.identifier NOT NULL,
  contract_version     integer NOT NULL,
  contract_digest      fuzegate.digest NOT NULL,
  lifecycle_generation bigint NOT NULL,
  outcome              text NOT NULL CHECK (outcome IN ('ALLOW', 'DENY', 'REQUIRE_APPROVAL')),
  evaluated_at         timestamptz NOT NULL,
  canonical_body       bytea NOT NULL,
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);
CREATE TRIGGER decisions_append_only BEFORE UPDATE OR DELETE ON fuzegate.decisions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.approval_grants (
  grant_id              fuzegate.identifier PRIMARY KEY,
  action_id             fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  tenant_id             fuzegate.identifier NOT NULL,
  task_id               fuzegate.identifier NOT NULL,
  contract_version      integer NOT NULL,
  contract_digest       fuzegate.digest NOT NULL,
  lifecycle_generation  bigint NOT NULL,
  envelope_digest       fuzegate.digest NOT NULL,
  payload_digest        fuzegate.digest NOT NULL UNIQUE,
  expires_at            timestamptz NOT NULL,
  consumed_by_intent_id fuzegate.identifier,
  canonical_body        bytea NOT NULL,
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);

CREATE FUNCTION fuzegate.check_grant_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.consumed_by_intent_id IS NOT NULL OR NEW.consumed_by_intent_id IS NULL
     OR (NEW.grant_id, NEW.action_id, NEW.tenant_id, NEW.task_id, NEW.contract_version,
         NEW.contract_digest, NEW.lifecycle_generation, NEW.envelope_digest, NEW.payload_digest,
         NEW.expires_at, NEW.canonical_body)
        IS DISTINCT FROM
        (OLD.grant_id, OLD.action_id, OLD.tenant_id, OLD.task_id, OLD.contract_version,
         OLD.contract_digest, OLD.lifecycle_generation, OLD.envelope_digest, OLD.payload_digest,
         OLD.expires_at, OLD.canonical_body) THEN
    RAISE EXCEPTION 'fuzegate: a grant can only be consumed, once'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER approval_grants_consume_once BEFORE UPDATE ON fuzegate.approval_grants
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_grant_update();
CREATE TRIGGER approval_grants_no_delete BEFORE DELETE ON fuzegate.approval_grants
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.reservations (
  reservation_id   fuzegate.identifier PRIMARY KEY,
  action_id        fuzegate.identifier NOT NULL UNIQUE REFERENCES fuzegate.actions (action_id),
  tenant_id        fuzegate.identifier NOT NULL,
  task_id          fuzegate.identifier NOT NULL,
  contract_version integer NOT NULL,
  contract_digest  fuzegate.digest NOT NULL,
  root_task_id     fuzegate.identifier NOT NULL,
  state            text NOT NULL CHECK (state IN ('HELD', 'HELD_UNKNOWN', 'SETTLED', 'RELEASED')),
  expires_at       timestamptz NOT NULL,
  canonical_body   bytea NOT NULL,
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);

CREATE FUNCTION fuzegate.check_reservation_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.reservation_id, NEW.action_id, NEW.tenant_id, NEW.task_id, NEW.contract_version,
      NEW.contract_digest, NEW.root_task_id, NEW.expires_at, NEW.canonical_body)
     IS DISTINCT FROM
     (OLD.reservation_id, OLD.action_id, OLD.tenant_id, OLD.task_id, OLD.contract_version,
      OLD.contract_digest, OLD.root_task_id, OLD.expires_at, OLD.canonical_body) THEN
    RAISE EXCEPTION 'fuzegate: only a reservation''s state may change'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NOT ((OLD.state = 'HELD' AND NEW.state IN ('HELD_UNKNOWN', 'SETTLED', 'RELEASED'))
          OR (OLD.state = 'HELD_UNKNOWN' AND NEW.state IN ('SETTLED', 'RELEASED'))) THEN
    RAISE EXCEPTION 'fuzegate: reservation % -> % not allowed', OLD.state, NEW.state
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER reservations_guarded_update BEFORE UPDATE ON fuzegate.reservations
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_reservation_update();
CREATE TRIGGER reservations_no_delete BEFORE DELETE ON fuzegate.reservations
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.execution_intents (
  intent_id                fuzegate.identifier PRIMARY KEY,
  action_id                fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  attempt_number           integer NOT NULL CHECK (attempt_number BETWEEN 1 AND 16),
  tenant_id                fuzegate.identifier NOT NULL,
  task_id                  fuzegate.identifier NOT NULL,
  contract_version         integer NOT NULL,
  contract_digest          fuzegate.digest NOT NULL,
  lifecycle_generation     bigint NOT NULL,
  envelope_digest          fuzegate.digest NOT NULL,
  reservation_id           fuzegate.identifier NOT NULL REFERENCES fuzegate.reservations (reservation_id),
  grant_id                 fuzegate.identifier REFERENCES fuzegate.approval_grants (grant_id),
  provider_idempotency_key fuzegate.identifier NOT NULL,
  committed_at             timestamptz NOT NULL,
  canonical_body           bytea NOT NULL,
  UNIQUE (action_id, attempt_number),
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);
CREATE TRIGGER execution_intents_append_only BEFORE UPDATE OR DELETE ON fuzegate.execution_intents
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.outcome_receipts (
  receipt_id           fuzegate.identifier PRIMARY KEY,
  intent_id            fuzegate.identifier NOT NULL REFERENCES fuzegate.execution_intents (intent_id),
  action_id            fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  tenant_id            fuzegate.identifier NOT NULL,
  task_id              fuzegate.identifier NOT NULL,
  contract_version     integer NOT NULL,
  contract_digest      fuzegate.digest NOT NULL,
  lifecycle_generation bigint NOT NULL,
  outcome              text NOT NULL CHECK (outcome IN ('SUCCEEDED', 'FAILED_NO_EFFECT', 'UNKNOWN')),
  source               text NOT NULL
    CHECK (source IN ('PROVIDER_RESPONSE', 'RECONCILIATION', 'EXECUTOR_PRE_SEND_CHECK')),
  recorded_at          timestamptz NOT NULL,
  canonical_body       bytea NOT NULL,
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);
CREATE TRIGGER outcome_receipts_append_only BEFORE UPDATE OR DELETE ON fuzegate.outcome_receipts
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.durable_effects (
  effect_id        fuzegate.identifier PRIMARY KEY,
  tenant_id        fuzegate.identifier NOT NULL,
  task_id          fuzegate.identifier NOT NULL,
  contract_version integer NOT NULL,
  contract_digest  fuzegate.digest NOT NULL,
  root_task_id     fuzegate.identifier NOT NULL,
  action_id        fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  receipt_id       fuzegate.identifier NOT NULL REFERENCES fuzegate.outcome_receipts (receipt_id),
  effect_class     text NOT NULL,
  status           text NOT NULL CHECK (status IN ('CONFIRMED', 'UNKNOWN', 'CONFIRMED_NONE')),
  recorded_at      timestamptz NOT NULL,
  canonical_body   bytea NOT NULL,
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);

CREATE FUNCTION fuzegate.check_effect_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.effect_id, NEW.tenant_id, NEW.task_id, NEW.contract_version, NEW.contract_digest,
      NEW.root_task_id, NEW.action_id, NEW.receipt_id, NEW.effect_class, NEW.recorded_at,
      NEW.canonical_body)
     IS DISTINCT FROM
     (OLD.effect_id, OLD.tenant_id, OLD.task_id, OLD.contract_version, OLD.contract_digest,
      OLD.root_task_id, OLD.action_id, OLD.receipt_id, OLD.effect_class, OLD.recorded_at,
      OLD.canonical_body) THEN
    RAISE EXCEPTION 'fuzegate: only an effect''s status may change'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NOT (OLD.status = 'UNKNOWN' AND NEW.status IN ('CONFIRMED', 'CONFIRMED_NONE')) THEN
    RAISE EXCEPTION 'fuzegate: effect status % -> % not allowed', OLD.status, NEW.status
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER durable_effects_guarded_update BEFORE UPDATE ON fuzegate.durable_effects
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_effect_update();
CREATE TRIGGER durable_effects_no_delete BEFORE DELETE ON fuzegate.durable_effects
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

-- Runtime roles keep only USAGE on the schema and SELECT on migration history (V1): no table
-- privileges in Phase 2.
REVOKE ALL ON ALL TABLES IN SCHEMA fuzegate FROM PUBLIC;
