-- FuzeGate V9 (Phase 7): exact-action approvals, signed single-use grants bound to one durable
-- execution attempt, and trusted task administration (templates, drafts, activation and change
-- review, version publication). Runs as fuzegate_migrator.
--
-- * fuzegate_control is the control plane's runtime role (bootstrap roles.sql). It acts on actions
--   only as APPROVAL_SERVICE (deny or cancel a pending approval), never as the broker.
-- * The database repeats the approval rules the Java service applies: an approver votes once, with
--   a mapped human identity in the request's tenant, holding the approver role where required, with
--   MFA where required, never approving their own request when separation of duties applies; a
--   request is APPROVED only with enough distinct approvals and no deny; a grant is inserted only
--   for an APPROVED request, with exactly the approving voters, for the task version still current.
-- * A grant is consumed only through fuzegate.claim_approval_grant, which binds it atomically to one
--   durable execution attempt. A crashed consumer that retries with the same attempt id reuses that
--   attempt; any other attempt is refused. Consumed and revoked are mutually exclusive.
-- * Lock order everywhere: tasks, then approval requests, then grants (no deadlock between a
--   version publication, an approval decision and a claim).
-- * Task versions change only with an approved change request (expansions only after their review
--   delay); activation and resumption by the control role need an approving review or a registered
--   trusted workflow. Budgets, reservations (including UNKNOWN holds) and history are untouched.

------------------------------------------------------------------------------------------------
-- 0. Control runtime role and actor
------------------------------------------------------------------------------------------------
GRANT USAGE ON SCHEMA fuzegate TO fuzegate_control;
GRANT SELECT ON TABLE fuzegate.flyway_schema_history TO fuzegate_control;

CREATE OR REPLACE FUNCTION fuzegate.runtime_actors() RETURNS text[]
LANGUAGE sql STABLE AS $$
  SELECT CASE current_user
    WHEN 'fuzegate_broker' THEN ARRAY['BROKER', 'EXPIRY_TIMER']
    WHEN 'fuzegate_executor' THEN ARRAY['EXECUTOR']
    WHEN 'fuzegate_supervisor' THEN ARRAY['SUPERVISOR']
    WHEN 'fuzegate_control' THEN ARRAY['APPROVAL_SERVICE']
    ELSE NULL
  END
$$;

-- The requester may withdraw a pending approval through the control plane (mirrors
-- dev.fuzegate.domain.action.ActionStateMachine).
INSERT INTO fuzegate.action_state_transitions (from_state, to_state, actor, guard, reservation_effect)
VALUES ('AWAITING_APPROVAL', 'CANCELLED', 'APPROVAL_SERVICE', 'NONE', 'NONE');

-- Canonical-record digest in SQL: 'sha256:' || hex(SHA-256(tag || 0x0A || canonical bytes)).
CREATE FUNCTION fuzegate.record_digest(tag text, body bytea) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT 'sha256:' || encode(sha256(convert_to(tag, 'UTF8') || '\x0a'::bytea || body), 'hex')
$$;

------------------------------------------------------------------------------------------------
-- 1. Human identities, control roles and trusted workflows (administrator-maintained registry)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.human_identities (
  issuer       text NOT NULL CHECK (issuer ~ '^https?://[\x21-\x7e]{1,255}$'),
  subject      text NOT NULL CHECK (subject ~ '^[\x21-\x7e]{1,128}$'),
  tenant_id    fuzegate.identifier NOT NULL,
  principal_id fuzegate.identifier NOT NULL,
  status       text NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (issuer, subject),
  UNIQUE (issuer, subject, tenant_id, principal_id),
  FOREIGN KEY (tenant_id, principal_id) REFERENCES fuzegate.principals (tenant_id, principal_id)
);
CREATE TRIGGER human_identities_no_delete BEFORE DELETE ON fuzegate.human_identities
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.control_roles (
  tenant_id    fuzegate.identifier NOT NULL,
  principal_id fuzegate.identifier NOT NULL,
  role         text NOT NULL
    CHECK (role IN ('ACTION_APPROVER', 'TASK_ACTIVATOR', 'TASK_CHANGE_REVIEWER')),
  operation    text NOT NULL CHECK (operation IN ('support.read', 'refund.create',
                                                  'customer.reply', 'model.generate', '-')),
  granted_at   timestamptz NOT NULL DEFAULT now(),
  revoked_at   timestamptz,
  PRIMARY KEY (tenant_id, principal_id, role, operation),
  CHECK ((role = 'ACTION_APPROVER') = (operation <> '-')),
  FOREIGN KEY (tenant_id, principal_id) REFERENCES fuzegate.principals (tenant_id, principal_id)
);
CREATE TRIGGER control_roles_no_delete BEFORE DELETE ON fuzegate.control_roles
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE FUNCTION fuzegate.holds_control_role(
  p_tenant text, p_principal text, p_role text, p_operation text) RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (SELECT 1 FROM fuzegate.control_roles r
                 WHERE r.tenant_id = p_tenant AND r.principal_id = p_principal
                   AND r.role = p_role AND r.operation = p_operation AND r.revoked_at IS NULL)
     AND EXISTS (SELECT 1 FROM fuzegate.principals p
                 WHERE p.tenant_id = p_tenant AND p.principal_id = p_principal
                   AND p.status = 'ACTIVE')
$$;

CREATE TABLE fuzegate.trusted_workflows (
  tenant_id        fuzegate.identifier NOT NULL,
  workflow_id      fuzegate.identifier NOT NULL,
  template_id      fuzegate.identifier NOT NULL,
  template_version integer NOT NULL CHECK (template_version >= 1),
  status           text NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
  registered_at    timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, workflow_id, template_id, template_version)
);
CREATE TRIGGER trusted_workflows_no_delete BEFORE DELETE ON fuzegate.trusted_workflows
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 2. Exact-action approval requests and votes
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.approval_requests (
  approval_id            fuzegate.identifier PRIMARY KEY,
  tenant_id              fuzegate.identifier NOT NULL,
  action_id              fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  operation              text NOT NULL,
  initiating_principal   fuzegate.identifier NOT NULL,
  run_id                 fuzegate.identifier NOT NULL,
  task_id                fuzegate.identifier NOT NULL,
  contract_version       integer NOT NULL,
  contract_digest        fuzegate.digest NOT NULL,
  lifecycle_generation   bigint NOT NULL,
  action_digest          fuzegate.digest NOT NULL,
  envelope_digest        fuzegate.digest NOT NULL,
  executor_id            fuzegate.identifier NOT NULL,
  tier                   text NOT NULL CHECK (tier IN ('USER_CONFIRMATION', 'PRIVILEGED',
                                                       'SEPARATION_OF_DUTIES', 'DUAL_CONTROL')),
  approvals_required     integer NOT NULL,
  initiator_must_approve boolean NOT NULL,
  self_approval_allowed  boolean NOT NULL,
  approver_role_required boolean NOT NULL,
  mfa_required           boolean NOT NULL,
  typed_confirmation     boolean NOT NULL,
  preview_digest         fuzegate.digest NOT NULL,
  envelope_body          bytea NOT NULL,
  preview_body           bytea NOT NULL,
  -- Agent rationale: display-only, labelled unverified, never part of the preview or its digest.
  rationale              text CHECK (rationale IS NULL OR char_length(rationale) <= 1000),
  status                 text NOT NULL CHECK (status IN ('PENDING', 'APPROVED', 'DENIED', 'EXPIRED',
                                                         'CANCELLED', 'INVALIDATED')),
  status_reason          text CHECK (status_reason ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  created_at             timestamptz NOT NULL DEFAULT now(),
  expires_at             timestamptz NOT NULL,
  closed_at              timestamptz,
  CHECK (expires_at > created_at),
  CHECK ((status = 'PENDING') = (closed_at IS NULL)),
  CHECK ((status = 'PENDING') = (status_reason IS NULL)),
  CHECK ((tier = 'DUAL_CONTROL') = (approvals_required = 2) AND approvals_required IN (1, 2)),
  CHECK (tier NOT IN ('SEPARATION_OF_DUTIES', 'DUAL_CONTROL') OR NOT self_approval_allowed),
  CHECK (tier = 'USER_CONFIRMATION' OR (approver_role_required AND mfa_required)),
  CHECK (envelope_digest = fuzegate.record_digest('fuzegate:approval-envelope:v1', envelope_body)),
  CHECK (preview_digest = fuzegate.record_digest('fuzegate:approval-preview:v1', preview_body)),
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);
-- Deduplication: one pending request per exact envelope; one live request per action.
CREATE UNIQUE INDEX approval_requests_pending_envelope
  ON fuzegate.approval_requests (tenant_id, envelope_digest) WHERE status = 'PENDING';
CREATE UNIQUE INDEX approval_requests_live_action
  ON fuzegate.approval_requests (action_id) WHERE status IN ('PENDING', 'APPROVED');
CREATE INDEX approval_requests_queue ON fuzegate.approval_requests (tenant_id, status, created_at);
CREATE INDEX approval_requests_by_task ON fuzegate.approval_requests (task_id, status);
CREATE INDEX approval_requests_by_principal
  ON fuzegate.approval_requests (tenant_id, initiating_principal, created_at);

-- The task a request, vote or grant is bound to must still be ACTIVE at exactly that version and
-- generation. Locks the task row FOR SHARE (lock order: tasks first).
CREATE FUNCTION fuzegate.task_is_current(
  p_tenant text, p_task text, p_version integer, p_generation bigint) RETURNS boolean
LANGUAGE plpgsql AS $$
DECLARE
  t fuzegate.tasks%ROWTYPE;
BEGIN
  SELECT * INTO t FROM fuzegate.tasks WHERE task_id = p_task AND tenant_id = p_tenant FOR SHARE;
  RETURN FOUND AND t.lifecycle_state = 'ACTIVE' AND t.current_contract_version = p_version
     AND t.lifecycle_generation = p_generation;
END
$$;

CREATE FUNCTION fuzegate.check_approval_request_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  a fuzegate.actions%ROWTYPE;
BEGIN
  IF NOT fuzegate.task_is_current(NEW.tenant_id, NEW.task_id, NEW.contract_version,
                                  NEW.lifecycle_generation) THEN
    RAISE EXCEPTION 'fuzegate: approval requested for a task that is not current'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = NEW.action_id;
  IF a.tenant_id <> NEW.tenant_id OR a.state <> 'AWAITING_APPROVAL' OR a.operation <> NEW.operation
     OR a.action_digest IS DISTINCT FROM NEW.action_digest
     OR (a.task_id, a.contract_version, a.contract_digest, a.lifecycle_generation)
        IS DISTINCT FROM
        (NEW.task_id, NEW.contract_version, NEW.contract_digest, NEW.lifecycle_generation) THEN
    RAISE EXCEPTION 'fuzegate: approval request does not match an action awaiting approval'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.status IS DISTINCT FROM 'PENDING' OR NEW.closed_at IS NOT NULL THEN
    RAISE EXCEPTION 'fuzegate: approval requests are created PENDING'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.created_at := now();
  IF NEW.expires_at <= now() OR NEW.expires_at > now() + interval '24 hours' THEN
    RAISE EXCEPTION 'fuzegate: approval request expiry out of range'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER approval_requests_checked_insert BEFORE INSERT ON fuzegate.approval_requests
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_approval_request_insert();

CREATE TABLE fuzegate.approval_votes (
  approval_id         fuzegate.identifier NOT NULL REFERENCES fuzegate.approval_requests (approval_id),
  approver_id         fuzegate.identifier NOT NULL,
  tenant_id           fuzegate.identifier NOT NULL,
  decision            text NOT NULL CHECK (decision IN ('APPROVE', 'DENY')),
  idp_issuer          text NOT NULL,
  idp_subject         text NOT NULL,
  auth_time           timestamptz NOT NULL,
  mfa_assurance       text NOT NULL
    CHECK (mfa_assurance IN ('IDP_ASSERTED', 'DEVELOPMENT_SIMULATED', 'NONE')),
  preview_digest      fuzegate.digest NOT NULL,
  confirmation_digest fuzegate.digest,
  decided_at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (approval_id, approver_id),
  FOREIGN KEY (idp_issuer, idp_subject, tenant_id, approver_id)
    REFERENCES fuzegate.human_identities (issuer, subject, tenant_id, principal_id)
);

CREATE FUNCTION fuzegate.check_approval_vote() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  r fuzegate.approval_requests%ROWTYPE;
  v_self boolean;
  v_role_ok boolean;
BEGIN
  SELECT * INTO r FROM fuzegate.approval_requests WHERE approval_id = NEW.approval_id FOR UPDATE;
  IF r.status <> 'PENDING' OR now() >= r.expires_at THEN
    RAISE EXCEPTION 'fuzegate: votes are accepted only on a pending, unexpired request'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.tenant_id <> r.tenant_id OR NEW.preview_digest <> r.preview_digest THEN
    RAISE EXCEPTION 'fuzegate: vote for another tenant or another preview'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.human_identities h
                 WHERE h.issuer = NEW.idp_issuer AND h.subject = NEW.idp_subject
                   AND h.status = 'ACTIVE') THEN
    RAISE EXCEPTION 'fuzegate: vote by an unmapped or suspended identity'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  v_self := NEW.approver_id = r.initiating_principal;
  v_role_ok := fuzegate.holds_control_role(r.tenant_id, NEW.approver_id, 'ACTION_APPROVER', r.operation);
  IF NEW.decision = 'DENY' THEN
    IF NOT (v_self OR v_role_ok OR NOT r.approver_role_required) THEN
      RAISE EXCEPTION 'fuzegate: only the initiator or an approver may deny'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  ELSE
    IF r.initiator_must_approve AND NOT v_self THEN
      RAISE EXCEPTION 'fuzegate: only the initiating principal may confirm'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF v_self AND NOT r.self_approval_allowed THEN
      RAISE EXCEPTION 'fuzegate: self-approval is forbidden for this request'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF r.approver_role_required AND NOT v_role_ok THEN
      RAISE EXCEPTION 'fuzegate: approver lacks the approver role for the operation'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF r.mfa_required AND NEW.mfa_assurance = 'NONE' THEN
      RAISE EXCEPTION 'fuzegate: approval requires MFA'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF r.typed_confirmation AND NEW.confirmation_digest IS NULL THEN
      RAISE EXCEPTION 'fuzegate: approval requires typed confirmation'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  NEW.decided_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER approval_votes_checked BEFORE INSERT ON fuzegate.approval_votes
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_approval_vote();
CREATE TRIGGER approval_votes_append_only BEFORE UPDATE OR DELETE ON fuzegate.approval_votes
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE FUNCTION fuzegate.check_approval_request_update() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  approvals integer;
  denials integer;
BEGIN
  IF (NEW.approval_id, NEW.tenant_id, NEW.action_id, NEW.operation, NEW.initiating_principal,
      NEW.run_id, NEW.task_id, NEW.contract_version, NEW.contract_digest, NEW.lifecycle_generation,
      NEW.action_digest, NEW.envelope_digest, NEW.executor_id, NEW.tier, NEW.approvals_required,
      NEW.initiator_must_approve, NEW.self_approval_allowed, NEW.approver_role_required,
      NEW.mfa_required, NEW.typed_confirmation, NEW.preview_digest, NEW.envelope_body,
      NEW.preview_body, NEW.rationale, NEW.created_at, NEW.expires_at)
     IS DISTINCT FROM
     (OLD.approval_id, OLD.tenant_id, OLD.action_id, OLD.operation, OLD.initiating_principal,
      OLD.run_id, OLD.task_id, OLD.contract_version, OLD.contract_digest, OLD.lifecycle_generation,
      OLD.action_digest, OLD.envelope_digest, OLD.executor_id, OLD.tier, OLD.approvals_required,
      OLD.initiator_must_approve, OLD.self_approval_allowed, OLD.approver_role_required,
      OLD.mfa_required, OLD.typed_confirmation, OLD.preview_digest, OLD.envelope_body,
      OLD.preview_body, OLD.rationale, OLD.created_at, OLD.expires_at) THEN
    RAISE EXCEPTION 'fuzegate: an approval request is immutable except for its status'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.status = OLD.status THEN
    IF (NEW.status_reason, NEW.closed_at) IS DISTINCT FROM (OLD.status_reason, OLD.closed_at) THEN
      RAISE EXCEPTION 'fuzegate: status reason changes only with the status'
        USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF NOT ((OLD.status = 'PENDING'
           AND NEW.status IN ('APPROVED', 'DENIED', 'EXPIRED', 'CANCELLED', 'INVALIDATED'))
          OR (OLD.status = 'APPROVED' AND NEW.status = 'INVALIDATED')) THEN
    RAISE EXCEPTION 'fuzegate: approval request % -> % not allowed', OLD.status, NEW.status
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT count(*) FILTER (WHERE decision = 'APPROVE'), count(*) FILTER (WHERE decision = 'DENY')
    INTO approvals, denials FROM fuzegate.approval_votes WHERE approval_id = NEW.approval_id;
  -- A growing queue or passing time never approves: approval needs recorded votes.
  IF NEW.status = 'APPROVED' AND (approvals < NEW.approvals_required OR denials > 0
                                  OR now() >= NEW.expires_at
                                  OR NOT fuzegate.task_is_current(NEW.tenant_id, NEW.task_id,
                                           NEW.contract_version, NEW.lifecycle_generation)) THEN
    RAISE EXCEPTION 'fuzegate: approval needs % distinct approvals, no denial, an unexpired request and a current task',
      NEW.approvals_required USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.status = 'DENIED' AND denials = 0 THEN
    RAISE EXCEPTION 'fuzegate: a request is denied only by a recorded deny vote'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.status = 'EXPIRED' AND now() < NEW.expires_at THEN
    RAISE EXCEPTION 'fuzegate: a request expires only after its expiry'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.status_reason IS NULL THEN
    RAISE EXCEPTION 'fuzegate: a closed request records its reason'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.closed_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER approval_requests_guarded_update BEFORE UPDATE ON fuzegate.approval_requests
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_approval_request_update();
CREATE TRIGGER approval_requests_no_delete BEFORE DELETE ON fuzegate.approval_requests
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 3. Signed grants and durable execution attempts
------------------------------------------------------------------------------------------------
-- No grant was ever written before V9 (no service could issue one), so the table is empty and the
-- new columns can be NOT NULL.
ALTER TABLE fuzegate.approval_grants
  ADD COLUMN approval_id            fuzegate.identifier NOT NULL UNIQUE
    REFERENCES fuzegate.approval_requests (approval_id),
  ADD COLUMN action_digest          fuzegate.digest NOT NULL,
  ADD COLUMN executor_id            fuzegate.identifier NOT NULL,
  ADD COLUMN nonce                  text NOT NULL UNIQUE CHECK (nonce ~ '^[0-9a-f]{32}$'),
  ADD COLUMN issued_at              timestamptz NOT NULL,
  ADD COLUMN signing_key_id         text NOT NULL
    CHECK (signing_key_id ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$'),
  ADD COLUMN signature              text NOT NULL CHECK (signature ~ '^[A-Za-z0-9_-]{86}$'),
  ADD COLUMN consumed_by_attempt_id fuzegate.identifier UNIQUE,
  ADD COLUMN consumed_at            timestamptz,
  ADD COLUMN revoked_at             timestamptz,
  ADD COLUMN revocation_reason      text CHECK (revocation_reason ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  ADD CONSTRAINT approval_grants_consumption_pair
    CHECK ((consumed_by_attempt_id IS NULL) = (consumed_at IS NULL)),
  ADD CONSTRAINT approval_grants_revocation_pair
    CHECK ((revoked_at IS NULL) = (revocation_reason IS NULL)),
  ADD CONSTRAINT approval_grants_consumed_or_revoked
    CHECK (consumed_by_attempt_id IS NULL OR revoked_at IS NULL),
  ADD CONSTRAINT approval_grants_intent_after_attempt
    CHECK (consumed_by_intent_id IS NULL OR consumed_by_attempt_id IS NOT NULL),
  ADD CONSTRAINT approval_grants_payload_digest
    CHECK (payload_digest = fuzegate.record_digest('fuzegate:approval-grant:v1', canonical_body)),
  ADD CONSTRAINT approval_grants_lifetime
    CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '1 hour');

CREATE FUNCTION fuzegate.check_grant_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  r fuzegate.approval_requests%ROWTYPE;
  body jsonb := convert_from(NEW.canonical_body, 'UTF8')::jsonb;
  granted text[];
  voted text[];
BEGIN
  IF NOT fuzegate.task_is_current(NEW.tenant_id, NEW.task_id, NEW.contract_version,
                                  NEW.lifecycle_generation) THEN
    RAISE EXCEPTION 'fuzegate: grant for a task that is not current'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO r FROM fuzegate.approval_requests WHERE approval_id = NEW.approval_id FOR SHARE;
  IF r.status <> 'APPROVED'
     OR (r.tenant_id, r.action_id, r.envelope_digest, r.action_digest, r.executor_id, r.task_id,
         r.contract_version, r.contract_digest, r.lifecycle_generation)
        IS DISTINCT FROM
        (NEW.tenant_id, NEW.action_id, NEW.envelope_digest, NEW.action_digest, NEW.executor_id,
         NEW.task_id, NEW.contract_version, NEW.contract_digest, NEW.lifecycle_generation) THEN
    RAISE EXCEPTION 'fuzegate: a grant is issued only for its approved request, exactly'
      USING ERRCODE = 'check_violation';
  END IF;
  -- The signed payload must say what the columns say, and name exactly the approving voters.
  IF body ->> 'grant_id' IS DISTINCT FROM NEW.grant_id
     OR body ->> 'envelope_digest' IS DISTINCT FROM NEW.envelope_digest
     OR body ->> 'nonce' IS DISTINCT FROM NEW.nonce
     OR body -> 'envelope' ->> 'executor_id' IS DISTINCT FROM NEW.executor_id
     OR body -> 'envelope' ->> 'action_digest' IS DISTINCT FROM NEW.action_digest
     OR (body ->> 'expires_at')::timestamptz IS DISTINCT FROM NEW.expires_at
     OR (body ->> 'issued_at')::timestamptz IS DISTINCT FROM NEW.issued_at THEN
    RAISE EXCEPTION 'fuzegate: grant payload does not match its record'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT array_agg(x ORDER BY x) INTO granted
    FROM jsonb_array_elements_text(body -> 'approvers') x;
  SELECT array_agg(approver_id::text ORDER BY approver_id) INTO voted
    FROM fuzegate.approval_votes WHERE approval_id = NEW.approval_id AND decision = 'APPROVE';
  IF granted IS DISTINCT FROM voted THEN
    RAISE EXCEPTION 'fuzegate: a grant names exactly its approving voters'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.issued_at < now() - interval '30 seconds' OR NEW.issued_at > now() + interval '30 seconds'
     OR NEW.expires_at <= now() THEN
    RAISE EXCEPTION 'fuzegate: grant times are not plausible against the database clock'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.consumed_by_attempt_id IS NOT NULL OR NEW.consumed_by_intent_id IS NOT NULL
     OR NEW.revoked_at IS NOT NULL THEN
    RAISE EXCEPTION 'fuzegate: grants are created unconsumed and unrevoked'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER approval_grants_checked_insert BEFORE INSERT ON fuzegate.approval_grants
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_grant_insert();

CREATE TABLE fuzegate.execution_attempts (
  attempt_id           fuzegate.identifier PRIMARY KEY,
  tenant_id            fuzegate.identifier NOT NULL,
  action_id            fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  attempt_number       integer NOT NULL CHECK (attempt_number BETWEEN 1 AND 16),
  grant_id             fuzegate.identifier NOT NULL UNIQUE
    REFERENCES fuzegate.approval_grants (grant_id),
  executor_id          fuzegate.identifier NOT NULL,
  task_id              fuzegate.identifier NOT NULL,
  contract_version     integer NOT NULL,
  contract_digest      fuzegate.digest NOT NULL,
  lifecycle_generation bigint NOT NULL,
  envelope_digest      fuzegate.digest NOT NULL,
  claimed_by           text NOT NULL,
  claimed_at           timestamptz NOT NULL DEFAULT now(),
  UNIQUE (action_id, attempt_number),
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);
CREATE TRIGGER execution_attempts_append_only BEFORE UPDATE OR DELETE ON fuzegate.execution_attempts
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE OR REPLACE FUNCTION fuzegate.check_grant_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.grant_id, NEW.action_id, NEW.tenant_id, NEW.task_id, NEW.contract_version,
      NEW.contract_digest, NEW.lifecycle_generation, NEW.envelope_digest, NEW.payload_digest,
      NEW.expires_at, NEW.canonical_body, NEW.approval_id, NEW.action_digest, NEW.executor_id,
      NEW.nonce, NEW.issued_at, NEW.signing_key_id, NEW.signature)
     IS DISTINCT FROM
     (OLD.grant_id, OLD.action_id, OLD.tenant_id, OLD.task_id, OLD.contract_version,
      OLD.contract_digest, OLD.lifecycle_generation, OLD.envelope_digest, OLD.payload_digest,
      OLD.expires_at, OLD.canonical_body, OLD.approval_id, OLD.action_digest, OLD.executor_id,
      OLD.nonce, OLD.issued_at, OLD.signing_key_id, OLD.signature) THEN
    RAISE EXCEPTION 'fuzegate: a grant''s contents are immutable'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.consumed_by_attempt_id IS NOT NULL
     AND NEW.consumed_by_attempt_id IS DISTINCT FROM OLD.consumed_by_attempt_id THEN
    RAISE EXCEPTION 'fuzegate: a grant is consumed by one execution attempt, once'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.consumed_by_attempt_id IS NULL AND NEW.consumed_by_attempt_id IS NOT NULL THEN
    IF NOT EXISTS (SELECT 1 FROM fuzegate.execution_attempts e
                   WHERE e.attempt_id = NEW.consumed_by_attempt_id AND e.grant_id = NEW.grant_id) THEN
      RAISE EXCEPTION 'fuzegate: a grant is consumed only by its recorded execution attempt'
        USING ERRCODE = 'check_violation';
    END IF;
    NEW.consumed_at := now();
  ELSIF NEW.consumed_at IS DISTINCT FROM OLD.consumed_at THEN
    RAISE EXCEPTION 'fuzegate: consumption time is set by the claim'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.revoked_at IS NOT NULL
     AND (NEW.revoked_at, NEW.revocation_reason) IS DISTINCT FROM (OLD.revoked_at, OLD.revocation_reason) THEN
    RAISE EXCEPTION 'fuzegate: a revoked grant stays revoked'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.revoked_at IS NULL AND NEW.revoked_at IS NOT NULL THEN
    NEW.revoked_at := now();
  END IF;
  IF OLD.consumed_by_intent_id IS NOT NULL
     AND NEW.consumed_by_intent_id IS DISTINCT FROM OLD.consumed_by_intent_id THEN
    RAISE EXCEPTION 'fuzegate: a grant''s intent is recorded once'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;

-- The only way to consume a grant: atomically bind it to one durable execution attempt. Runs as
-- the owner so that consumers need no write privilege on grants or attempts. Reusing the same
-- attempt id after a crash returns that attempt (REUSED) and never authorizes a second effect.
CREATE FUNCTION fuzegate.claim_approval_grant(
  p_grant_id text, p_payload_digest text, p_executor_id text, p_attempt_id text)
RETURNS TABLE (outcome text, claimed_attempt_id text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  g fuzegate.approval_grants%ROWTYPE;
  a fuzegate.actions%ROWTYPE;
  v_status text;
  v_current boolean;
BEGIN
  -- Lock order: task first, then the grant.
  SELECT * INTO g FROM fuzegate.approval_grants WHERE grant_id = p_grant_id;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'GRANT_UNKNOWN'::text, NULL::text;
    RETURN;
  END IF;
  v_current := fuzegate.task_is_current(g.tenant_id, g.task_id, g.contract_version,
                                      g.lifecycle_generation);
  SELECT * INTO g FROM fuzegate.approval_grants WHERE grant_id = p_grant_id FOR UPDATE;
  IF g.payload_digest <> p_payload_digest THEN
    RETURN QUERY SELECT 'GRANT_MISMATCH'::text, NULL::text;
    RETURN;
  END IF;
  IF g.executor_id <> p_executor_id THEN
    RETURN QUERY SELECT 'WRONG_EXECUTOR'::text, NULL::text;
    RETURN;
  END IF;
  IF g.consumed_by_attempt_id IS NOT NULL THEN
    IF g.consumed_by_attempt_id = p_attempt_id THEN
      RETURN QUERY SELECT 'REUSED'::text, g.consumed_by_attempt_id::text;
    ELSE
      RETURN QUERY SELECT 'GRANT_CONSUMED'::text, NULL::text;
    END IF;
    RETURN;
  END IF;
  IF g.revoked_at IS NOT NULL THEN
    RETURN QUERY SELECT 'GRANT_REVOKED'::text, NULL::text;
    RETURN;
  END IF;
  IF g.expires_at <= now() THEN
    RETURN QUERY SELECT 'GRANT_EXPIRED'::text, NULL::text;
    RETURN;
  END IF;
  SELECT r.status INTO v_status FROM fuzegate.approval_requests r WHERE r.approval_id = g.approval_id;
  IF v_status IS DISTINCT FROM 'APPROVED' THEN
    RETURN QUERY SELECT 'APPROVAL_NOT_APPROVED'::text, NULL::text;
    RETURN;
  END IF;
  IF NOT v_current THEN
    RETURN QUERY SELECT 'TASK_STALE'::text, NULL::text;
    RETURN;
  END IF;
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = g.action_id FOR SHARE;
  IF a.tenant_id <> g.tenant_id OR a.action_digest IS DISTINCT FROM g.action_digest
     OR a.state NOT IN ('READY', 'RESERVED') THEN
    RETURN QUERY SELECT 'ACTION_STATE'::text, NULL::text;
    RETURN;
  END IF;
  INSERT INTO fuzegate.execution_attempts (attempt_id, tenant_id, action_id, attempt_number,
      grant_id, executor_id, task_id, contract_version, contract_digest, lifecycle_generation,
      envelope_digest, claimed_by)
  VALUES (p_attempt_id, g.tenant_id, g.action_id,
          (SELECT COALESCE(max(e.attempt_number), 0) + 1 FROM fuzegate.execution_attempts e
            WHERE e.action_id = g.action_id),
          g.grant_id, g.executor_id, g.task_id, g.contract_version, g.contract_digest,
          g.lifecycle_generation, g.envelope_digest, session_user);
  UPDATE fuzegate.approval_grants SET consumed_by_attempt_id = p_attempt_id
   WHERE grant_id = p_grant_id;
  RETURN QUERY SELECT 'CLAIMED'::text, p_attempt_id;
END
$$;
REVOKE ALL ON FUNCTION fuzegate.claim_approval_grant(text, text, text, text) FROM PUBLIC;

------------------------------------------------------------------------------------------------
-- 4. Task administration: templates, drafts, reviews, change requests, publications
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.task_templates (
  tenant_id        fuzegate.identifier NOT NULL,
  template_id      fuzegate.identifier NOT NULL,
  template_version integer NOT NULL CHECK (template_version >= 1),
  template_digest  fuzegate.digest NOT NULL,
  status           text NOT NULL CHECK (status IN ('REVIEWED', 'RETIRED')),
  canonical_body   bytea NOT NULL,
  reviewed_by      fuzegate.identifier NOT NULL,
  reviewed_at      timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, template_id, template_version),
  CHECK (template_digest = fuzegate.record_digest('fuzegate:task-template:v1', canonical_body))
);

CREATE FUNCTION fuzegate.check_template_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.tenant_id, NEW.template_id, NEW.template_version, NEW.template_digest,
      NEW.canonical_body, NEW.reviewed_by, NEW.reviewed_at)
     IS DISTINCT FROM
     (OLD.tenant_id, OLD.template_id, OLD.template_version, OLD.template_digest,
      OLD.canonical_body, OLD.reviewed_by, OLD.reviewed_at)
     OR NOT (NEW.status = OLD.status OR (OLD.status = 'REVIEWED' AND NEW.status = 'RETIRED')) THEN
    RAISE EXCEPTION 'fuzegate: a reviewed template is immutable and can only be retired'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER task_templates_guarded_update BEFORE UPDATE ON fuzegate.task_templates
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_template_update();
CREATE TRIGGER task_templates_no_delete BEFORE DELETE ON fuzegate.task_templates
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

-- Drafts carry no authority. Their body may be replaced by a clarification, which is recorded.
CREATE TABLE fuzegate.task_drafts (
  draft_id             fuzegate.identifier PRIMARY KEY,
  tenant_id            fuzegate.identifier NOT NULL,
  author_type          text NOT NULL
    CHECK (author_type IN ('MODEL', 'AGENT', 'AUTHORIZED_HUMAN', 'TRUSTED_WORKFLOW')),
  author_id            fuzegate.identifier NOT NULL,
  initiating_principal fuzegate.identifier NOT NULL,
  canonical_body       bytea NOT NULL,
  clarifications       text[] NOT NULL,
  status               text NOT NULL
    CHECK (status IN ('NEEDS_CLARIFICATION', 'COMPLETE', 'PROMOTED', 'DISCARDED')),
  revision             integer NOT NULL CHECK (revision >= 1),
  clarified_by         fuzegate.identifier,
  task_id              fuzegate.identifier,
  created_at           timestamptz NOT NULL DEFAULT now(),
  updated_at           timestamptz NOT NULL DEFAULT now(),
  CHECK ((status = 'NEEDS_CLARIFICATION') = (cardinality(clarifications) > 0)),
  CHECK ((status = 'PROMOTED') = (task_id IS NOT NULL))
);

CREATE FUNCTION fuzegate.check_draft_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.draft_id, NEW.tenant_id, NEW.author_type, NEW.author_id, NEW.initiating_principal,
      NEW.created_at)
     IS DISTINCT FROM
     (OLD.draft_id, OLD.tenant_id, OLD.author_type, OLD.author_id, OLD.initiating_principal,
      OLD.created_at)
     OR OLD.status IN ('PROMOTED', 'DISCARDED') THEN
    RAISE EXCEPTION 'fuzegate: a draft keeps its author and cannot change once promoted or discarded'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.canonical_body IS DISTINCT FROM OLD.canonical_body
     AND (NEW.revision <> OLD.revision + 1 OR NEW.clarified_by IS NULL) THEN
    RAISE EXCEPTION 'fuzegate: a clarification is a new, attributed revision'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER task_drafts_guarded_update BEFORE UPDATE ON fuzegate.task_drafts
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_draft_update();
CREATE TRIGGER task_drafts_no_delete BEFORE DELETE ON fuzegate.task_drafts
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

ALTER TABLE fuzegate.task_change_requests
  ADD COLUMN requested_by_id fuzegate.identifier,
  ADD COLUMN change_class    text CHECK (change_class IN ('NARROWING', 'EXPANSION')),
  ADD COLUMN impact_digest   fuzegate.digest,
  ADD COLUMN approved_at     timestamptz,
  ADD COLUMN effective_at    timestamptz,
  ADD COLUMN published_at    timestamptz,
  ADD COLUMN closed_at       timestamptz,
  ADD CONSTRAINT task_change_requests_publication
    CHECK (published_at IS NULL OR (status = 'APPROVED' AND effective_at <= published_at)),
  ADD CONSTRAINT task_change_requests_approval
    CHECK (status <> 'APPROVED' OR (approved_at IS NOT NULL AND effective_at IS NOT NULL));
-- Several amendments may be proposed on the same base; the first published wins by
-- compare-and-set on the task's version and generation, and the others become SUPERSEDED.
CREATE INDEX task_change_requests_by_task ON fuzegate.task_change_requests (task_id, status);

CREATE FUNCTION fuzegate.check_change_request_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.change_id, NEW.tenant_id, NEW.task_id, NEW.base_contract_version,
      NEW.base_contract_digest, NEW.base_lifecycle_generation, NEW.proposed_contract_digest,
      NEW.requested_by_type, NEW.created_at, NEW.canonical_body, NEW.requested_by_id,
      NEW.change_class, NEW.impact_digest)
     IS DISTINCT FROM
     (OLD.change_id, OLD.tenant_id, OLD.task_id, OLD.base_contract_version,
      OLD.base_contract_digest, OLD.base_lifecycle_generation, OLD.proposed_contract_digest,
      OLD.requested_by_type, OLD.created_at, OLD.canonical_body, OLD.requested_by_id,
      OLD.change_class, OLD.impact_digest) THEN
    RAISE EXCEPTION 'fuzegate: a change request is immutable except for its review state'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.published_at IS NOT NULL OR OLD.status IN ('REJECTED', 'SUPERSEDED', 'WITHDRAWN') THEN
    RAISE EXCEPTION 'fuzegate: a published or closed change request is final'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.status <> OLD.status AND NOT (
       (OLD.status = 'PROPOSED' AND NEW.status IN ('APPROVED', 'REJECTED', 'SUPERSEDED', 'WITHDRAWN'))
       OR (OLD.status = 'APPROVED' AND NEW.status = 'SUPERSEDED')) THEN
    RAISE EXCEPTION 'fuzegate: change request % -> % not allowed', OLD.status, NEW.status
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.status = 'APPROVED' AND OLD.status = 'PROPOSED' THEN
    NEW.approved_at := now();
    IF NEW.effective_at IS NULL OR NEW.effective_at < now() THEN
      NEW.effective_at := now();
    END IF;
    IF NOT EXISTS (SELECT 1 FROM fuzegate.task_reviews v
                   WHERE v.change_id = NEW.change_id AND v.decision = 'APPROVE')
       OR EXISTS (SELECT 1 FROM fuzegate.task_reviews v
                  WHERE v.change_id = NEW.change_id AND v.decision = 'REJECT') THEN
      RAISE EXCEPTION 'fuzegate: a change is approved only by a recorded approving review'
        USING ERRCODE = 'check_violation';
    END IF;
    -- A stale change approval (its base is no longer current) is refused.
    IF NOT EXISTS (SELECT 1 FROM fuzegate.tasks t
                   WHERE t.task_id = NEW.task_id
                     AND t.current_contract_version = NEW.base_contract_version
                     AND t.lifecycle_generation = NEW.base_lifecycle_generation
                     AND t.lifecycle_state IN ('ACTIVE', 'PAUSED')) THEN
      RAISE EXCEPTION 'fuzegate: the base of this change is no longer current'
        USING ERRCODE = 'check_violation';
    END IF;
  ELSIF NEW.effective_at IS DISTINCT FROM OLD.effective_at
        OR NEW.approved_at IS DISTINCT FROM OLD.approved_at THEN
    RAISE EXCEPTION 'fuzegate: approval and effective times are set once, on approval'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.published_at IS NOT NULL AND OLD.published_at IS NULL THEN
    NEW.published_at := now();
    IF NEW.effective_at > now() THEN
      RAISE EXCEPTION 'fuzegate: an expansion is published only after its review delay'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  IF NEW.status <> OLD.status AND NEW.status <> 'APPROVED' THEN
    NEW.closed_at := now();
  END IF;
  RETURN NEW;
END
$$;
-- (the trigger is created after task_reviews, which it reads)

CREATE TABLE fuzegate.task_reviews (
  review_id           fuzegate.identifier PRIMARY KEY,
  tenant_id           fuzegate.identifier NOT NULL,
  task_id             fuzegate.identifier NOT NULL,
  subject             text NOT NULL CHECK (subject IN ('ACTIVATION', 'RESUMPTION', 'CHANGE')),
  change_id           fuzegate.identifier REFERENCES fuzegate.task_change_requests (change_id),
  contract_version    integer NOT NULL,
  contract_digest     fuzegate.digest NOT NULL,
  base_generation     bigint NOT NULL,
  impact_digest       fuzegate.digest NOT NULL,
  reviewer_type       text NOT NULL CHECK (reviewer_type IN ('AUTHORIZED_HUMAN', 'TRUSTED_WORKFLOW')),
  reviewer_id         fuzegate.identifier NOT NULL,
  decision            text NOT NULL CHECK (decision IN ('APPROVE', 'REJECT')),
  idp_issuer          text,
  idp_subject         text,
  auth_time           timestamptz,
  mfa_assurance       text NOT NULL
    CHECK (mfa_assurance IN ('IDP_ASSERTED', 'DEVELOPMENT_SIMULATED', 'NONE')),
  confirmation_digest fuzegate.digest,
  decided_at          timestamptz NOT NULL DEFAULT now(),
  UNIQUE (task_id, subject, contract_version, base_generation, reviewer_id, change_id),
  CHECK ((subject = 'CHANGE') = (change_id IS NOT NULL)),
  CHECK ((reviewer_type = 'AUTHORIZED_HUMAN')
         = (idp_issuer IS NOT NULL AND idp_subject IS NOT NULL AND auth_time IS NOT NULL)),
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);
CREATE UNIQUE INDEX task_reviews_one_per_reviewer
  ON fuzegate.task_reviews (task_id, subject, contract_version, base_generation, reviewer_id)
  WHERE change_id IS NULL;

CREATE FUNCTION fuzegate.check_task_review() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  body jsonb;
  v_template_id text;
  v_template_version integer;
BEGIN
  IF NEW.reviewer_type = 'AUTHORIZED_HUMAN' THEN
    IF NOT EXISTS (SELECT 1 FROM fuzegate.human_identities h
                   WHERE h.issuer = NEW.idp_issuer AND h.subject = NEW.idp_subject
                     AND h.tenant_id = NEW.tenant_id AND h.principal_id = NEW.reviewer_id
                     AND h.status = 'ACTIVE')
       OR NOT fuzegate.holds_control_role(NEW.tenant_id, NEW.reviewer_id,
                CASE NEW.subject WHEN 'CHANGE' THEN 'TASK_CHANGE_REVIEWER' ELSE 'TASK_ACTIVATOR' END,
                '-') THEN
      RAISE EXCEPTION 'fuzegate: task reviews need a mapped human holding the review role'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  ELSE
    -- A trusted workflow may only activate contracts of a template it is registered for.
    IF NEW.subject <> 'ACTIVATION' OR NEW.decision <> 'APPROVE' THEN
      RAISE EXCEPTION 'fuzegate: a workflow may only activate'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT convert_from(v.canonical_body, 'UTF8')::jsonb INTO body
      FROM fuzegate.task_contract_versions v
     WHERE v.task_id = NEW.task_id AND v.contract_version = NEW.contract_version;
    v_template_id := body -> 'provenance' ->> 'template_id';
    v_template_version := (body -> 'provenance' ->> 'template_version')::integer;
    IF NOT EXISTS (SELECT 1 FROM fuzegate.trusted_workflows w
                   WHERE w.tenant_id = NEW.tenant_id AND w.workflow_id = NEW.reviewer_id
                     AND w.template_id = v_template_id AND w.template_version = v_template_version
                     AND w.status = 'ACTIVE') THEN
      RAISE EXCEPTION 'fuzegate: workflow is not registered for this template'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  NEW.decided_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER task_reviews_checked BEFORE INSERT ON fuzegate.task_reviews
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_task_review();
CREATE TRIGGER task_reviews_append_only BEFORE UPDATE OR DELETE ON fuzegate.task_reviews
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TRIGGER task_change_requests_guarded_update BEFORE UPDATE ON fuzegate.task_change_requests
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_change_request_update();
CREATE TRIGGER task_change_requests_no_delete BEFORE DELETE ON fuzegate.task_change_requests
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.task_version_publications (
  task_id               fuzegate.identifier NOT NULL,
  tenant_id             fuzegate.identifier NOT NULL,
  contract_version      integer NOT NULL,
  contract_digest       fuzegate.digest NOT NULL,
  change_id             fuzegate.identifier NOT NULL
    REFERENCES fuzegate.task_change_requests (change_id),
  change_class          text NOT NULL CHECK (change_class IN ('NARROWING', 'EXPANSION')),
  from_generation       bigint NOT NULL,
  to_generation         bigint NOT NULL,
  published_by_type     text NOT NULL CHECK (published_by_type IN ('AUTHORIZED_HUMAN', 'TRUSTED_WORKFLOW')),
  published_by_id       fuzegate.identifier NOT NULL,
  invalidated_approvals integer NOT NULL CHECK (invalidated_approvals >= 0),
  revoked_grants        integer NOT NULL CHECK (revoked_grants >= 0),
  claimed_attempts      integer NOT NULL CHECK (claimed_attempts >= 0),
  unknown_reservations  integer NOT NULL CHECK (unknown_reservations >= 0),
  published_at          timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (task_id, contract_version),
  CHECK (to_generation = from_generation + 1),
  FOREIGN KEY (tenant_id, task_id, contract_version)
    REFERENCES fuzegate.task_contract_versions (tenant_id, task_id, contract_version)
);
CREATE TRIGGER task_version_publications_append_only
  BEFORE UPDATE OR DELETE ON fuzegate.task_version_publications
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

-- Control-role task changes: activation and resumption need an approving review of the current
-- version at the old generation (or a registered workflow's activation); a new version needs an
-- approved change request for exactly that base, published now. Other roles are unaffected (the
-- owning role stands in for operations and tests).
CREATE FUNCTION fuzegate.check_control_task_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF current_user <> 'fuzegate_control' THEN
    RETURN NEW;
  END IF;
  IF NEW.lifecycle_state = 'ACTIVE' AND OLD.lifecycle_state IN ('DRAFT', 'PAUSED') THEN
    IF NOT EXISTS (SELECT 1 FROM fuzegate.task_reviews v
                   WHERE v.task_id = NEW.task_id
                     AND v.subject = CASE OLD.lifecycle_state WHEN 'DRAFT' THEN 'ACTIVATION'
                                                              ELSE 'RESUMPTION' END
                     AND v.contract_version = NEW.current_contract_version
                     AND v.base_generation = OLD.lifecycle_generation AND v.decision = 'APPROVE')
       OR EXISTS (SELECT 1 FROM fuzegate.task_reviews v
                  WHERE v.task_id = NEW.task_id AND v.change_id IS NULL
                    AND v.contract_version = NEW.current_contract_version
                    AND v.base_generation = OLD.lifecycle_generation AND v.decision = 'REJECT') THEN
      RAISE EXCEPTION 'fuzegate: activation needs an approving review of this version and generation'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  IF NEW.current_contract_version <> OLD.current_contract_version THEN
    IF NOT EXISTS (
         SELECT 1 FROM fuzegate.task_change_requests c
          JOIN fuzegate.task_contract_versions v
            ON v.task_id = c.task_id AND v.contract_version = NEW.current_contract_version
         WHERE c.task_id = NEW.task_id AND c.status = 'APPROVED'
           AND c.base_contract_version = OLD.current_contract_version
           AND c.base_lifecycle_generation = OLD.lifecycle_generation
           AND c.proposed_contract_digest = v.contract_digest
           AND c.published_at IS NOT NULL AND c.effective_at <= now()) THEN
      RAISE EXCEPTION 'fuzegate: a new version needs its approved, published change request'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER tasks_control_update BEFORE UPDATE ON fuzegate.tasks
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_control_task_update();

-- The control role may record lifecycle events only for the actors it authenticates.
CREATE FUNCTION fuzegate.check_control_task_event() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF current_user = 'fuzegate_control'
     AND NEW.actor_type NOT IN ('AUTHORIZED_HUMAN', 'TRUSTED_WORKFLOW', 'MODEL', 'AGENT',
                                'SYSTEM_CLOCK') THEN
    RAISE EXCEPTION 'fuzegate: the control plane cannot record % transitions', NEW.actor_type
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER task_lifecycle_events_control_actor BEFORE INSERT ON fuzegate.task_lifecycle_events
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_control_task_event();

------------------------------------------------------------------------------------------------
-- 5. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.human_identities, fuzegate.control_roles, fuzegate.trusted_workflows,
              fuzegate.approval_requests, fuzegate.approval_votes, fuzegate.execution_attempts,
              fuzegate.task_templates, fuzegate.task_drafts, fuzegate.task_reviews,
              fuzegate.task_version_publications
  FROM PUBLIC;

GRANT SELECT ON fuzegate.principals, fuzegate.principal_operation_grants,
                fuzegate.workload_operation_grants, fuzegate.workloads, fuzegate.runs,
                fuzegate.human_identities, fuzegate.control_roles, fuzegate.trusted_workflows,
                fuzegate.task_templates, fuzegate.tasks, fuzegate.task_contract_versions,
                fuzegate.task_lifecycle_events, fuzegate.task_lifecycle_transitions,
                fuzegate.task_bindings, fuzegate.task_change_requests, fuzegate.task_reviews,
                fuzegate.task_drafts, fuzegate.task_version_publications, fuzegate.actions,
                fuzegate.action_state_transitions, fuzegate.action_state_history,
                fuzegate.approval_requests, fuzegate.approval_votes, fuzegate.approval_grants,
                fuzegate.execution_attempts, fuzegate.reservations
  TO fuzegate_control;
GRANT INSERT ON fuzegate.tasks, fuzegate.task_contract_versions, fuzegate.task_lifecycle_events,
                fuzegate.task_change_requests, fuzegate.task_reviews, fuzegate.task_drafts,
                fuzegate.task_version_publications, fuzegate.approval_requests,
                fuzegate.approval_votes, fuzegate.approval_grants, fuzegate.action_state_history
  TO fuzegate_control;
GRANT UPDATE (lifecycle_state, lifecycle_generation, current_contract_version, updated_at)
  ON fuzegate.tasks TO fuzegate_control;
GRANT UPDATE (status, status_reason, closed_at) ON fuzegate.approval_requests TO fuzegate_control;
GRANT UPDATE (revoked_at, revocation_reason) ON fuzegate.approval_grants TO fuzegate_control;
GRANT UPDATE (status, approved_at, effective_at, published_at, closed_at)
  ON fuzegate.task_change_requests TO fuzegate_control;
GRANT UPDATE (canonical_body, clarifications, status, revision, clarified_by, task_id, updated_at)
  ON fuzegate.task_drafts TO fuzegate_control;
GRANT UPDATE (state, state_version, updated_at) ON fuzegate.actions TO fuzegate_control;

-- Consumers: the broker reads grants and attempts (it builds the execution envelope, Phase 10);
-- the executor sees only attempts. Both may claim, only through the claim function.
GRANT SELECT ON fuzegate.approval_requests, fuzegate.approval_grants, fuzegate.execution_attempts
  TO fuzegate_broker;
GRANT SELECT ON fuzegate.execution_attempts TO fuzegate_executor;
GRANT EXECUTE ON FUNCTION fuzegate.claim_approval_grant(text, text, text, text)
  TO fuzegate_broker, fuzegate_executor;
