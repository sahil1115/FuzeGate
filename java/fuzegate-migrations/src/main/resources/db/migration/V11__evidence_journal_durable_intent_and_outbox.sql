-- FuzeGate V11 (Phase 9): append-only evidence journal, the atomic dispatch-ready commit (intent
-- plus outbox), fenced outbox claims and conservative crash recovery. Runs as fuzegate_migrator.
--
-- * Evidence records are appended by deferred constraint triggers on the authoritative tables, so
--   they are written in the same transaction as the change they describe and at its commit: the
--   change and its evidence commit together or not at all. A failed append aborts the commit, so an
--   intent, an outbox entry or a dispatch fence whose evidence cannot be written never exists.
-- * Records form one hash chain per (tenant, stream): a task stream per task (everything bound to
--   the task: lifecycle, versions, assignments, decisions, approvals, grants, reservations, intents,
--   outbox claims, dispatches, receipts, settlement) and a tenant stream for records bound to no
--   task (kill state, unbound denials). Each record carries its sequence number, the previous
--   record's hash and its own hash, 'sha256:' || hex(SHA-256(hash_domain || 0x0A || body)). The body
--   is RFC 8785 canonical JSON of a flat object (ids, digests, codes, versions, times). The stream
--   head row is locked at commit, so concurrent appends serialize in commit order and the chain
--   records the order in which competing transactions won.
-- * Sensitive text is kept out of the chain: a task version's objective is stored as a separate,
--   salted payload and the record commits only its digest. Amounts, customer and order identifiers,
--   previews, receipt bodies and credentials never enter an evidence body.
-- * No runtime role can insert, update, delete or truncate evidence or change retention; only the
--   owner-run trigger functions append. Triggers forbid updates and deletes even for the owner. This
--   is DATABASE append-only, not independent WORM: the owning role can still alter or drop the
--   tables. External witness and export are Phase 14.
-- * fuzegate.commit_dispatch_intent is the one atomic dispatch-ready transaction: it re-checks the
--   task, kill state, decision, approval and grant, action, reservation, policy and idempotency
--   record under the reviewed lock order, claims the grant for the attempt (or accepts the same
--   attempt's earlier claim after a crash), writes the intent, binds the grant to it, moves the
--   action RESERVED -> INTENT_COMMITTED and enqueues the outbox entry. A refusal writes nothing.
-- * Outbox entries are claimed with an owner, a lease and a fencing token that grows with every
--   claim. The executor's dispatch fence requires the current owner, token and an unexpired lease,
--   so a worker whose claim was taken over can never fence, and the fence still admits one dispatch
--   per action. fuzegate.recover_dispatch decides conservatively after a crash: an intent that was
--   never fenced was never sent, so it is requeued or cancelled with its reservation released; a
--   fenced dispatch without a recorded outcome becomes UNKNOWN with its reservation held, and is
--   never resent.
-- * Lock order, extended: tasks, kill switches, approval requests, grants, actions, reservations,
--   executor dispatches, outbox entries, and at commit the tenant's evidence lock and then its
--   stream heads (always last).

------------------------------------------------------------------------------------------------
-- 1. Evidence settings, streams, records and separated payloads
------------------------------------------------------------------------------------------------
-- RFC 8785 canonical bytes of a flat JSON object whose values are strings, safe integers or
-- booleans (nulls are omitted). Keys are ASCII, so code-unit order is byte order.
CREATE FUNCTION fuzegate.evidence_canonical(doc jsonb) RETURNS bytea
LANGUAGE plpgsql IMMUTABLE STRICT AS $$
DECLARE
  k text;
  v jsonb;
  parts text[] := ARRAY[]::text[];
BEGIN
  IF jsonb_typeof(doc) <> 'object' THEN
    RAISE EXCEPTION 'fuzegate: an evidence body is a JSON object' USING ERRCODE = 'check_violation';
  END IF;
  FOR k, v IN SELECT e.key, e.value FROM jsonb_each(doc) e ORDER BY e.key COLLATE "C" LOOP
    IF k !~ '^[a-z][a-z0-9_]{0,63}$' THEN
      RAISE EXCEPTION 'fuzegate: evidence field name % is not allowed', k
        USING ERRCODE = 'check_violation';
    END IF;
    CASE jsonb_typeof(v)
      WHEN 'null' THEN
        CONTINUE;
      WHEN 'string', 'boolean' THEN
        NULL;
      WHEN 'number' THEN
        IF v::text !~ '^-?(0|[1-9][0-9]{0,14})$' THEN
          RAISE EXCEPTION 'fuzegate: evidence numbers are safe integers'
            USING ERRCODE = 'check_violation';
        END IF;
      ELSE
        RAISE EXCEPTION 'fuzegate: evidence bodies are flat' USING ERRCODE = 'check_violation';
    END CASE;
    parts := parts || ('"' || k || '":' || v::text);
  END LOOP;
  RETURN convert_to('{' || array_to_string(parts, ',') || '}', 'UTF8');
END
$$;

-- One row: retention and the honest assurance label. Changing it needs a reviewed migration.
CREATE TABLE fuzegate.evidence_settings (
  singleton        boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  schema_version   text NOT NULL,
  hash_domain      text NOT NULL,
  payload_domain   text NOT NULL,
  signature_domain text NOT NULL,
  signing_key_id   text,
  retention_days   integer NOT NULL CHECK (retention_days >= 365),
  assurance        text NOT NULL
);
INSERT INTO fuzegate.evidence_settings (schema_version, hash_domain, payload_domain,
    signature_domain, signing_key_id, retention_days, assurance)
VALUES ('fuzegate.evidence-record.v1', 'fuzegate:evidence-record:v1',
        'fuzegate:evidence-payload:v1', 'fuzegate:evidence-batch-root:v1', NULL, 2555,
        'DATABASE_APPEND_ONLY_NOT_INDEPENDENT_WORM');

CREATE FUNCTION fuzegate.forbid_truncate() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'fuzegate: TRUNCATE on % is not allowed (append-only evidence)', TG_TABLE_NAME
    USING ERRCODE = 'insufficient_privilege';
END
$$;

CREATE TRIGGER evidence_settings_fixed BEFORE UPDATE OR DELETE ON fuzegate.evidence_settings
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER evidence_settings_no_truncate BEFORE TRUNCATE ON fuzegate.evidence_settings
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

CREATE TABLE fuzegate.evidence_streams (
  tenant_id   fuzegate.identifier NOT NULL,
  stream_kind text NOT NULL CHECK (stream_kind IN ('TASK', 'TENANT')),
  stream_id   fuzegate.identifier NOT NULL,
  head_seq    bigint NOT NULL CHECK (head_seq >= 0),
  head_hash   fuzegate.digest NOT NULL,
  PRIMARY KEY (tenant_id, stream_kind, stream_id)
);

CREATE FUNCTION fuzegate.check_evidence_stream() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.head_seq <> 0 OR NEW.head_hash <> 'sha256:' || repeat('0', 64) THEN
      RAISE EXCEPTION 'fuzegate: an evidence stream starts empty' USING ERRCODE = 'check_violation';
    END IF;
  ELSIF (NEW.tenant_id, NEW.stream_kind, NEW.stream_id)
        IS DISTINCT FROM (OLD.tenant_id, OLD.stream_kind, OLD.stream_id)
     OR NEW.head_seq <> OLD.head_seq + 1
     OR NOT EXISTS (SELECT 1 FROM fuzegate.evidence_records r
                     WHERE r.tenant_id = NEW.tenant_id AND r.stream_kind = NEW.stream_kind
                       AND r.stream_id = NEW.stream_id AND r.seq = NEW.head_seq
                       AND r.record_hash = NEW.head_hash AND r.prev_hash = OLD.head_hash) THEN
    RAISE EXCEPTION 'fuzegate: a stream head moves only to its newly appended record'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER evidence_streams_checked BEFORE INSERT OR UPDATE ON fuzegate.evidence_streams
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_evidence_stream();
CREATE TRIGGER evidence_streams_no_delete BEFORE DELETE ON fuzegate.evidence_streams
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER evidence_streams_no_truncate BEFORE TRUNCATE ON fuzegate.evidence_streams
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Sensitive payloads, separate from the chain. content holds a salted canonical document, so the
-- digest in the chain reveals nothing once the content is erased (erasure is Phase 14; no runtime
-- role can erase or change a payload).
CREATE TABLE fuzegate.evidence_payloads (
  payload_digest fuzegate.digest PRIMARY KEY,
  tenant_id      fuzegate.identifier NOT NULL,
  payload_class  text NOT NULL CHECK (payload_class IN ('TASK_OBJECTIVE')),
  content        bytea,
  created_at     timestamptz NOT NULL DEFAULT now(),
  CHECK (payload_digest = fuzegate.record_digest('fuzegate:evidence-payload:v1', content))
);
CREATE TRIGGER evidence_payloads_append_only BEFORE UPDATE OR DELETE ON fuzegate.evidence_payloads
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER evidence_payloads_no_truncate BEFORE TRUNCATE ON fuzegate.evidence_payloads
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

CREATE TABLE fuzegate.evidence_records (
  tenant_id        fuzegate.identifier NOT NULL,
  stream_kind      text NOT NULL,
  stream_id        fuzegate.identifier NOT NULL,
  seq              bigint NOT NULL CHECK (seq >= 1),
  prev_hash        fuzegate.digest NOT NULL,
  record_hash      fuzegate.digest NOT NULL UNIQUE,
  record_type      text NOT NULL CHECK (record_type ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  schema_version   text NOT NULL,
  hash_domain      text NOT NULL,
  signature_domain text,
  signing_key_id   text,
  task_id          fuzegate.identifier,
  action_id        fuzegate.identifier,
  payload_digest   fuzegate.digest REFERENCES fuzegate.evidence_payloads (payload_digest),
  recorded_at      timestamptz NOT NULL,
  body             bytea NOT NULL,
  PRIMARY KEY (tenant_id, stream_kind, stream_id, seq),
  FOREIGN KEY (tenant_id, stream_kind, stream_id)
    REFERENCES fuzegate.evidence_streams (tenant_id, stream_kind, stream_id),
  CHECK (record_hash = fuzegate.record_digest(hash_domain, body)),
  -- Unsigned until Phase 14 signs batch roots; a record never claims a signature it lacks.
  CHECK (signing_key_id IS NULL AND signature_domain IS NULL)
);
CREATE INDEX evidence_records_by_action ON fuzegate.evidence_records (action_id)
  WHERE action_id IS NOT NULL;

-- Every insert extends its stream by exactly one, from the current head, and describes itself.
CREATE FUNCTION fuzegate.check_evidence_record() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  h fuzegate.evidence_streams%ROWTYPE;
  b jsonb := convert_from(NEW.body, 'UTF8')::jsonb;
BEGIN
  SELECT * INTO h FROM fuzegate.evidence_streams
   WHERE tenant_id = NEW.tenant_id AND stream_kind = NEW.stream_kind AND stream_id = NEW.stream_id
   FOR UPDATE;
  IF NOT FOUND OR NEW.seq <> h.head_seq + 1 OR NEW.prev_hash <> h.head_hash THEN
    RAISE EXCEPTION 'fuzegate: evidence is appended at its stream head only'
      USING ERRCODE = 'check_violation';
  END IF;
  IF fuzegate.evidence_canonical(b) <> NEW.body
     OR b ->> 'tenant_id' IS DISTINCT FROM NEW.tenant_id
     OR b ->> 'stream_kind' IS DISTINCT FROM NEW.stream_kind
     OR b ->> 'stream_id' IS DISTINCT FROM NEW.stream_id
     OR (b ->> 'seq')::bigint IS DISTINCT FROM NEW.seq
     OR b ->> 'prev_hash' IS DISTINCT FROM NEW.prev_hash
     OR b ->> 'record_type' IS DISTINCT FROM NEW.record_type
     OR b ->> 'schema_version' IS DISTINCT FROM NEW.schema_version
     OR b ->> 'hash_domain' IS DISTINCT FROM NEW.hash_domain
     OR b ->> 'task_id' IS DISTINCT FROM NEW.task_id
     OR b ->> 'action_id' IS DISTINCT FROM NEW.action_id
     OR b ->> 'payload_digest' IS DISTINCT FROM NEW.payload_digest THEN
    RAISE EXCEPTION 'fuzegate: an evidence body must be canonical and describe its record'
      USING ERRCODE = 'check_violation';
  END IF;
  UPDATE fuzegate.evidence_streams SET head_seq = NEW.seq, head_hash = NEW.record_hash
   WHERE tenant_id = NEW.tenant_id AND stream_kind = NEW.stream_kind AND stream_id = NEW.stream_id;
  RETURN NEW;
END
$$;
CREATE TRIGGER evidence_records_chained AFTER INSERT ON fuzegate.evidence_records
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_evidence_record();
CREATE TRIGGER evidence_records_append_only BEFORE UPDATE OR DELETE ON fuzegate.evidence_records
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER evidence_records_no_truncate BEFORE TRUNCATE ON fuzegate.evidence_records
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

------------------------------------------------------------------------------------------------
-- 2. Appending
------------------------------------------------------------------------------------------------
-- The acting service, from the login role (never current_user, which is the owner inside the
-- owner-run functions). The owning role stands in for operators and tests.
CREATE FUNCTION fuzegate.evidence_service() RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT CASE session_user
    WHEN 'fuzegate_broker' THEN 'BROKER'
    WHEN 'fuzegate_executor' THEN 'EXECUTOR'
    WHEN 'fuzegate_supervisor' THEN 'SUPERVISOR'
    WHEN 'fuzegate_control' THEN 'CONTROL_PLANE'
    ELSE 'OPERATOR'
  END
$$;

CREATE FUNCTION fuzegate.evidence_time(t timestamptz) RETURNS text
LANGUAGE sql IMMUTABLE STRICT AS $$
  SELECT to_char(t AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
$$;

CREATE FUNCTION fuzegate.append_evidence(
  p_tenant text, p_stream_kind text, p_stream_id text, p_type text, p_fields jsonb)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  s fuzegate.evidence_settings%ROWTYPE;
  h fuzegate.evidence_streams%ROWTYPE;
  at timestamptz := date_trunc('milliseconds', clock_timestamp());
  doc jsonb;
  body bytea;
  v_hash text;
BEGIN
  SELECT * INTO s FROM fuzegate.evidence_settings;
  -- One ordering point per tenant before any stream head: a transaction that appends to several
  -- streams (in any order) can never deadlock with another one on the heads.
  PERFORM pg_advisory_xact_lock(hashtextextended('fuzegate:evidence:' || p_tenant, 0));
  INSERT INTO fuzegate.evidence_streams (tenant_id, stream_kind, stream_id, head_seq, head_hash)
  VALUES (p_tenant, p_stream_kind, p_stream_id, 0, 'sha256:' || repeat('0', 64))
  ON CONFLICT DO NOTHING;
  SELECT * INTO h FROM fuzegate.evidence_streams
   WHERE tenant_id = p_tenant AND stream_kind = p_stream_kind AND stream_id = p_stream_id
   FOR UPDATE;
  doc := jsonb_strip_nulls(p_fields) || jsonb_build_object(
    'schema_version', s.schema_version,
    'hash_domain', s.hash_domain,
    'tenant_id', p_tenant,
    'stream_kind', p_stream_kind,
    'stream_id', p_stream_id,
    'seq', h.head_seq + 1,
    'prev_hash', h.head_hash,
    'record_type', p_type,
    'service', fuzegate.evidence_service(),
    'db_role', session_user::text,
    'recorded_at', fuzegate.evidence_time(at));
  body := fuzegate.evidence_canonical(doc);
  v_hash := fuzegate.record_digest(s.hash_domain, body);
  INSERT INTO fuzegate.evidence_records (tenant_id, stream_kind, stream_id, seq, prev_hash,
      record_hash, record_type, schema_version, hash_domain, task_id, action_id, payload_digest,
      recorded_at, body)
  VALUES (p_tenant, p_stream_kind, p_stream_id, h.head_seq + 1, h.head_hash, v_hash, p_type,
          s.schema_version, s.hash_domain, doc ->> 'task_id', doc ->> 'action_id',
          doc ->> 'payload_digest', at, body);
  RETURN v_hash;
END
$$;

-- Records bound to a task go to its stream; others to the tenant stream.
CREATE FUNCTION fuzegate.append_bound_evidence(p_tenant text, p_task text, p_type text,
                                               p_fields jsonb)
RETURNS text
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT fuzegate.append_evidence(p_tenant, CASE WHEN p_task IS NULL THEN 'TENANT' ELSE 'TASK' END,
                                  COALESCE(p_task, p_tenant), p_type, p_fields)
$$;

-- The action fields every action-bound record repeats: proposal and action digests and the task
-- binding, so any record correlates with the provider's record (through the downstream key), the
-- grant and the budget ledger by action id.
CREATE FUNCTION fuzegate.evidence_action_fields(p_action text) RETURNS jsonb
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT jsonb_build_object(
           'action_id', a.action_id::text, 'operation', a.operation,
           'proposal_digest', a.request_digest::text, 'action_digest', a.action_digest::text,
           'task_id', a.task_id::text, 'contract_version', a.contract_version,
           'contract_digest', a.contract_digest::text,
           'lifecycle_generation', a.lifecycle_generation)
    FROM fuzegate.actions a WHERE a.action_id = p_action
$$;

-- The record's own task binding (TINV-11): it overrides the action's, which is empty before the
-- action is bound.
CREATE FUNCTION fuzegate.evidence_task_binding(p_task text, p_version integer, p_digest text,
                                          p_generation bigint) RETURNS jsonb
LANGUAGE sql IMMUTABLE AS $$
  SELECT jsonb_build_object('task_id', p_task, 'contract_version', p_version,
                            'contract_digest', p_digest, 'lifecycle_generation', p_generation)
$$;

------------------------------------------------------------------------------------------------
-- 3. What is recorded (deferred: appended at commit, in the order the changes happened)
------------------------------------------------------------------------------------------------
-- 3a. Task lifecycle: creation, activation, pause/resume, completion, expiry, revocation and
-- version changes, with the recorded actor and reason. The control plane must record both.
CREATE FUNCTION fuzegate.evidence_task() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  e fuzegate.task_lifecycle_events%ROWTYPE;
  p fuzegate.task_version_publications%ROWTYPE;
  c fuzegate.task_contract_versions%ROWTYPE;
  v_type text;
  v_actor text;
  v_actor_id text;
  v_reason text;
BEGIN
  IF TG_OP = 'UPDATE'
     AND (NEW.lifecycle_state, NEW.current_contract_version, NEW.lifecycle_generation)
         IS NOT DISTINCT FROM
         (OLD.lifecycle_state, OLD.current_contract_version, OLD.lifecycle_generation) THEN
    RETURN NULL;
  END IF;
  SELECT * INTO c FROM fuzegate.task_contract_versions
   WHERE task_id = NEW.task_id AND contract_version = NEW.current_contract_version;
  SELECT * INTO e FROM fuzegate.task_lifecycle_events
   WHERE task_id = NEW.task_id AND to_generation = NEW.lifecycle_generation;
  IF TG_OP = 'UPDATE' AND NEW.current_contract_version <> OLD.current_contract_version THEN
    SELECT * INTO p FROM fuzegate.task_version_publications
     WHERE task_id = NEW.task_id AND contract_version = NEW.current_contract_version;
    v_type := 'TASK_VERSION_CHANGED';
    v_actor := p.published_by_type;
    v_actor_id := p.published_by_id;
    v_reason := CASE WHEN p.change_class IS NOT NULL THEN 'CHANGE_' || p.change_class END;
  ELSE
    v_type := CASE
      WHEN TG_OP = 'INSERT' THEN 'TASK_CREATED'
      WHEN NEW.lifecycle_state = 'ACTIVE' AND OLD.lifecycle_state = 'PAUSED' THEN 'TASK_RESUMED'
      ELSE 'TASK_' || CASE NEW.lifecycle_state
        WHEN 'ACTIVE' THEN 'ACTIVATED' ELSE NEW.lifecycle_state END
    END;
    v_actor := e.actor_type;
    v_actor_id := e.actor_id;
    v_reason := e.reason_code;
  END IF;
  IF v_actor IS NULL AND session_user = 'fuzegate_control' THEN
    RAISE EXCEPTION 'fuzegate: a task change by the control plane records its actor and reason'
      USING ERRCODE = 'check_violation';
  END IF;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id, v_type, jsonb_build_object(
    'task_id', NEW.task_id::text, 'root_task_id', NEW.root_task_id::text,
    'contract_version', NEW.current_contract_version,
    'contract_digest', c.contract_digest::text,
    'lifecycle_generation', NEW.lifecycle_generation,
    'lifecycle_state', NEW.lifecycle_state,
    'from_state', CASE WHEN TG_OP = 'UPDATE' THEN OLD.lifecycle_state END,
    'from_generation', CASE WHEN TG_OP = 'UPDATE' THEN OLD.lifecycle_generation END,
    'from_contract_version', CASE WHEN TG_OP = 'UPDATE' THEN OLD.current_contract_version END,
    'event_id', e.event_id::text, 'change_id', p.change_id::text,
    'actor_type', COALESCE(v_actor, 'NOT_RECORDED'), 'actor_id', v_actor_id::text,
    'reason_code', COALESCE(v_reason, 'NOT_RECORDED')));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_tasks AFTER INSERT OR UPDATE ON fuzegate.tasks
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_task();

-- 3b. Immutable contract versions. The objective is sensitive free text: it goes to a separate,
-- salted payload and the chain commits only that payload's digest.
CREATE FUNCTION fuzegate.evidence_task_version() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_objective text := convert_from(NEW.canonical_body, 'UTF8')::jsonb ->> 'objective';
  v_content bytea;
  v_payload text;
BEGIN
  IF v_objective IS NOT NULL THEN
    v_content := fuzegate.evidence_canonical(jsonb_build_object(
      'payload_class', 'TASK_OBJECTIVE', 'tenant_id', NEW.tenant_id::text,
      'task_id', NEW.task_id::text, 'contract_version', NEW.contract_version,
      'salt', replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', ''),
      'text', v_objective));
    v_payload := fuzegate.record_digest('fuzegate:evidence-payload:v1', v_content);
    INSERT INTO fuzegate.evidence_payloads (payload_digest, tenant_id, payload_class, content)
    VALUES (v_payload, NEW.tenant_id, 'TASK_OBJECTIVE', v_content);
  END IF;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id, 'TASK_VERSION_RECORDED',
    jsonb_build_object(
      'task_id', NEW.task_id::text, 'contract_version', NEW.contract_version,
      'contract_digest', NEW.contract_digest::text, 'contract_schema', NEW.schema_version,
      'environment', NEW.environment, 'payload_digest', v_payload,
      'actor_type', fuzegate.evidence_service(), 'reason_code', 'VERSION_RECORDED'));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_task_versions AFTER INSERT ON fuzegate.task_contract_versions
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_task_version();

-- 3c. Trusted assignment and its revocation.
CREATE FUNCTION fuzegate.evidence_binding() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.revoked_at IS NOT DISTINCT FROM OLD.revoked_at THEN
    RETURN NULL;
  END IF;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id,
    CASE TG_OP WHEN 'INSERT' THEN 'TASK_ASSIGNED' ELSE 'TASK_ASSIGNMENT_REVOKED' END,
    jsonb_build_object(
      'task_id', NEW.task_id::text, 'binding_id', NEW.binding_id::text,
      'workload_id', NEW.workload_id::text, 'run_id', NEW.run_id::text,
      'initiating_principal', NEW.initiating_principal::text, 'environment', NEW.environment,
      'actor_type', CASE TG_OP WHEN 'INSERT' THEN NEW.bound_by_type
                               ELSE fuzegate.evidence_service() END,
      'actor_id', CASE TG_OP WHEN 'INSERT' THEN NEW.bound_by_id::text END,
      'reason_code', CASE TG_OP WHEN 'INSERT' THEN 'ASSIGNED' ELSE 'ASSIGNMENT_REVOKED' END,
      'expires_at', fuzegate.evidence_time(NEW.expires_at)));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_task_bindings AFTER INSERT OR UPDATE ON fuzegate.task_bindings
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_binding();

-- 3d. Every action state change, with the recorded actor and reason when history holds them.
CREATE FUNCTION fuzegate.evidence_action() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  hist fuzegate.action_state_history%ROWTYPE;
BEGIN
  IF NEW.state = OLD.state THEN
    RETURN NULL;
  END IF;
  SELECT * INTO hist FROM fuzegate.action_state_history
   WHERE action_id = NEW.action_id AND from_state = OLD.state AND to_state = NEW.state
   ORDER BY seq DESC LIMIT 1;
  PERFORM fuzegate.append_bound_evidence(NEW.tenant_id, NEW.task_id, 'ACTION_STATE',
    jsonb_build_object(
      'action_id', NEW.action_id::text, 'operation', NEW.operation,
      'proposal_digest', NEW.request_digest::text, 'action_digest', NEW.action_digest::text,
      'task_id', NEW.task_id::text, 'contract_version', NEW.contract_version,
      'contract_digest', NEW.contract_digest::text,
      'lifecycle_generation', NEW.lifecycle_generation,
      'from_state', OLD.state, 'to_state', NEW.state, 'state_version', NEW.state_version,
      'actor_type', COALESCE(hist.actor, fuzegate.evidence_service()),
      'reason_code', COALESCE(hist.reason_code, 'NOT_RECORDED')));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_actions AFTER UPDATE ON fuzegate.actions
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_action();

-- 3e. Decisions with their policy revision and bundle.
CREATE FUNCTION fuzegate.evidence_decision() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  b jsonb := convert_from(NEW.canonical_body, 'UTF8')::jsonb;
BEGIN
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id, 'DECISION',
    fuzegate.evidence_action_fields(NEW.action_id)
      || fuzegate.evidence_task_binding(NEW.task_id, NEW.contract_version, NEW.contract_digest,
                                        NEW.lifecycle_generation)
      || jsonb_build_object(
      'decision_id', NEW.decision_id::text, 'outcome', NEW.outcome,
      'decision_digest', fuzegate.record_digest('fuzegate:record:v1', NEW.canonical_body),
      'decided_action_digest', NEW.action_digest::text,
      'policy_revision', (b -> 'policy' ->> 'revision')::bigint,
      'policy_bundle_digest', b -> 'policy' ->> 'bundle_digest',
      'risk_revision', (b ->> 'risk_revision')::bigint,
      'actor_type', fuzegate.evidence_service(), 'reason_code', 'DECIDED_' || NEW.outcome));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_decisions AFTER INSERT ON fuzegate.decisions
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_decision();

-- 3f. Approval requests and their outcome.
CREATE FUNCTION fuzegate.evidence_approval() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.status = OLD.status THEN
    RETURN NULL;
  END IF;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id,
    CASE TG_OP WHEN 'INSERT' THEN 'APPROVAL_REQUESTED' ELSE 'APPROVAL_' || NEW.status END,
    fuzegate.evidence_action_fields(NEW.action_id)
      || fuzegate.evidence_task_binding(NEW.task_id, NEW.contract_version, NEW.contract_digest,
                                        NEW.lifecycle_generation)
      || jsonb_build_object(
      'approval_id', NEW.approval_id::text, 'approval_status', NEW.status,
      'approval_envelope_digest', NEW.envelope_digest::text,
      'preview_digest', NEW.preview_digest::text, 'tier', NEW.tier,
      'executor_id', NEW.executor_id::text,
      'actor_type', fuzegate.evidence_service(),
      'reason_code', COALESCE(NEW.status_reason, 'APPROVAL_REQUESTED')));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_approval_requests
  AFTER INSERT OR UPDATE ON fuzegate.approval_requests
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_approval();

-- 3g. Grants: issued, claimed by an attempt, bound to an intent, revoked.
CREATE FUNCTION fuzegate.evidence_grant() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_type text;
  v_reason text;
BEGIN
  IF TG_OP = 'INSERT' THEN
    v_type := 'GRANT_ISSUED';
    v_reason := 'GRANT_ISSUED';
  ELSIF NEW.consumed_by_attempt_id IS DISTINCT FROM OLD.consumed_by_attempt_id THEN
    v_type := 'GRANT_CLAIMED';
    v_reason := 'CLAIMED_BY_ATTEMPT';
  ELSIF NEW.consumed_by_intent_id IS DISTINCT FROM OLD.consumed_by_intent_id THEN
    v_type := 'GRANT_BOUND_TO_INTENT';
    v_reason := 'INTENT_COMMITTED';
  ELSIF NEW.revoked_at IS DISTINCT FROM OLD.revoked_at THEN
    v_type := 'GRANT_REVOKED';
    v_reason := NEW.revocation_reason;
  ELSE
    RETURN NULL;
  END IF;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id, v_type,
    fuzegate.evidence_action_fields(NEW.action_id)
      || fuzegate.evidence_task_binding(NEW.task_id, NEW.contract_version, NEW.contract_digest,
                                        NEW.lifecycle_generation)
      || jsonb_build_object(
      'grant_id', NEW.grant_id::text, 'approval_id', NEW.approval_id::text,
      'grant_payload_digest', NEW.payload_digest::text,
      'execution_envelope_digest', NEW.envelope_digest::text,
      'executor_id', NEW.executor_id::text, 'signing_key_id', NEW.signing_key_id,
      'grant_expires_at', fuzegate.evidence_time(NEW.expires_at),
      'attempt_id', NEW.consumed_by_attempt_id::text,
      'intent_id', NEW.consumed_by_intent_id::text,
      'actor_type', fuzegate.evidence_service(), 'reason_code', v_reason));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_approval_grants
  AFTER INSERT OR UPDATE ON fuzegate.approval_grants
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_grant();

-- 3h. Reservations and settlement (SETTLED, RELEASED, HELD_UNKNOWN).
CREATE FUNCTION fuzegate.evidence_reservation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.state = OLD.state THEN
    RETURN NULL;
  END IF;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id,
    'RESERVATION_' || NEW.state,
    fuzegate.evidence_action_fields(NEW.action_id)
      || fuzegate.evidence_task_binding(NEW.task_id, NEW.contract_version, NEW.contract_digest,
                                        NEW.lifecycle_generation)
      || jsonb_build_object(
      'reservation_id', NEW.reservation_id::text, 'reservation_state', NEW.state,
      'from_reservation_state', CASE WHEN TG_OP = 'UPDATE' THEN OLD.state END,
      'root_task_id', NEW.root_task_id::text, 'run_id', NEW.run_id::text,
      'reservation_expires_at', fuzegate.evidence_time(NEW.expires_at),
      'actor_type', fuzegate.evidence_service(),
      'reason_code', CASE WHEN TG_OP = 'INSERT' THEN 'RESERVED' ELSE 'OUTCOME_APPLIED' END));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_reservations AFTER INSERT OR UPDATE ON fuzegate.reservations
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_reservation();

-- 3i. The durable pre-dispatch intent.
CREATE FUNCTION fuzegate.evidence_intent() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id, 'INTENT_COMMITTED',
    fuzegate.evidence_action_fields(NEW.action_id)
      || fuzegate.evidence_task_binding(NEW.task_id, NEW.contract_version, NEW.contract_digest,
                                        NEW.lifecycle_generation)
      || jsonb_build_object(
      'intent_id', NEW.intent_id::text, 'attempt_number', NEW.attempt_number,
      'intent_digest', fuzegate.record_digest('fuzegate:record:v1', NEW.canonical_body),
      'execution_envelope_digest', NEW.envelope_digest::text,
      'reservation_id', NEW.reservation_id::text, 'grant_id', NEW.grant_id::text,
      'provider_idempotency_key', NEW.provider_idempotency_key::text,
      'actor_type', fuzegate.evidence_service(), 'reason_code', 'INTENT_COMMITTED'));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_execution_intents AFTER INSERT ON fuzegate.execution_intents
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_intent();

-- 3j. External receipts and reconciliation results (digests only; bodies stay in the receipt).
CREATE FUNCTION fuzegate.evidence_receipt() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id,
    CASE NEW.source WHEN 'RECONCILIATION' THEN 'RECONCILIATION_RECORDED'
                    ELSE 'RECEIPT_RECORDED' END,
    fuzegate.evidence_action_fields(NEW.action_id)
      || fuzegate.evidence_task_binding(NEW.task_id, NEW.contract_version, NEW.contract_digest,
                                        NEW.lifecycle_generation)
      || jsonb_build_object(
      'receipt_id', NEW.receipt_id::text, 'intent_id', NEW.intent_id::text,
      'outcome', NEW.outcome, 'receipt_source', NEW.source,
      'receipt_digest', fuzegate.record_digest('fuzegate:record:v1', NEW.canonical_body),
      'actor_type', fuzegate.evidence_service(), 'reason_code', 'OUTCOME_' || NEW.outcome));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_outcome_receipts AFTER INSERT ON fuzegate.outcome_receipts
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_receipt();

-- 3k. Tenant kill state (tenant stream).
CREATE FUNCTION fuzegate.evidence_kill() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TENANT', NEW.tenant_id, 'KILL_STATE',
    jsonb_build_object('kill_generation', NEW.generation, 'kill_state', NEW.state,
                       'actor_type', fuzegate.evidence_service(),
                       'reason_code', NEW.reason_code));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_kill_switches AFTER INSERT OR UPDATE ON fuzegate.kill_switches
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_kill();

------------------------------------------------------------------------------------------------
-- 4. The dispatch outbox and fenced dispatch records
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.dispatch_outbox (
  intent_id        fuzegate.identifier PRIMARY KEY
    REFERENCES fuzegate.execution_intents (intent_id),
  action_id        fuzegate.identifier NOT NULL UNIQUE REFERENCES fuzegate.actions (action_id),
  tenant_id        fuzegate.identifier NOT NULL,
  task_id          fuzegate.identifier NOT NULL,
  executor_id      fuzegate.identifier NOT NULL,
  order_body       bytea NOT NULL,
  order_digest     fuzegate.digest NOT NULL,
  status           text NOT NULL CHECK (status IN ('PENDING', 'CLAIMED', 'DONE', 'ABANDONED')),
  claim_owner      fuzegate.identifier,
  claim_token      bigint NOT NULL DEFAULT 0 CHECK (claim_token >= 0),
  claims           integer NOT NULL DEFAULT 0 CHECK (claims >= 0),
  lease_expires_at timestamptz,
  available_at     timestamptz NOT NULL DEFAULT now(),
  last_reason      text CHECK (last_reason ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  created_at       timestamptz NOT NULL DEFAULT now(),
  finished_at      timestamptz,
  CHECK (order_digest = fuzegate.record_digest('fuzegate:dispatch-order:v1', order_body)),
  CHECK ((status = 'CLAIMED') = (claim_owner IS NOT NULL AND lease_expires_at IS NOT NULL)),
  CHECK ((status IN ('DONE', 'ABANDONED')) = (finished_at IS NOT NULL))
);
CREATE INDEX dispatch_outbox_ready ON fuzegate.dispatch_outbox (executor_id, status, available_at);

CREATE FUNCTION fuzegate.check_outbox() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'PENDING' OR NEW.claim_token <> 0 OR NEW.claims <> 0
       OR NEW.finished_at IS NOT NULL THEN
      RAISE EXCEPTION 'fuzegate: outbox entries are enqueued PENDING and unclaimed'
        USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
  END IF;
  IF (NEW.intent_id, NEW.action_id, NEW.tenant_id, NEW.task_id, NEW.executor_id, NEW.order_body,
      NEW.order_digest, NEW.created_at)
     IS DISTINCT FROM
     (OLD.intent_id, OLD.action_id, OLD.tenant_id, OLD.task_id, OLD.executor_id, OLD.order_body,
      OLD.order_digest, OLD.created_at)
     OR OLD.status IN ('DONE', 'ABANDONED') THEN
    RAISE EXCEPTION 'fuzegate: an outbox entry''s order is immutable and a finished entry is final'
      USING ERRCODE = 'check_violation';
  END IF;
  -- Every claim takes a new fencing token; nothing else changes the token or the claim count.
  IF NEW.status = 'CLAIMED' AND (OLD.status <> 'CLAIMED' OR NEW.claim_token <> OLD.claim_token) THEN
    IF NEW.claim_token <> OLD.claim_token + 1 OR NEW.claims <> OLD.claims + 1
       OR (OLD.status = 'CLAIMED' AND OLD.lease_expires_at > now()) THEN
      RAISE EXCEPTION 'fuzegate: a claim takes the next token, and only from an unheld entry'
        USING ERRCODE = 'check_violation';
    END IF;
  ELSIF NEW.claim_token <> OLD.claim_token OR NEW.claims <> OLD.claims
        OR (NEW.status = 'CLAIMED'
            AND (NEW.claim_owner, NEW.lease_expires_at)
                IS DISTINCT FROM (OLD.claim_owner, OLD.lease_expires_at)) THEN
    RAISE EXCEPTION 'fuzegate: a claim changes only by being taken, released or finished'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER dispatch_outbox_checked BEFORE INSERT OR UPDATE ON fuzegate.dispatch_outbox
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_outbox();
CREATE TRIGGER dispatch_outbox_no_delete BEFORE DELETE ON fuzegate.dispatch_outbox
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE FUNCTION fuzegate.evidence_outbox() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF TG_OP = 'UPDATE' AND NEW.status = OLD.status AND NEW.claim_token = OLD.claim_token THEN
    RETURN NULL;
  END IF;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', NEW.task_id,
    CASE WHEN TG_OP = 'INSERT' THEN 'OUTBOX_ENQUEUED'
         WHEN NEW.status = 'PENDING' THEN 'OUTBOX_RELEASED'
         ELSE 'OUTBOX_' || NEW.status END,
    fuzegate.evidence_action_fields(NEW.action_id) || jsonb_build_object(
      'intent_id', NEW.intent_id::text, 'order_digest', NEW.order_digest::text,
      'executor_id', NEW.executor_id::text, 'outbox_status', NEW.status,
      'claim_owner', NEW.claim_owner::text, 'claim_token', NEW.claim_token,
      'lease_expires_at', fuzegate.evidence_time(NEW.lease_expires_at),
      'actor_type', fuzegate.evidence_service(),
      'reason_code', COALESCE(NEW.last_reason,
                              CASE NEW.status WHEN 'CLAIMED' THEN 'CLAIMED' ELSE 'ENQUEUED' END)));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_dispatch_outbox AFTER INSERT OR UPDATE ON fuzegate.dispatch_outbox
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_outbox();

-- The fence records which claim it admitted.
ALTER TABLE fuzegate.executor_dispatches
  ADD COLUMN claim_owner fuzegate.identifier,
  ADD COLUMN claim_token bigint;

CREATE OR REPLACE FUNCTION fuzegate.check_executor_dispatch_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.outcome IS NOT NULL
     OR (NEW.intent_id, NEW.action_id, NEW.tenant_id, NEW.executor_id, NEW.fenced_at,
         NEW.claim_owner, NEW.claim_token)
        IS DISTINCT FROM
        (OLD.intent_id, OLD.action_id, OLD.tenant_id, OLD.executor_id, OLD.fenced_at,
         OLD.claim_owner, OLD.claim_token) THEN
    RAISE EXCEPTION 'fuzegate: a dispatch records its outcome once and nothing else changes'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;

CREATE FUNCTION fuzegate.evidence_dispatch() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_task text;
BEGIN
  SELECT task_id INTO v_task FROM fuzegate.execution_intents WHERE intent_id = NEW.intent_id;
  PERFORM fuzegate.append_evidence(NEW.tenant_id, 'TASK', v_task, 'DISPATCH_FENCED',
    fuzegate.evidence_action_fields(NEW.action_id) || jsonb_build_object(
      'intent_id', NEW.intent_id::text, 'executor_id', NEW.executor_id::text,
      'claim_owner', NEW.claim_owner::text, 'claim_token', NEW.claim_token,
      'actor_type', fuzegate.evidence_service(), 'reason_code', 'DISPATCH_FENCED'));
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER evidence_executor_dispatches
  AFTER INSERT ON fuzegate.executor_dispatches
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION fuzegate.evidence_dispatch();

------------------------------------------------------------------------------------------------
-- 5. The atomic dispatch-ready commit
------------------------------------------------------------------------------------------------
-- p_order_body: the canonical internal dispatch order (intent and resolved action), stored in the
-- outbox; p_intent_body: the intent's canonical bytes (the order's intent member);
-- p_grant_payload_digest: the claimed grant's payload digest, or NULL without approval. Returns
-- COMMITTED, ALREADY_COMMITTED (the same intent was committed before: a retry after a lost reply)
-- or a refusal code; a refusal writes nothing.
CREATE FUNCTION fuzegate.commit_dispatch_intent(
  p_order_body bytea, p_intent_body bytea, p_grant_payload_digest text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  ord jsonb;
  it jsonb;
  env jsonb;
  st jsonb;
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
  v_decision text;
  v_status text;
  v_state text;
  v_environment text;
  v_revision bigint;
  v_bundle text;
  prior fuzegate.execution_intents%ROWTYPE;
  k fuzegate.kill_switches%ROWTYPE;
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
  -- ... the authorization that decided, then the approval request and grant ...
  SELECT outcome INTO v_decision FROM fuzegate.decisions
   WHERE action_id = v_action ORDER BY evaluated_at DESC, decision_id DESC LIMIT 1;
  IF v_decision IS NULL THEN
    RETURN 'AUTHORIZATION_MISSING';
  END IF;
  IF v_decision = 'DENY' THEN
    RETURN 'AUTHORIZATION_DENIED';
  END IF;
  IF v_decision = 'REQUIRE_APPROVAL' AND v_grant IS NULL THEN
    RETURN 'GRANT_MISSING';
  END IF;
  IF v_decision = 'ALLOW' AND v_grant IS NOT NULL THEN
    RETURN 'GRANT_UNEXPECTED';
  END IF;
  IF v_grant IS NULL AND p_grant_payload_digest IS NOT NULL THEN
    RETURN 'GRANT_UNEXPECTED';
  END IF;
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
  IF NOT EXISTS (SELECT 1 FROM fuzegate.idempotency_records d
                  WHERE d.action_id = v_action
                    AND d.downstream_key = env ->> 'provider_idempotency_key') THEN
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
-- 6. Fenced outbox claims
------------------------------------------------------------------------------------------------
-- Claims up to p_limit dispatchable entries for this executor: PENDING and due, or CLAIMED with an
-- expired lease, whose action has not been fenced. Each claim takes the next fencing token.
CREATE FUNCTION fuzegate.claim_dispatch_outbox(
  p_executor_id text, p_owner text, p_lease_seconds integer, p_limit integer)
RETURNS TABLE (intent_id text, claim_token bigint, order_body bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
BEGIN
  IF p_lease_seconds NOT BETWEEN 5 AND 300 OR p_owner !~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$' THEN
    RAISE EXCEPTION 'fuzegate: a claim needs an owner and a lease of 5 to 300 seconds'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN QUERY
  WITH picked AS (
    SELECT o.intent_id FROM fuzegate.dispatch_outbox o
      JOIN fuzegate.actions a ON a.action_id = o.action_id
     WHERE o.executor_id = p_executor_id AND a.state = 'INTENT_COMMITTED' AND o.claims < 8
       AND ((o.status = 'PENDING' AND o.available_at <= now())
            OR (o.status = 'CLAIMED' AND o.lease_expires_at <= now()))
     ORDER BY o.created_at, o.intent_id
     LIMIT least(greatest(p_limit, 1), 32)
     FOR UPDATE OF o SKIP LOCKED)
  UPDATE fuzegate.dispatch_outbox o
     SET status = 'CLAIMED', claim_owner = p_owner, claim_token = o.claim_token + 1,
         claims = o.claims + 1, last_reason = 'CLAIMED',
         lease_expires_at = now() + make_interval(secs => p_lease_seconds)
    FROM picked
   WHERE o.intent_id = picked.intent_id
  RETURNING o.intent_id::text, o.claim_token, o.order_body;
END
$$;

-- Claims one named entry (the internal dispatch route; it does not wait out a worker's back-off).
-- Outcome: CLAIMED, NO_ENTRY, WRONG_EXECUTOR, FINISHED, NOT_DISPATCHABLE (fenced or moved on),
-- CLAIM_HELD (another owner's live lease) or CLAIM_LIMIT.
CREATE FUNCTION fuzegate.claim_dispatch_entry(
  p_intent_id text, p_executor_id text, p_owner text, p_lease_seconds integer)
RETURNS TABLE (outcome text, claim_token bigint, order_body bytea)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
  o fuzegate.dispatch_outbox%ROWTYPE;
  v_state text;
BEGIN
  IF p_lease_seconds NOT BETWEEN 5 AND 300 OR p_owner !~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$' THEN
    RAISE EXCEPTION 'fuzegate: a claim needs an owner and a lease of 5 to 300 seconds'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO o FROM fuzegate.dispatch_outbox d WHERE d.intent_id = p_intent_id FOR UPDATE;
  IF NOT FOUND THEN
    RETURN QUERY SELECT 'NO_ENTRY'::text, NULL::bigint, NULL::bytea;
    RETURN;
  END IF;
  IF o.executor_id <> p_executor_id THEN
    RETURN QUERY SELECT 'WRONG_EXECUTOR'::text, NULL::bigint, NULL::bytea;
    RETURN;
  END IF;
  IF o.status IN ('DONE', 'ABANDONED') THEN
    RETURN QUERY SELECT 'FINISHED'::text, NULL::bigint, NULL::bytea;
    RETURN;
  END IF;
  SELECT state INTO v_state FROM fuzegate.actions WHERE action_id = o.action_id;
  IF v_state <> 'INTENT_COMMITTED' THEN
    RETURN QUERY SELECT 'NOT_DISPATCHABLE'::text, NULL::bigint, NULL::bytea;
    RETURN;
  END IF;
  IF o.status = 'CLAIMED' AND o.lease_expires_at > now() THEN
    RETURN QUERY SELECT 'CLAIM_HELD'::text, NULL::bigint, NULL::bytea;
    RETURN;
  END IF;
  IF o.claims >= 8 THEN
    RETURN QUERY SELECT 'CLAIM_LIMIT'::text, NULL::bigint, NULL::bytea;
    RETURN;
  END IF;
  UPDATE fuzegate.dispatch_outbox d
     SET status = 'CLAIMED', claim_owner = p_owner, claim_token = d.claim_token + 1,
         claims = d.claims + 1, last_reason = 'CLAIMED',
         lease_expires_at = now() + make_interval(secs => p_lease_seconds)
   WHERE d.intent_id = p_intent_id;
  RETURN QUERY SELECT 'CLAIMED'::text, o.claim_token + 1, o.order_body;
END
$$;

-- Gives an unfenced claim back (a refusal before or at the fence): the entry is PENDING again after
-- a short back-off, for another attempt or for recovery to cancel. A fenced claim is kept.
CREATE FUNCTION fuzegate.release_dispatch_claim(
  p_intent_id text, p_owner text, p_claim_token bigint, p_reason text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  o fuzegate.dispatch_outbox%ROWTYPE;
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
  UPDATE fuzegate.dispatch_outbox
     SET status = 'PENDING', claim_owner = NULL, lease_expires_at = NULL,
         available_at = now() + make_interval(secs => least(5 * o.claims, 60)),
         last_reason = CASE WHEN p_reason ~ '^[A-Z][A-Z0-9_]{1,63}$' THEN p_reason
                            ELSE 'RELEASED' END
   WHERE intent_id = p_intent_id;
  RETURN 'RELEASED';
END
$$;

------------------------------------------------------------------------------------------------
-- 7. The dispatch fence, now also requiring the current outbox claim
------------------------------------------------------------------------------------------------
DROP FUNCTION fuzegate.fence_executor_dispatch(text, text, text, bigint, bigint, text);

CREATE FUNCTION fuzegate.fence_executor_dispatch(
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
  -- The outbox claim: only the current owner, with the current token and a live lease.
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

------------------------------------------------------------------------------------------------
-- 8. Recording the outcome: also finishes the outbox entry; a late outcome after recovery is kept
------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fuzegate.record_executor_outcome(
  p_intent_id text, p_executor_id text, p_outcome text, p_source text, p_receipt_id text,
  p_receipt_body bytea)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  d fuzegate.executor_dispatches%ROWTYPE;
  i fuzegate.execution_intents%ROWTYPE;
  a fuzegate.actions%ROWTYPE;
  body jsonb;
  v_result text;
BEGIN
  SELECT * INTO d FROM fuzegate.executor_dispatches WHERE intent_id = p_intent_id;
  IF NOT FOUND THEN
    RETURN 'NOT_FENCED';
  END IF;
  -- Lock order: action, dispatch, outbox.
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = d.action_id FOR UPDATE;
  SELECT * INTO d FROM fuzegate.executor_dispatches WHERE intent_id = p_intent_id FOR UPDATE;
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
  IF a.state = 'DISPATCHING' THEN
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
    v_result := 'RECORDED';
  ELSIF a.state = 'UNKNOWN' THEN
    -- Recovery already declared the outcome lost. Keep the executor's receipt as evidence; the
    -- action stays UNKNOWN until reconciliation establishes the outcome authoritatively.
    v_result := 'RECORDED_AFTER_RECOVERY';
  ELSE
    RETURN 'ACTION_NOT_DISPATCHING';
  END IF;
  INSERT INTO fuzegate.outcome_receipts (receipt_id, intent_id, action_id, tenant_id, task_id,
      contract_version, contract_digest, lifecycle_generation, outcome, source, recorded_at,
      canonical_body)
  VALUES (p_receipt_id, i.intent_id, i.action_id, i.tenant_id, i.task_id, i.contract_version,
          i.contract_digest, i.lifecycle_generation, p_outcome, p_source, now(), p_receipt_body);
  UPDATE fuzegate.executor_dispatches
     SET outcome = p_outcome, receipt_id = p_receipt_id, recorded_at = now()
   WHERE intent_id = p_intent_id;
  UPDATE fuzegate.dispatch_outbox
     SET status = 'DONE', claim_owner = NULL, lease_expires_at = NULL, finished_at = now(),
         last_reason = 'OUTCOME_' || p_outcome
   WHERE intent_id = p_intent_id AND status IN ('PENDING', 'CLAIMED');
  RETURN v_result;
END
$$;

------------------------------------------------------------------------------------------------
-- 9. Conservative recovery
------------------------------------------------------------------------------------------------
-- Why a committed, never-fenced intent can never be dispatched (NULL while it still can). Plain
-- reads: every condition it tests only ever becomes true, never false again, and the fence
-- re-checks everything anyway.
CREATE FUNCTION fuzegate.intent_undispatchable(p_intent_id text) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  i fuzegate.execution_intents%ROWTYPE;
  t fuzegate.tasks%ROWTYPE;
  k fuzegate.kill_switches%ROWTYPE;
  r fuzegate.reservations%ROWTYPE;
  g fuzegate.approval_grants%ROWTYPE;
  st jsonb;
  v_environment text;
  v_revision bigint;
BEGIN
  SELECT * INTO i FROM fuzegate.execution_intents WHERE intent_id = p_intent_id;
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

-- Recovers one outbox entry whose claim lapsed (or that can no longer be dispatched). Outcomes:
-- REQUEUED (never fenced, still dispatchable), ABANDONED (never fenced, so never sent: the action
-- is cancelled and its reservation released), MARKED_UNKNOWN (fenced but no outcome recorded: the
-- request may have left, so the action is UNKNOWN and the reservation stays held; nothing is ever
-- resent), CLOSED (the action already moved on), LEASE_HELD, STILL_PENDING, NOTHING_TO_DO,
-- NO_ENTRY.
CREATE FUNCTION fuzegate.recover_dispatch(p_intent_id text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  o fuzegate.dispatch_outbox%ROWTYPE;
  a fuzegate.actions%ROWTYPE;
  v_fenced boolean;
  v_outcome text;
  v_reason text;
  v_seq integer;
BEGIN
  SELECT * INTO o FROM fuzegate.dispatch_outbox WHERE intent_id = p_intent_id;
  IF NOT FOUND THEN
    RETURN 'NO_ENTRY';
  END IF;
  -- Lock order: action, then outbox (as the fence and the outcome record).
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = o.action_id FOR UPDATE;
  SELECT * INTO o FROM fuzegate.dispatch_outbox WHERE intent_id = p_intent_id FOR UPDATE;
  IF o.status IN ('DONE', 'ABANDONED') THEN
    RETURN 'NOTHING_TO_DO';
  END IF;
  IF o.status = 'CLAIMED' AND o.lease_expires_at > now() THEN
    RETURN 'LEASE_HELD';
  END IF;
  SELECT true, d.outcome INTO v_fenced, v_outcome FROM fuzegate.executor_dispatches d
   WHERE d.intent_id = p_intent_id;
  v_fenced := COALESCE(v_fenced, false);
  v_seq := COALESCE((SELECT max(h.seq) FROM fuzegate.action_state_history h
                      WHERE h.action_id = a.action_id), 0) + 1;

  IF a.state = 'INTENT_COMMITTED' AND NOT v_fenced THEN
    v_reason := COALESCE(fuzegate.intent_undispatchable(p_intent_id),
                         CASE WHEN o.claims >= 8 THEN 'CLAIM_LIMIT' END);
    IF v_reason IS NULL THEN
      IF o.status = 'PENDING' THEN
        RETURN 'STILL_PENDING';
      END IF;
      UPDATE fuzegate.dispatch_outbox
         SET status = 'PENDING', claim_owner = NULL, lease_expires_at = NULL,
             available_at = now(), last_reason = 'LEASE_EXPIRED'
       WHERE intent_id = p_intent_id;
      RETURN 'REQUEUED';
    END IF;
    -- Never fenced, so never sent: the only send path is after a committed fence.
    UPDATE fuzegate.actions
       SET state = 'CANCELLED', state_version = state_version + 1, updated_at = now()
     WHERE action_id = a.action_id;
    INSERT INTO fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,
                                               reason_code, occurred_at)
    VALUES (a.action_id, v_seq, 'INTENT_COMMITTED', 'CANCELLED', 'BROKER', v_reason, now());
    UPDATE fuzegate.reservations SET state = 'RELEASED'
     WHERE action_id = a.action_id AND state = 'HELD';
    UPDATE fuzegate.dispatch_outbox
       SET status = 'ABANDONED', claim_owner = NULL, lease_expires_at = NULL,
           finished_at = now(), last_reason = v_reason
     WHERE intent_id = p_intent_id;
    RETURN 'ABANDONED';
  END IF;

  IF a.state = 'DISPATCHING' AND v_fenced AND v_outcome IS NULL THEN
    -- Fenced, no recorded outcome: the request may have reached the provider.
    UPDATE fuzegate.actions
       SET state = 'UNKNOWN', state_version = state_version + 1, updated_at = now()
     WHERE action_id = a.action_id;
    INSERT INTO fuzegate.action_state_history (action_id, seq, from_state, to_state, actor,
                                               reason_code, occurred_at)
    VALUES (a.action_id, v_seq, 'DISPATCHING', 'UNKNOWN', 'RECONCILER', 'DISPATCH_OUTCOME_LOST',
            now());
    UPDATE fuzegate.reservations SET state = 'HELD_UNKNOWN'
     WHERE action_id = a.action_id AND state = 'HELD';
    UPDATE fuzegate.dispatch_outbox
       SET status = 'DONE', claim_owner = NULL, lease_expires_at = NULL, finished_at = now(),
           last_reason = 'RECOVERED_UNKNOWN'
     WHERE intent_id = p_intent_id;
    RETURN 'MARKED_UNKNOWN';
  END IF;

  UPDATE fuzegate.dispatch_outbox
     SET status = CASE WHEN v_fenced THEN 'DONE' ELSE 'ABANDONED' END, claim_owner = NULL,
         lease_expires_at = NULL, finished_at = now(), last_reason = 'ACTION_' || a.state
   WHERE intent_id = p_intent_id;
  RETURN 'CLOSED';
END
$$;

-- Sweeps lapsed claims and entries that can no longer be dispatched.
CREATE FUNCTION fuzegate.recover_dispatches(p_limit integer)
RETURNS TABLE (intent_id text, outcome text)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
#variable_conflict use_column
DECLARE
  v_intent text;
BEGIN
  FOR v_intent IN
    SELECT o.intent_id FROM fuzegate.dispatch_outbox o
      JOIN fuzegate.actions a ON a.action_id = o.action_id
     WHERE (o.status = 'CLAIMED' AND o.lease_expires_at <= now())
        OR (o.status = 'PENDING'
            AND (a.state <> 'INTENT_COMMITTED' OR o.claims >= 8
                 OR fuzegate.intent_undispatchable(o.intent_id) IS NOT NULL))
     ORDER BY o.created_at, o.intent_id
     LIMIT least(greatest(p_limit, 1), 100)
  LOOP
    intent_id := v_intent;
    outcome := fuzegate.recover_dispatch(v_intent);
    RETURN NEXT;
  END LOOP;
END
$$;

------------------------------------------------------------------------------------------------
-- 10. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.evidence_settings, fuzegate.evidence_streams, fuzegate.evidence_records,
              fuzegate.evidence_payloads, fuzegate.dispatch_outbox
  FROM PUBLIC;
REVOKE ALL ON FUNCTION
  fuzegate.evidence_canonical(jsonb), fuzegate.evidence_service(), fuzegate.evidence_time(timestamptz),
  fuzegate.append_evidence(text, text, text, text, jsonb),
  fuzegate.append_bound_evidence(text, text, text, jsonb),
  fuzegate.evidence_action_fields(text),
  fuzegate.evidence_task_binding(text, integer, text, bigint),
  fuzegate.commit_dispatch_intent(bytea, bytea, text),
  fuzegate.claim_dispatch_outbox(text, text, integer, integer),
  fuzegate.claim_dispatch_entry(text, text, text, integer),
  fuzegate.release_dispatch_claim(text, text, bigint, text),
  fuzegate.fence_executor_dispatch(text, text, text, bigint, bigint, text, text, bigint),
  fuzegate.intent_undispatchable(text), fuzegate.recover_dispatch(text),
  fuzegate.recover_dispatches(integer)
  FROM PUBLIC;

-- The broker commits intents and recovers lapsed dispatches (service authority, never the agent's).
GRANT EXECUTE ON FUNCTION
  fuzegate.commit_dispatch_intent(bytea, bytea, text),
  fuzegate.recover_dispatch(text), fuzegate.recover_dispatches(integer)
  TO fuzegate_broker;
GRANT SELECT ON fuzegate.dispatch_outbox TO fuzegate_broker;
-- The executor claims, releases, fences and records; it reads its own entries' status.
GRANT EXECUTE ON FUNCTION
  fuzegate.claim_dispatch_outbox(text, text, integer, integer),
  fuzegate.claim_dispatch_entry(text, text, text, integer),
  fuzegate.release_dispatch_claim(text, text, bigint, text),
  fuzegate.fence_executor_dispatch(text, text, text, bigint, bigint, text, text, bigint)
  TO fuzegate_executor;
GRANT SELECT ON fuzegate.dispatch_outbox TO fuzegate_executor;
-- No runtime role gets any privilege on evidence tables: appends happen only in the owner-run
-- trigger functions, and nothing can update, delete, truncate or change retention.
