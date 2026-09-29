-- FuzeGate V3 (Phase 3): trusted workload and run registry, identity revocation hooks,
-- task-binding consistency with the trusted run, append-only read-access records, and the broker's
-- first runtime grants. Runs as fuzegate_migrator.
--
-- * Tenant, workload, run, initiating principal and environment come from these rows, never from a
--   request. A verified workload token is accepted only when its claims match them.
-- * Nothing here creates or activates tasks. Development-only synthetic task records are written by
--   the separate fuzegate-devtools provisioner, which refuses to run outside DEV/CI.
-- * The broker may read registry and task state and append access records. It cannot write task,
--   binding, registry or revocation state. The executor and supervisor gain nothing here.

------------------------------------------------------------------------------------------------
-- 1. Workload and run registry (trusted infrastructure records)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.workloads (
  workload_id   fuzegate.identifier PRIMARY KEY,
  tenant_id     fuzegate.identifier NOT NULL,
  status        text NOT NULL CHECK (status IN ('ACTIVE', 'REVOKED')),
  registered_at timestamptz NOT NULL DEFAULT now(),
  revoked_at    timestamptz,
  CHECK ((status = 'REVOKED') = (revoked_at IS NOT NULL)),
  UNIQUE (tenant_id, workload_id)
);

CREATE FUNCTION fuzegate.check_workload_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.workload_id <> OLD.workload_id OR NEW.tenant_id <> OLD.tenant_id
     OR NEW.registered_at <> OLD.registered_at THEN
    RAISE EXCEPTION 'fuzegate: workload identity and tenant are immutable'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.status = 'REVOKED' AND NEW.status <> 'REVOKED' THEN
    RAISE EXCEPTION 'fuzegate: a revoked workload cannot be reinstated'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER workloads_guarded_update BEFORE UPDATE ON fuzegate.workloads
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_workload_update();
CREATE TRIGGER workloads_no_delete BEFORE DELETE ON fuzegate.workloads
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.runs (
  run_id               fuzegate.identifier PRIMARY KEY,
  tenant_id            fuzegate.identifier NOT NULL,
  workload_id          fuzegate.identifier NOT NULL,
  initiating_principal fuzegate.identifier NOT NULL,
  environment          text NOT NULL CHECK (environment IN ('SANDBOX', 'STAGING', 'PRODUCTION')),
  status               text NOT NULL CHECK (status IN ('ACTIVE', 'ENDED', 'REVOKED')),
  started_at           timestamptz NOT NULL,
  expires_at           timestamptz NOT NULL,
  ended_at             timestamptz,
  CHECK (expires_at > started_at),
  CHECK ((status = 'ACTIVE') = (ended_at IS NULL)),
  UNIQUE (tenant_id, workload_id, run_id),
  FOREIGN KEY (tenant_id, workload_id) REFERENCES fuzegate.workloads (tenant_id, workload_id)
);

CREATE FUNCTION fuzegate.check_run_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.run_id, NEW.tenant_id, NEW.workload_id, NEW.initiating_principal, NEW.environment,
      NEW.started_at, NEW.expires_at)
     IS DISTINCT FROM
     (OLD.run_id, OLD.tenant_id, OLD.workload_id, OLD.initiating_principal, OLD.environment,
      OLD.started_at, OLD.expires_at) THEN
    RAISE EXCEPTION 'fuzegate: run identity, principal, environment and window are immutable'
      USING ERRCODE = 'check_violation';
  END IF;
  IF OLD.status <> 'ACTIVE' AND NEW.status IS DISTINCT FROM OLD.status THEN
    RAISE EXCEPTION 'fuzegate: an ended or revoked run cannot change status'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER runs_guarded_update BEFORE UPDATE ON fuzegate.runs
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_run_update();
CREATE TRIGGER runs_no_delete BEFORE DELETE ON fuzegate.runs
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 2. Revocation hook: individually revoked workload tokens (by jti)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.revoked_tokens (
  token_id    text PRIMARY KEY CHECK (token_id ~ '^[\x21-\x7e]{16,128}$'),
  issuer      text NOT NULL,
  reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  revoked_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER revoked_tokens_append_only BEFORE UPDATE OR DELETE ON fuzegate.revoked_tokens
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 3. Task bindings must match the trusted run exactly (TINV-05, AT-TASK-08)
------------------------------------------------------------------------------------------------
-- Cross-tenant, cross-workload, cross-user and environment-mismatched assignments are refused
-- when the binding is written, in addition to the resolver's checks at request time.
CREATE FUNCTION fuzegate.check_binding_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  run_row  fuzegate.runs%ROWTYPE;
  task_env text;
BEGIN
  SELECT * INTO run_row FROM fuzegate.runs WHERE run_id = NEW.run_id;
  IF NOT FOUND
     OR run_row.tenant_id <> NEW.tenant_id
     OR run_row.workload_id <> NEW.workload_id
     OR run_row.initiating_principal <> NEW.initiating_principal
     OR run_row.environment <> NEW.environment THEN
    RAISE EXCEPTION 'fuzegate: task binding does not match the trusted run'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT v.environment INTO task_env
    FROM fuzegate.tasks t
    JOIN fuzegate.task_contract_versions v
      ON v.task_id = t.task_id AND v.contract_version = t.current_contract_version
   WHERE t.task_id = NEW.task_id AND t.tenant_id = NEW.tenant_id;
  IF task_env IS DISTINCT FROM NEW.environment THEN
    RAISE EXCEPTION 'fuzegate: task binding environment does not match the task contract'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER task_bindings_match_run BEFORE INSERT ON fuzegate.task_bindings
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_binding_insert();

------------------------------------------------------------------------------------------------
-- 4. Read-access records (append-only; tenant- and run-scoped)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.access_records (
  record_id            fuzegate.identifier PRIMARY KEY,
  tenant_id            fuzegate.identifier NOT NULL,
  workload_id          fuzegate.identifier NOT NULL,
  run_id               fuzegate.identifier NOT NULL,
  initiating_principal fuzegate.identifier NOT NULL,
  operation            text NOT NULL CHECK (operation ~ '^[a-z]+\.[a-z_]+$'),
  request_id           fuzegate.identifier NOT NULL,
  request_digest       fuzegate.digest NOT NULL,
  task_id              fuzegate.identifier,
  contract_version     integer,
  contract_digest      fuzegate.digest,
  lifecycle_generation bigint,
  resource_kind        text CHECK (resource_kind IN ('TICKET', 'ORDER')),
  resource_id          fuzegate.identifier,
  outcome              text NOT NULL CHECK (outcome IN ('SERVED', 'DENIED', 'FAILED')),
  reason_code          text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  occurred_at          timestamptz NOT NULL,
  CHECK ((task_id IS NULL) = (contract_version IS NULL)
     AND (task_id IS NULL) = (contract_digest IS NULL)
     AND (task_id IS NULL) = (lifecycle_generation IS NULL)),
  CHECK (outcome <> 'SERVED' OR task_id IS NOT NULL),
  FOREIGN KEY (tenant_id, workload_id, run_id)
    REFERENCES fuzegate.runs (tenant_id, workload_id, run_id)
);
CREATE INDEX access_records_by_run ON fuzegate.access_records (tenant_id, run_id, occurred_at);
CREATE TRIGGER access_records_append_only BEFORE UPDATE OR DELETE ON fuzegate.access_records
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 5. Runtime grants (least privilege; nothing else is granted)
------------------------------------------------------------------------------------------------
REVOKE ALL ON ALL TABLES IN SCHEMA fuzegate FROM PUBLIC;

GRANT SELECT ON fuzegate.workloads, fuzegate.runs, fuzegate.revoked_tokens,
                fuzegate.tasks, fuzegate.task_contract_versions, fuzegate.task_bindings
  TO fuzegate_broker;
GRANT SELECT, INSERT ON fuzegate.access_records TO fuzegate_broker;
