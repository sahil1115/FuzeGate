-- D-G3-09 (ADR-0024 narrow amendment, provisional ENV-LOCAL): idempotent trusted-workflow task
-- instantiation. One row per (verified tenant, verified workflow, caller key), written in the same
-- transaction as the draft, task, activation review and lifecycle event it describes. The row
-- binds the key to the complete validated creation request (request_digest). Rows are append-only
-- and never expire: a key can never create a second task. Rows rolled back by a database restore
-- are not freshness proof; the V17/V18 restore fence still refuses task activation.

CREATE TABLE fuzegate.workflow_instantiations (
  tenant_id             fuzegate.identifier NOT NULL,
  workflow_id           fuzegate.identifier NOT NULL,
  idempotency_key       fuzegate.identifier NOT NULL,
  request_digest        text NOT NULL CHECK (request_digest ~ '^sha256:[0-9a-f]{64}$'),
  draft_id              fuzegate.identifier NOT NULL REFERENCES fuzegate.task_drafts (draft_id),
  draft_status          text NOT NULL CHECK (draft_status IN ('NEEDS_CLARIFICATION', 'PROMOTED')),
  task_id               fuzegate.identifier REFERENCES fuzegate.tasks (task_id),
  activated_at_creation boolean NOT NULL,
  created_at            timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, workflow_id, idempotency_key),
  CHECK ((draft_status = 'PROMOTED') = (task_id IS NOT NULL)),
  CHECK (NOT activated_at_creation OR task_id IS NOT NULL)
);

CREATE TRIGGER workflow_instantiations_immutable BEFORE UPDATE OR DELETE
  ON fuzegate.workflow_instantiations FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER workflow_instantiations_no_truncate BEFORE TRUNCATE
  ON fuzegate.workflow_instantiations FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

REVOKE ALL ON fuzegate.workflow_instantiations FROM PUBLIC;
GRANT SELECT, INSERT ON fuzegate.workflow_instantiations TO fuzegate_control;
