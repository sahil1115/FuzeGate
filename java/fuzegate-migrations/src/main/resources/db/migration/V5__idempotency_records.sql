-- FuzeGate V5 (Phase 5): idempotency records with a stable downstream key (ADR-0010). Runs as
-- fuzegate_migrator.
--
-- * A caller key is scoped by tenant AND trusted action identity (initiating principal, workload,
--   operation). The Phase 2 per-tenant uniqueness on actions is replaced by this scope, so two
--   workloads can neither collide on nor learn about each other's keys.
-- * Each record is created in the same transaction as its PROPOSED action, before any transport
--   attempt, and holds the canonical request digest and the one downstream (provider) key.
-- * Records are immutable. Every execution intent (attempt) of an action must use the record's
--   downstream key, so a retry or recovery can never mint a fresh provider key.
-- * Retention is bounded (at most 35 days) and derived from the provider's key window; a record may
--   be removed only after it expires AND only when its action's outcome is certain. Times come from
--   the database clock.

ALTER TABLE fuzegate.actions DROP CONSTRAINT actions_tenant_id_operation_idempotency_key_key;

CREATE TABLE fuzegate.idempotency_records (
  tenant_id       fuzegate.identifier NOT NULL,
  principal_id    fuzegate.identifier NOT NULL,
  workload_id     fuzegate.identifier NOT NULL,
  operation       text NOT NULL
    CHECK (operation IN ('support.read', 'refund.create', 'customer.reply')),
  idempotency_key fuzegate.identifier NOT NULL,
  request_digest  fuzegate.digest NOT NULL,
  action_id       fuzegate.identifier NOT NULL UNIQUE REFERENCES fuzegate.actions (action_id),
  downstream_key  text NOT NULL CHECK (downstream_key ~ '^fgk-[0-9a-f]{32}$'),
  created_at      timestamptz NOT NULL,
  resend_deadline timestamptz NOT NULL,
  expires_at      timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, principal_id, workload_id, operation, idempotency_key),
  UNIQUE (tenant_id, downstream_key),
  CHECK (resend_deadline > created_at),
  CHECK (expires_at >= resend_deadline),
  CHECK (expires_at >= created_at + interval '24 hours'),
  CHECK (expires_at <= created_at + interval '35 days')
);

CREATE FUNCTION fuzegate.check_idempotency_record() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  action fuzegate.actions%ROWTYPE;
  resend interval;
  retention interval;
BEGIN
  -- Deadlines are computed from the database clock; callers pass only the durations (as the
  -- offsets from created_at), which are re-based here.
  resend := NEW.resend_deadline - NEW.created_at;
  retention := NEW.expires_at - NEW.created_at;
  NEW.created_at := now();
  NEW.resend_deadline := NEW.created_at + resend;
  NEW.expires_at := NEW.created_at + retention;
  SELECT * INTO action FROM fuzegate.actions WHERE action_id = NEW.action_id;
  IF NOT FOUND
     OR action.state <> 'PROPOSED'
     OR (action.tenant_id, action.operation, action.idempotency_key, action.request_digest)
        IS DISTINCT FROM
        (NEW.tenant_id, NEW.operation, NEW.idempotency_key, NEW.request_digest) THEN
    RAISE EXCEPTION 'fuzegate: an idempotency record must match its new PROPOSED action'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER idempotency_records_match_action BEFORE INSERT ON fuzegate.idempotency_records
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_idempotency_record();
CREATE TRIGGER idempotency_records_immutable BEFORE UPDATE ON fuzegate.idempotency_records
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE FUNCTION fuzegate.check_idempotency_purge() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.expires_at > now()
     OR NOT EXISTS (SELECT 1 FROM fuzegate.actions a
                    WHERE a.action_id = OLD.action_id
                      AND a.state IN ('DENIED', 'FAILED_NO_EFFECT', 'CANCELLED', 'SUCCEEDED',
                                      'RECONCILED')) THEN
    RAISE EXCEPTION 'fuzegate: an idempotency record is kept until it expires and its outcome is certain'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN OLD;
END
$$;
CREATE TRIGGER idempotency_records_bounded_purge BEFORE DELETE ON fuzegate.idempotency_records
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_idempotency_purge();

-- Every execution attempt reuses the action's one downstream key.
CREATE FUNCTION fuzegate.check_intent_downstream_key() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM fuzegate.idempotency_records r
                 WHERE r.action_id = NEW.action_id
                   AND r.downstream_key = NEW.provider_idempotency_key) THEN
    RAISE EXCEPTION 'fuzegate: an execution intent must use its action''s stored downstream key'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER execution_intents_stored_key BEFORE INSERT ON fuzegate.execution_intents
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_intent_downstream_key();

-- Purge only through this function (expired, certain outcome; the delete trigger re-checks).
CREATE FUNCTION fuzegate.purge_idempotency_records(max_rows integer) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, fuzegate AS $$
DECLARE
  removed integer;
BEGIN
  WITH doomed AS (
    SELECT r.tenant_id, r.principal_id, r.workload_id, r.operation, r.idempotency_key
      FROM fuzegate.idempotency_records r
      JOIN fuzegate.actions a ON a.action_id = r.action_id
     WHERE r.expires_at <= now()
       AND a.state IN ('DENIED', 'FAILED_NO_EFFECT', 'CANCELLED', 'SUCCEEDED', 'RECONCILED')
     ORDER BY r.expires_at
     LIMIT greatest(0, least(max_rows, 10000))
  )
  DELETE FROM fuzegate.idempotency_records r
   USING doomed d
   WHERE (r.tenant_id, r.principal_id, r.workload_id, r.operation, r.idempotency_key)
       = (d.tenant_id, d.principal_id, d.workload_id, d.operation, d.idempotency_key);
  GET DIAGNOSTICS removed = ROW_COUNT;
  RETURN removed;
END
$$;

REVOKE ALL ON fuzegate.idempotency_records FROM PUBLIC;
REVOKE ALL ON FUNCTION fuzegate.purge_idempotency_records(integer) FROM PUBLIC;
-- The broker creates proposed actions with their idempotency record; it cannot change or delete
-- either (no UPDATE/DELETE), and purges only through the guarded function.
GRANT SELECT, INSERT ON fuzegate.actions, fuzegate.idempotency_records TO fuzegate_broker;
GRANT EXECUTE ON FUNCTION fuzegate.purge_idempotency_records(integer) TO fuzegate_broker;
