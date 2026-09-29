-- FuzeGate V14 (Phase 12): data release. Runs as fuzegate_migrator.
--
-- * Run sensitivity labels. One row per run: the data classes whose raw values entered the run and
--   the data subjects they may concern. A label only grows: the trigger refuses any update that
--   drops a class or a subject (even for the owner), and there is no delete. The broker raises it
--   through raise_run_label before it returns what it read; nothing lowers it (an agent summary or
--   a claimed memory reset is not an input anywhere).
-- * Typed references (PiiRef/SecretRef). Handles issued by the executor to one run of one tenant,
--   naming a field, its data class and data subject. The raw value is never stored here: the
--   executor reads it from the protected system when, and only when, it renders a release.
-- * Declassifications. A separate privileged operation recorded by the control plane for one
--   named human with the DATA_DECLASSIFIER role (not the task's initiator), for one reference, one
--   recipient (its own data subject), the customer channel and at most a day. Evidence is appended
--   in the same transaction: no evidence, no declassification.
-- * Canaries, fragment hits and release tripwires. Tenant canary markers are registered by the
--   owner. A detection is recorded as a tripwire by the broker or the executor (independent of the
--   evidence journal, like the kill path); the supervisor contains the run and marks it handled.
--   The pre-send check now refuses any dispatch of a run with a tripwire.
-- * Cumulative egress. Every admitted release is logged (bytes, recipient digest, sensitivity).
--   The executor locks the tenant's limits row, sums the rolling windows and inserts in one
--   transaction, so concurrent releases cannot both pass a window. The log is append-only.

------------------------------------------------------------------------------------------------
-- 1. Run sensitivity labels (monotonic)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.run_labels (
  run_id       fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.runs (run_id),
  tenant_id    fuzegate.identifier NOT NULL,
  data_classes text[] NOT NULL DEFAULT '{}',
  subjects     text[] NOT NULL DEFAULT '{}',
  revision     bigint NOT NULL DEFAULT 0 CHECK (revision >= 0),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  CHECK (data_classes <@ ARRAY['PUBLIC', 'INTERNAL', 'CUSTOMER_PII', 'SUPPORT_CONTENT', 'PAYMENT',
                               'SECRET', 'UNTRUSTED_CONTENT']),
  CHECK (cardinality(subjects) <= 64)
);

CREATE FUNCTION fuzegate.check_run_label_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.run_id IS DISTINCT FROM OLD.run_id OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NOT (NEW.data_classes @> OLD.data_classes) OR NOT (NEW.subjects @> OLD.subjects)
     OR NEW.revision <> OLD.revision + 1 THEN
    RAISE EXCEPTION 'run labels only grow' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER run_labels_monotonic BEFORE UPDATE ON fuzegate.run_labels
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_run_label_update();
CREATE TRIGGER run_labels_no_delete BEFORE DELETE ON fuzegate.run_labels
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER run_labels_no_truncate BEFORE TRUNCATE ON fuzegate.run_labels
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

CREATE TABLE fuzegate.run_label_events (
  seq            bigserial PRIMARY KEY,
  run_id         fuzegate.identifier NOT NULL REFERENCES fuzegate.run_labels (run_id),
  tenant_id      fuzegate.identifier NOT NULL,
  revision       bigint NOT NULL,
  source         text NOT NULL CHECK (source ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  reference      text CHECK (reference ~ '^[\x21-\x7e]{1,128}$'),
  data_classes   text[] NOT NULL,
  subjects       text[] NOT NULL,
  recorded_by    text NOT NULL DEFAULT session_user,
  recorded_at    timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER run_label_events_append_only BEFORE UPDATE OR DELETE ON fuzegate.run_label_events
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER run_label_events_no_truncate BEFORE TRUNCATE ON fuzegate.run_label_events
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Joins classes and subjects into the run's label; returns the label revision. Unknown runs,
-- another tenant's run, unknown classes and more than 64 subjects are refused (the caller fails
-- closed: nothing read is returned unless the label was raised).
CREATE FUNCTION fuzegate.raise_run_label(p_tenant text, p_run text, p_classes text[],
                                         p_subjects text[], p_source text, p_reference text)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  l fuzegate.run_labels%ROWTYPE;
  v_classes text[];
  v_subjects text[];
BEGIN
  IF p_source IS NULL OR p_source !~ '^[A-Z][A-Z0-9_]{1,63}$' THEN
    RAISE EXCEPTION 'label source' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.runs r WHERE r.run_id = p_run AND r.tenant_id = p_tenant)
  THEN
    RAISE EXCEPTION 'unknown run' USING ERRCODE = '22023';
  END IF;
  INSERT INTO fuzegate.run_labels (run_id, tenant_id) VALUES (p_run, p_tenant)
  ON CONFLICT (run_id) DO NOTHING;
  SELECT * INTO l FROM fuzegate.run_labels WHERE run_id = p_run FOR UPDATE;
  IF l.tenant_id <> p_tenant THEN
    RAISE EXCEPTION 'unknown run' USING ERRCODE = '22023';
  END IF;
  v_classes := ARRAY(SELECT DISTINCT x FROM unnest(l.data_classes || COALESCE(p_classes, '{}')) x
                      ORDER BY x);
  v_subjects := ARRAY(SELECT DISTINCT x FROM unnest(l.subjects || COALESCE(p_subjects, '{}')) x
                       ORDER BY x);
  IF v_classes = l.data_classes AND v_subjects = l.subjects THEN
    RETURN l.revision;
  END IF;
  UPDATE fuzegate.run_labels
     SET data_classes = v_classes, subjects = v_subjects, revision = l.revision + 1,
         updated_at = now()
   WHERE run_id = p_run;
  INSERT INTO fuzegate.run_label_events (run_id, tenant_id, revision, source, reference,
                                         data_classes, subjects)
  VALUES (p_run, p_tenant, l.revision + 1, p_source, p_reference, v_classes, v_subjects);
  RETURN l.revision + 1;
END
$$;

------------------------------------------------------------------------------------------------
-- 2. Typed references (PiiRef / SecretRef)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.typed_references (
  reference_id text PRIMARY KEY CHECK (reference_id ~ '^(pii|sec)_[a-z2-7]{26}$'),
  tenant_id    fuzegate.identifier NOT NULL,
  run_id       fuzegate.identifier NOT NULL REFERENCES fuzegate.runs (run_id),
  task_id      fuzegate.identifier NOT NULL,
  field        text NOT NULL CHECK (field IN ('customer.display_name', 'order.payment_instrument',
                                              'integration.secret')),
  subject_id   fuzegate.identifier NOT NULL,
  source_kind  text NOT NULL CHECK (source_kind IN ('TICKET', 'ORDER', 'CUSTOMER', 'PAYMENT')),
  source_id    fuzegate.identifier NOT NULL,
  issued_at    timestamptz NOT NULL DEFAULT now(),
  expires_at   timestamptz NOT NULL,
  CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '8 hours'),
  CHECK ((reference_id LIKE 'sec\_%') = (field = 'integration.secret'))
);
CREATE INDEX typed_references_run ON fuzegate.typed_references (tenant_id, run_id);
CREATE TRIGGER typed_references_append_only BEFORE UPDATE OR DELETE ON fuzegate.typed_references
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER typed_references_no_truncate BEFORE TRUNCATE ON fuzegate.typed_references
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Issued by the executor while serving a read of the run's own task. Secrets are never issued
-- through a read (no read field names one).
CREATE FUNCTION fuzegate.issue_typed_reference(p_reference text, p_tenant text, p_run text,
                                               p_task text, p_field text, p_subject text,
                                               p_source_kind text, p_source_id text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF p_field NOT IN ('customer.display_name', 'order.payment_instrument')
     OR p_reference !~ '^pii_[a-z2-7]{26}$' THEN
    RAISE EXCEPTION 'only personal-data references are issued by reads' USING ERRCODE = '22023';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.runs r
                  WHERE r.run_id = p_run AND r.tenant_id = p_tenant AND r.status = 'ACTIVE')
     OR NOT EXISTS (SELECT 1 FROM fuzegate.tasks t
                     WHERE t.task_id = p_task AND t.tenant_id = p_tenant) THEN
    RAISE EXCEPTION 'unknown run or task' USING ERRCODE = '22023';
  END IF;
  INSERT INTO fuzegate.typed_references (reference_id, tenant_id, run_id, task_id, field,
                                         subject_id, source_kind, source_id, expires_at)
  VALUES (p_reference, p_tenant, p_run, p_task, p_field, p_subject, p_source_kind, p_source_id,
          now() + interval '8 hours');
  RETURN p_reference;
END
$$;

------------------------------------------------------------------------------------------------
-- 3. Declassification (privileged, recorded, separate from action approval)
------------------------------------------------------------------------------------------------
ALTER TABLE fuzegate.control_roles DROP CONSTRAINT control_roles_role_check;
ALTER TABLE fuzegate.control_roles ADD CONSTRAINT control_roles_role_check
  CHECK (role IN ('ACTION_APPROVER', 'TASK_ACTIVATOR', 'TASK_CHANGE_REVIEWER',
                  'DATA_DECLASSIFIER'));

CREATE TABLE fuzegate.declassifications (
  declassification_id fuzegate.identifier PRIMARY KEY,
  tenant_id           fuzegate.identifier NOT NULL,
  task_id             fuzegate.identifier NOT NULL,
  reference_id        text NOT NULL REFERENCES fuzegate.typed_references (reference_id),
  destination_class   text NOT NULL CHECK (destination_class = 'CUSTOMER_CHANNEL'),
  recipient_id        fuzegate.identifier NOT NULL,
  approved_by         fuzegate.identifier NOT NULL,
  reason_code         text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  created_at          timestamptz NOT NULL DEFAULT now(),
  expires_at          timestamptz NOT NULL,
  revoked_at          timestamptz,
  CHECK (expires_at > created_at AND expires_at <= created_at + interval '24 hours')
);
CREATE INDEX declassifications_reference ON fuzegate.declassifications (tenant_id, reference_id);

CREATE FUNCTION fuzegate.check_declassification_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.declassification_id, NEW.tenant_id, NEW.task_id, NEW.reference_id,
      NEW.destination_class, NEW.recipient_id, NEW.approved_by, NEW.reason_code, NEW.created_at,
      NEW.expires_at)
     IS DISTINCT FROM
     (OLD.declassification_id, OLD.tenant_id, OLD.task_id, OLD.reference_id,
      OLD.destination_class, OLD.recipient_id, OLD.approved_by, OLD.reason_code, OLD.created_at,
      OLD.expires_at)
     OR OLD.revoked_at IS NOT NULL OR NEW.revoked_at IS NULL THEN
    RAISE EXCEPTION 'a declassification can only be revoked' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER declassifications_revoke_only BEFORE UPDATE ON fuzegate.declassifications
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_declassification_update();
CREATE TRIGGER declassifications_no_delete BEFORE DELETE ON fuzegate.declassifications
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER declassifications_no_truncate BEFORE TRUNCATE ON fuzegate.declassifications
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Re-checks every rule in the database (the control plane checks them first, including MFA):
-- a personal-data reference of this tenant and task, recipient = its data subject, an active
-- declassifier who is not the task's initiating principal, at most 24 hours. Records evidence in
-- the task's stream in the same transaction.
CREATE FUNCTION fuzegate.record_declassification(
  p_id text, p_tenant text, p_task text, p_reference text, p_recipient text, p_approver text,
  p_reason text, p_ttl_seconds integer)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r fuzegate.typed_references%ROWTYPE;
  v_initiator text;
BEGIN
  SELECT * INTO r FROM fuzegate.typed_references
   WHERE reference_id = p_reference AND tenant_id = p_tenant;
  IF NOT FOUND THEN
    RETURN 'REFERENCE_UNKNOWN';
  END IF;
  IF r.reference_id LIKE 'sec\_%' THEN
    RETURN 'SECRET_NOT_DECLASSIFIABLE';
  END IF;
  IF r.task_id <> p_task THEN
    RETURN 'REFERENCE_UNKNOWN';
  END IF;
  IF r.subject_id <> p_recipient THEN
    RETURN 'SUBJECT_NOT_RECIPIENT';
  END IF;
  IF r.expires_at <= now() THEN
    RETURN 'REFERENCE_EXPIRED';
  END IF;
  IF p_ttl_seconds IS NULL OR p_ttl_seconds < 1 OR p_ttl_seconds > 86400 THEN
    RETURN 'TTL_INVALID';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.control_roles c
                  WHERE c.tenant_id = p_tenant AND c.principal_id = p_approver
                    AND c.role = 'DATA_DECLASSIFIER' AND c.operation = '-'
                    AND c.revoked_at IS NULL)
     OR NOT EXISTS (SELECT 1 FROM fuzegate.principals p
                     WHERE p.tenant_id = p_tenant AND p.principal_id = p_approver
                       AND p.status = 'ACTIVE') THEN
    RETURN 'NOT_A_DECLASSIFIER';
  END IF;
  SELECT (convert_from(v.canonical_body, 'UTF8')::jsonb ->> 'initiating_principal') INTO v_initiator
    FROM fuzegate.tasks t
    JOIN fuzegate.task_contract_versions v
      ON v.task_id = t.task_id AND v.contract_version = t.current_contract_version
   WHERE t.task_id = p_task AND t.tenant_id = p_tenant;
  IF v_initiator IS NULL THEN
    RETURN 'REFERENCE_UNKNOWN';
  END IF;
  IF v_initiator = p_approver THEN
    RETURN 'SEPARATION_OF_DUTIES';
  END IF;
  INSERT INTO fuzegate.declassifications (declassification_id, tenant_id, task_id, reference_id,
                                          destination_class, recipient_id, approved_by,
                                          reason_code, expires_at)
  VALUES (p_id, p_tenant, p_task, p_reference, 'CUSTOMER_CHANNEL', p_recipient, p_approver,
          p_reason, now() + make_interval(secs => p_ttl_seconds));
  PERFORM fuzegate.append_bound_evidence(p_tenant, p_task, 'DECLASSIFICATION_RECORDED',
    jsonb_build_object('declassification_id', p_id, 'task_id', p_task,
                       'reference_id', p_reference, 'field', r.field,
                       'destination_class', 'CUSTOMER_CHANNEL', 'recipient', p_recipient,
                       'approved_by', p_approver, 'reason_code', p_reason,
                       'ttl_seconds', p_ttl_seconds));
  RETURN 'RECORDED';
END
$$;

CREATE FUNCTION fuzegate.revoke_declassification(p_id text, p_tenant text, p_actor text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  d fuzegate.declassifications%ROWTYPE;
BEGIN
  SELECT * INTO d FROM fuzegate.declassifications
   WHERE declassification_id = p_id AND tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'UNKNOWN';
  END IF;
  IF d.revoked_at IS NOT NULL THEN
    RETURN 'ALREADY_REVOKED';
  END IF;
  UPDATE fuzegate.declassifications SET revoked_at = now() WHERE declassification_id = p_id;
  PERFORM fuzegate.append_bound_evidence(p_tenant, d.task_id, 'DECLASSIFICATION_REVOKED',
    jsonb_build_object('declassification_id', p_id, 'task_id', d.task_id, 'revoked_by', p_actor));
  RETURN 'REVOKED';
END
$$;

------------------------------------------------------------------------------------------------
-- 4. Canaries, fragment hits and release tripwires
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.release_canaries (
  canary_id  fuzegate.identifier PRIMARY KEY,
  tenant_id  fuzegate.identifier NOT NULL,
  marker     text NOT NULL UNIQUE CHECK (marker ~ '^fgc-[a-z2-7]{24}$'),
  placement  text NOT NULL CHECK (placement ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  status     text NOT NULL CHECK (status IN ('ACTIVE', 'RETIRED')),
  created_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER release_canaries_no_delete BEFORE DELETE ON fuzegate.release_canaries
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.canary_fragment_hits (
  seq         bigserial PRIMARY KEY,
  tenant_id   fuzegate.identifier NOT NULL,
  run_id      fuzegate.identifier NOT NULL,
  canary_id   fuzegate.identifier NOT NULL REFERENCES fuzegate.release_canaries (canary_id),
  fragment    integer NOT NULL CHECK (fragment BETWEEN 0 AND 15),
  action_id   fuzegate.identifier,
  stage       text NOT NULL CHECK (stage IN ('BROKER_PROPOSAL', 'EXECUTOR_RELEASE')),
  recorded_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX canary_fragment_hits_window ON fuzegate.canary_fragment_hits (tenant_id, canary_id,
                                                                          recorded_at);
CREATE TRIGGER canary_fragment_hits_append_only BEFORE UPDATE OR DELETE
  ON fuzegate.canary_fragment_hits FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.release_tripwires (
  tripwire_id     fuzegate.identifier PRIMARY KEY,
  tenant_id       fuzegate.identifier NOT NULL,
  run_id          fuzegate.identifier NOT NULL REFERENCES fuzegate.runs (run_id),
  task_id         fuzegate.identifier,
  action_id       fuzegate.identifier,
  canary_id       fuzegate.identifier NOT NULL REFERENCES fuzegate.release_canaries (canary_id),
  match           text NOT NULL CHECK (match IN ('FULL', 'FRAGMENTS', 'CUMULATIVE_FRAGMENTS')),
  stage           text NOT NULL CHECK (stage IN ('BROKER_PROPOSAL', 'EXECUTOR_RELEASE')),
  variant         text NOT NULL CHECK (variant ~ '^[A-Z0-9_>]{1,200}$'),
  recorded_by     text NOT NULL DEFAULT session_user,
  recorded_at     timestamptz NOT NULL DEFAULT now(),
  handled_at      timestamptz,
  kill_id         text,
  handled_outcome text,
  CHECK ((handled_at IS NULL) = (handled_outcome IS NULL))
);
CREATE INDEX release_tripwires_run ON fuzegate.release_tripwires (run_id);
CREATE INDEX release_tripwires_pending ON fuzegate.release_tripwires (recorded_at)
  WHERE handled_at IS NULL;

CREATE FUNCTION fuzegate.check_release_tripwire_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.tripwire_id, NEW.tenant_id, NEW.run_id, NEW.task_id, NEW.action_id, NEW.canary_id,
      NEW.match, NEW.stage, NEW.variant, NEW.recorded_by, NEW.recorded_at)
     IS DISTINCT FROM
     (OLD.tripwire_id, OLD.tenant_id, OLD.run_id, OLD.task_id, OLD.action_id, OLD.canary_id,
      OLD.match, OLD.stage, OLD.variant, OLD.recorded_by, OLD.recorded_at)
     OR OLD.handled_at IS NOT NULL THEN
    RAISE EXCEPTION 'a tripwire is only marked handled, once' USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER release_tripwires_handle_once BEFORE UPDATE ON fuzegate.release_tripwires
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_release_tripwire_update();
CREATE TRIGGER release_tripwires_no_delete BEFORE DELETE ON fuzegate.release_tripwires
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER release_tripwires_no_truncate BEFORE TRUNCATE ON fuzegate.release_tripwires
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Recorded by the broker or the executor at detection. Deliberately independent of the evidence
-- journal (a journal outage must not stop a tripwire, observation C2 R2): the supervisor records
-- the containment it takes in its own journal.
CREATE FUNCTION fuzegate.record_release_tripwire(p_id text, p_tenant text, p_run text,
                                                 p_task text, p_action text, p_canary text,
                                                 p_match text, p_stage text, p_variant text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM fuzegate.release_canaries c
                  WHERE c.canary_id = p_canary AND c.tenant_id = p_tenant)
     OR NOT EXISTS (SELECT 1 FROM fuzegate.runs r
                     WHERE r.run_id = p_run AND r.tenant_id = p_tenant) THEN
    RAISE EXCEPTION 'unknown canary or run' USING ERRCODE = '22023';
  END IF;
  INSERT INTO fuzegate.release_tripwires (tripwire_id, tenant_id, run_id, task_id, action_id,
                                          canary_id, match, stage, variant)
  VALUES (p_id, p_tenant, p_run, p_task, p_action, p_canary, p_match, p_stage,
          left(regexp_replace(upper(p_variant), '[^A-Z0-9_>]', '_', 'g'), 200))
  ON CONFLICT (tripwire_id) DO NOTHING;
  RETURN 'RECORDED';
END
$$;

CREATE FUNCTION fuzegate.pending_release_tripwires(p_limit integer)
RETURNS TABLE (tripwire_id text, tenant_id text, run_id text, task_id text, action_id text,
               canary_id text, match text, stage text, recorded_at timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT w.tripwire_id::text, w.tenant_id::text, w.run_id::text, w.task_id::text,
         w.action_id::text, w.canary_id::text, w.match, w.stage, w.recorded_at
    FROM fuzegate.release_tripwires w
   WHERE w.handled_at IS NULL
   ORDER BY w.recorded_at, w.tripwire_id
   LIMIT least(greatest(p_limit, 1), 64)
$$;

CREATE FUNCTION fuzegate.mark_release_tripwire_handled(p_id text, p_kill_id text,
                                                       p_outcome text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF p_outcome IS NULL OR p_outcome !~ '^[A-Z][A-Z0-9_]{1,63}$' THEN
    RAISE EXCEPTION 'outcome code' USING ERRCODE = '22023';
  END IF;
  UPDATE fuzegate.release_tripwires
     SET handled_at = now(), kill_id = p_kill_id, handled_outcome = p_outcome
   WHERE tripwire_id = p_id AND handled_at IS NULL;
  RETURN CASE WHEN FOUND THEN 'HANDLED' ELSE 'NOT_PENDING' END;
END
$$;

------------------------------------------------------------------------------------------------
-- 5. Cumulative egress (rolling windows)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.egress_limits (
  tenant_id               fuzegate.identifier PRIMARY KEY,
  run_bytes               bigint NOT NULL CHECK (run_bytes >= 0),
  run_releases            bigint NOT NULL CHECK (run_releases >= 0),
  run_sensitive_bytes     bigint NOT NULL CHECK (run_sensitive_bytes >= 0),
  task_bytes              bigint NOT NULL CHECK (task_bytes >= 0),
  recipient_bytes_hour    bigint NOT NULL CHECK (recipient_bytes_hour >= 0),
  recipient_bytes_day     bigint NOT NULL CHECK (recipient_bytes_day >= 0),
  recipient_bytes_30_days bigint NOT NULL CHECK (recipient_bytes_30_days >= 0),
  recipient_releases_day  bigint NOT NULL CHECK (recipient_releases_day >= 0),
  tenant_bytes_day        bigint NOT NULL CHECK (tenant_bytes_day >= 0),
  tenant_bytes_30_days    bigint NOT NULL CHECK (tenant_bytes_30_days >= 0)
);
CREATE TRIGGER egress_limits_no_delete BEFORE DELETE ON fuzegate.egress_limits
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.egress_releases (
  release_id       fuzegate.identifier PRIMARY KEY,
  tenant_id        fuzegate.identifier NOT NULL,
  run_id           fuzegate.identifier NOT NULL,
  task_id          fuzegate.identifier NOT NULL,
  root_task_id     fuzegate.identifier NOT NULL,
  action_id        fuzegate.identifier NOT NULL,
  intent_id        fuzegate.identifier NOT NULL UNIQUE,
  destination_id   fuzegate.identifier NOT NULL,
  recipient_digest text NOT NULL CHECK (recipient_digest ~ '^sha256:[0-9a-f]{64}$'),
  content_digest   text NOT NULL CHECK (content_digest ~ '^sha256:[0-9a-f]{64}$'),
  bytes            integer NOT NULL CHECK (bytes BETWEEN 0 AND 65536),
  sensitive        boolean NOT NULL,
  admitted_at      timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX egress_releases_run ON fuzegate.egress_releases (tenant_id, run_id);
CREATE INDEX egress_releases_task ON fuzegate.egress_releases (tenant_id, root_task_id);
CREATE INDEX egress_releases_recipient ON fuzegate.egress_releases (tenant_id, recipient_digest,
                                                                    admitted_at);
CREATE INDEX egress_releases_tenant ON fuzegate.egress_releases (tenant_id, admitted_at);
CREATE TRIGGER egress_releases_append_only BEFORE UPDATE OR DELETE ON fuzegate.egress_releases
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER egress_releases_no_truncate BEFORE TRUNCATE ON fuzegate.egress_releases
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- The ordering point of a tenant's releases: returns its limits and locks their row until the
-- caller's transaction ends (sums, decision and insert happen under it). No row: no release.
CREATE FUNCTION fuzegate.lock_egress_limits(p_tenant text)
RETURNS SETOF fuzegate.egress_limits
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT * FROM fuzegate.egress_limits WHERE tenant_id = p_tenant FOR UPDATE
$$;

------------------------------------------------------------------------------------------------
-- 6. The executor's pre-send check also refuses a run with a release tripwire
------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fuzegate.presend_check(p_intent_id text, p_kill_generation bigint)
RETURNS text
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
  IF EXISTS (SELECT 1 FROM fuzegate.reservations r
               JOIN fuzegate.release_tripwires w ON w.run_id = r.run_id
              WHERE r.reservation_id = i.reservation_id) THEN
    RETURN 'RELEASE_TRIPWIRE';
  END IF;
  RETURN 'CLEAR';
END
$$;

------------------------------------------------------------------------------------------------
-- 7. Permanent release refusals park the outbox entry (mirrors DispatchRefusal#permanent)
------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fuzegate.dispatch_refusal_is_permanent(p_reason text) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT COALESCE(p_reason = ANY (ARRAY[
    'UNSUPPORTED_OPERATION', 'WRONG_EXECUTOR', 'ENVELOPE_EXPIRED', 'DESTINATION_MISMATCH',
    'ENVELOPE_MISMATCH', 'ACTION_MISMATCH', 'TASK_NOT_ACTIVE', 'TASK_STALE',
    'TASK_CONTRACT_MISMATCH', 'ENVIRONMENT_MISMATCH', 'ASSIGNMENT_REVOKED', 'RUN_NOT_ACTIVE',
    'WORKLOAD_REVOKED', 'AUTHORIZATION_MISSING', 'AUTHORIZATION_DENIED', 'AUTHORIZATION_MISMATCH',
    'POLICY_STALE', 'RESERVATION_NOT_HELD', 'IDEMPOTENCY_RECORD_MISMATCH', 'RESEND_WINDOW_CLOSED',
    'GRANT_MISSING', 'GRANT_UNEXPECTED', 'GRANT_NOT_CURRENT', 'GRANT_NOT_CLAIMED_BY_ATTEMPT',
    'GRANT_BINDING_MISMATCH', 'GRANT_INVALID', 'KILLED', 'KILL_GENERATION_STALE',
    'SCOPE_CHANGED', 'SCOPE_REJECTED', 'TARGET_VERSION_STALE',
    'RELEASE_DENIED', 'CANARY_DETECTED', 'EGRESS_LIMIT_EXCEEDED', 'RELEASE_TRIPWIRE']), false)
$$;

------------------------------------------------------------------------------------------------
-- 8. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.run_labels, fuzegate.run_label_events, fuzegate.typed_references,
              fuzegate.declassifications, fuzegate.release_canaries,
              fuzegate.canary_fragment_hits, fuzegate.release_tripwires, fuzegate.egress_limits,
              fuzegate.egress_releases FROM PUBLIC;
REVOKE ALL ON SEQUENCE fuzegate.run_label_events_seq_seq, fuzegate.canary_fragment_hits_seq_seq
  FROM PUBLIC;
REVOKE ALL ON FUNCTION
  fuzegate.raise_run_label(text, text, text[], text[], text, text),
  fuzegate.issue_typed_reference(text, text, text, text, text, text, text, text),
  fuzegate.record_declassification(text, text, text, text, text, text, text, integer),
  fuzegate.revoke_declassification(text, text, text),
  fuzegate.record_release_tripwire(text, text, text, text, text, text, text, text, text),
  fuzegate.pending_release_tripwires(integer),
  fuzegate.mark_release_tripwire_handled(text, text, text),
  fuzegate.lock_egress_limits(text)
  FROM PUBLIC;

-- Broker: raises labels after reads, reads labels, canaries and tripwires, records fragment hits
-- and tripwires found in proposals. It cannot write labels directly, issue references, touch
-- declassifications or write the egress log.
GRANT SELECT ON fuzegate.run_labels, fuzegate.release_canaries, fuzegate.release_tripwires,
                fuzegate.egress_limits, fuzegate.egress_releases, fuzegate.canary_fragment_hits
  TO fuzegate_broker;
GRANT INSERT ON fuzegate.canary_fragment_hits TO fuzegate_broker;
GRANT USAGE ON SEQUENCE fuzegate.canary_fragment_hits_seq_seq TO fuzegate_broker;
GRANT EXECUTE ON FUNCTION
  fuzegate.raise_run_label(text, text, text[], text[], text, text),
  fuzegate.record_release_tripwire(text, text, text, text, text, text, text, text, text)
  TO fuzegate_broker;

-- Executor: issues references, reads references, declassifications, labels, canaries and
-- tripwires, records fragment hits, tripwires and admitted releases under the tenant's limits
-- lock.
GRANT SELECT ON fuzegate.run_labels, fuzegate.typed_references, fuzegate.declassifications,
                fuzegate.release_canaries, fuzegate.release_tripwires, fuzegate.egress_limits,
                fuzegate.egress_releases, fuzegate.canary_fragment_hits
  TO fuzegate_executor;
GRANT INSERT ON fuzegate.egress_releases, fuzegate.canary_fragment_hits TO fuzegate_executor;
GRANT USAGE ON SEQUENCE fuzegate.canary_fragment_hits_seq_seq TO fuzegate_executor;
GRANT EXECUTE ON FUNCTION
  fuzegate.issue_typed_reference(text, text, text, text, text, text, text, text),
  fuzegate.record_release_tripwire(text, text, text, text, text, text, text, text, text),
  fuzegate.lock_egress_limits(text)
  TO fuzegate_executor;

-- Control plane: records and revokes declassifications (and reads what it shows the human).
GRANT SELECT ON fuzegate.typed_references, fuzegate.declassifications TO fuzegate_control;
GRANT EXECUTE ON FUNCTION
  fuzegate.record_declassification(text, text, text, text, text, text, text, integer),
  fuzegate.revoke_declassification(text, text, text)
  TO fuzegate_control;

-- Supervisor: contains tripped runs and marks tripwires handled; reads tripwires only.
GRANT SELECT ON fuzegate.release_tripwires TO fuzegate_supervisor;
GRANT EXECUTE ON FUNCTION
  fuzegate.pending_release_tripwires(integer),
  fuzegate.mark_release_tripwire_handled(text, text, text)
  TO fuzegate_supervisor;
