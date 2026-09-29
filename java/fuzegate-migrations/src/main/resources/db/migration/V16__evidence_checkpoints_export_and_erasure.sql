-- FuzeGate V16 (Phase 14): signed evidence checkpoints and reviewed payload erasure. Runs as
-- fuzegate_migrator.
--
-- * Checkpoints. A checkpoint covers one contiguous range of one evidence stream: tenant, stream,
--   sequence range, the first record's previous hash, the head hash, a digest of every record hash
--   in order, the previous checkpoint's digest, schema/config/policy basis digests and the signing
--   key id. It is signed outside the database by the evidence exporter (Ed25519; the private key is
--   never in the database or in any workload) and recorded here only if it continues the stream's
--   last checkpoint exactly and describes the records actually stored. The database cannot verify
--   the signature; the customer's verifier does, against the customer's pinned trust root.
-- * Roles. fuzegate_evidence (the exporter) reads the journal and records checkpoints; nothing
--   else. fuzegate_privacy runs the reviewed erasure workflow; nothing else. Neither can insert,
--   change or delete evidence records, stream heads, settings or retention. No broker, executor,
--   control or supervisor role gains anything here.
-- * Erasure. A sensitive payload's content can be removed only after a request by a principal
--   holding EVIDENCE_ERASURE_REQUESTER and an approval by a different principal holding
--   EVIDENCE_ERASURE_REVIEWER. Execution sets the stored content to NULL (the chain keeps only the
--   salted digest, so integrity verification is unaffected) and appends an immutable erasure record
--   that states what was and was not erased: backups and other copies are not reachable from here,
--   and a task objective also remains inside the immutable contract bytes (ADR-0006/ADR-0014).
--   Destroying the export encryption key happens in the key provider and is confirmed separately.

------------------------------------------------------------------------------------------------
-- 1. Service identities in evidence records
------------------------------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION fuzegate.evidence_service() RETURNS text
LANGUAGE sql STABLE AS $$
  SELECT CASE session_user
    WHEN 'fuzegate_broker' THEN 'BROKER'
    WHEN 'fuzegate_executor' THEN 'EXECUTOR'
    WHEN 'fuzegate_supervisor' THEN 'SUPERVISOR'
    WHEN 'fuzegate_control' THEN 'CONTROL_PLANE'
    WHEN 'fuzegate_privacy' THEN 'PRIVACY_WORKFLOW'
    WHEN 'fuzegate_evidence' THEN 'EVIDENCE_EXPORTER'
    ELSE 'OPERATOR'
  END
$$;
REVOKE ALL ON FUNCTION fuzegate.evidence_service() FROM PUBLIC;

------------------------------------------------------------------------------------------------
-- 2. Signed batch checkpoints
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.evidence_checkpoints (
  tenant_id              fuzegate.identifier NOT NULL,
  stream_kind            text NOT NULL,
  stream_id              fuzegate.identifier NOT NULL,
  checkpoint_seq         bigint NOT NULL CHECK (checkpoint_seq >= 1),
  seq_from               bigint NOT NULL CHECK (seq_from >= 1),
  seq_to                 bigint NOT NULL,
  head_hash              fuzegate.digest NOT NULL,
  prev_checkpoint_digest fuzegate.digest NOT NULL,
  checkpoint_digest      fuzegate.digest NOT NULL UNIQUE,
  key_id                 fuzegate.identifier NOT NULL,
  signature              text NOT NULL CHECK (signature ~ '^[A-Za-z0-9_-]{86}$'),
  body                   bytea NOT NULL,
  recorded_at            timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, stream_kind, stream_id, checkpoint_seq),
  FOREIGN KEY (tenant_id, stream_kind, stream_id)
    REFERENCES fuzegate.evidence_streams (tenant_id, stream_kind, stream_id),
  CHECK (seq_to >= seq_from),
  CHECK (checkpoint_digest = fuzegate.record_digest('fuzegate:evidence-checkpoint:v1', body))
);
CREATE TRIGGER evidence_checkpoints_append_only BEFORE UPDATE OR DELETE
  ON fuzegate.evidence_checkpoints FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER evidence_checkpoints_no_truncate BEFORE TRUNCATE ON fuzegate.evidence_checkpoints
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- The digest of the record hashes of one range, in order: RFC 8785 of the JSON array of hashes
-- under the batch domain (record hashes are 'sha256:' plus hex, so no escaping is ever needed).
CREATE FUNCTION fuzegate.evidence_batch_digest(p_tenant text, p_kind text, p_stream text,
                                               p_from bigint, p_to bigint) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT fuzegate.record_digest('fuzegate:evidence-batch:v1', convert_to(
           '["' || string_agg(r.record_hash::text, '","' ORDER BY r.seq) || '"]', 'UTF8'))
    FROM fuzegate.evidence_records r
   WHERE r.tenant_id = p_tenant AND r.stream_kind = p_kind AND r.stream_id = p_stream
     AND r.seq BETWEEN p_from AND p_to
$$;

-- Records a signed checkpoint. Returns RECORDED, ALREADY_RECORDED (the identical checkpoint), or a
-- refusal code; a refusal writes nothing. It never trusts the exporter's arithmetic: continuity,
-- range, hashes and the batch digest are recomputed from the stored records.
CREATE FUNCTION fuzegate.record_evidence_checkpoint(p_body bytea, p_signature text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  doc jsonb;
  prev fuzegate.evidence_checkpoints%ROWTYPE;
  h fuzegate.evidence_streams%ROWTYPE;
  v_digest text;
  v_tenant text;
  v_kind text;
  v_stream text;
  v_seq bigint;
  v_from bigint;
  v_to bigint;
BEGIN
  BEGIN
    doc := convert_from(p_body, 'UTF8')::jsonb;
    IF fuzegate.evidence_canonical(doc) <> p_body THEN
      RETURN 'NOT_CANONICAL';
    END IF;
  EXCEPTION WHEN OTHERS THEN
    RETURN 'NOT_CANONICAL';
  END;
  IF doc ->> 'schema_version' IS DISTINCT FROM 'fuzegate.evidence-checkpoint.v1'
     OR doc ->> 'signature_domain' IS DISTINCT FROM 'fuzegate:evidence-batch-root:v1'
     OR doc ->> 'evidence_schema_version' IS DISTINCT FROM 'fuzegate.evidence-record.v1'
     OR jsonb_typeof(doc -> 'checkpoint_seq') IS DISTINCT FROM 'number'
     OR jsonb_typeof(doc -> 'seq_from') IS DISTINCT FROM 'number'
     OR jsonb_typeof(doc -> 'seq_to') IS DISTINCT FROM 'number'
     OR jsonb_typeof(doc -> 'record_count') IS DISTINCT FROM 'number'
     OR doc ->> 'key_id' IS NULL
     OR doc ->> 'key_id' !~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$'
     OR doc ->> 'tenant_id' !~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$'
     OR doc ->> 'stream_id' !~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$'
     OR doc ->> 'stream_kind' NOT IN ('TASK', 'TENANT')
     OR doc ->> 'head_hash' !~ '^sha256:[0-9a-f]{64}$'
     OR doc ->> 'first_prev_hash' !~ '^sha256:[0-9a-f]{64}$'
     OR doc ->> 'prev_checkpoint_digest' !~ '^sha256:[0-9a-f]{64}$'
     OR doc ->> 'records_digest' !~ '^sha256:[0-9a-f]{64}$'
     OR p_signature IS NULL OR p_signature !~ '^[A-Za-z0-9_-]{86}$' THEN
    RETURN 'MALFORMED';
  END IF;
  v_tenant := doc ->> 'tenant_id';
  v_kind := doc ->> 'stream_kind';
  v_stream := doc ->> 'stream_id';
  v_seq := (doc ->> 'checkpoint_seq')::bigint;
  v_from := (doc ->> 'seq_from')::bigint;
  v_to := (doc ->> 'seq_to')::bigint;
  v_digest := fuzegate.record_digest('fuzegate:evidence-checkpoint:v1', p_body);

  -- One writer per stream at a time; the stream head row is the ordering point.
  SELECT * INTO h FROM fuzegate.evidence_streams
   WHERE tenant_id = v_tenant AND stream_kind = v_kind AND stream_id = v_stream
   FOR SHARE;
  IF NOT FOUND THEN
    RETURN 'STREAM_UNKNOWN';
  END IF;
  PERFORM pg_advisory_xact_lock(
    hashtextextended('fuzegate:checkpoint:' || v_tenant || ':' || v_kind || ':' || v_stream, 0));
  IF EXISTS (SELECT 1 FROM fuzegate.evidence_checkpoints WHERE checkpoint_digest = v_digest) THEN
    RETURN 'ALREADY_RECORDED';
  END IF;
  SELECT * INTO prev FROM fuzegate.evidence_checkpoints
   WHERE tenant_id = v_tenant AND stream_kind = v_kind AND stream_id = v_stream
   ORDER BY checkpoint_seq DESC LIMIT 1;
  IF v_seq <> COALESCE(prev.checkpoint_seq, 0) + 1
     OR v_from <> COALESCE(prev.seq_to, 0) + 1
     OR doc ->> 'prev_checkpoint_digest'
        IS DISTINCT FROM COALESCE(prev.checkpoint_digest::text, 'sha256:' || repeat('0', 64)) THEN
    RETURN 'CHECKPOINT_CONFLICT';
  END IF;
  IF v_to < v_from OR v_to > h.head_seq
     OR (doc ->> 'record_count')::bigint <> v_to - v_from + 1 THEN
    RETURN 'RANGE_INVALID';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.evidence_records r
                  WHERE r.tenant_id = v_tenant AND r.stream_kind = v_kind
                    AND r.stream_id = v_stream AND r.seq = v_from
                    AND r.prev_hash = doc ->> 'first_prev_hash')
     OR NOT EXISTS (SELECT 1 FROM fuzegate.evidence_records r
                     WHERE r.tenant_id = v_tenant AND r.stream_kind = v_kind
                       AND r.stream_id = v_stream AND r.seq = v_to
                       AND r.record_hash = doc ->> 'head_hash')
     OR fuzegate.evidence_batch_digest(v_tenant, v_kind, v_stream, v_from, v_to)
        IS DISTINCT FROM doc ->> 'records_digest' THEN
    RETURN 'RECORDS_MISMATCH';
  END IF;
  INSERT INTO fuzegate.evidence_checkpoints (tenant_id, stream_kind, stream_id, checkpoint_seq,
      seq_from, seq_to, head_hash, prev_checkpoint_digest, checkpoint_digest, key_id, signature,
      body)
  VALUES (v_tenant, v_kind, v_stream, v_seq, v_from, v_to, doc ->> 'head_hash',
          doc ->> 'prev_checkpoint_digest', v_digest, doc ->> 'key_id', p_signature, p_body);
  RETURN 'RECORDED';
END
$$;

------------------------------------------------------------------------------------------------
-- 3. Reviewed erasure of sensitive payloads
------------------------------------------------------------------------------------------------
-- Two new control roles, added to every role earlier migrations defined (V9, and V14's
-- DATA_DECLASSIFIER). Only the owner (an administrator's reviewed migration or registry change)
-- grants them; no service can. Re-adding the constraint re-validates every existing grant.
ALTER TABLE fuzegate.control_roles DROP CONSTRAINT control_roles_role_check;
ALTER TABLE fuzegate.control_roles ADD CONSTRAINT control_roles_role_check
  CHECK (role IN ('ACTION_APPROVER', 'TASK_ACTIVATOR', 'TASK_CHANGE_REVIEWER',
                  'DATA_DECLASSIFIER',
                  'EVIDENCE_ERASURE_REQUESTER', 'EVIDENCE_ERASURE_REVIEWER'));

CREATE TABLE fuzegate.evidence_erasure_requests (
  request_id       fuzegate.identifier PRIMARY KEY,
  tenant_id        fuzegate.identifier NOT NULL,
  payload_digest   fuzegate.digest NOT NULL REFERENCES fuzegate.evidence_payloads (payload_digest),
  reason_code      text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  requested_by     fuzegate.identifier NOT NULL,
  requested_at     timestamptz NOT NULL,
  state            text NOT NULL
    CHECK (state IN ('REQUESTED', 'APPROVED', 'REJECTED', 'EXECUTED', 'KEY_DESTROYED')),
  reviewed_by      fuzegate.identifier,
  reviewed_at      timestamptz,
  executed_at      timestamptz,
  key_ref          text CHECK (key_ref ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
  key_destroyed_at timestamptz,
  CHECK (reviewed_by IS NULL OR reviewed_by <> requested_by),
  CHECK ((state = 'REQUESTED') = (reviewed_by IS NULL))
);
-- At most one open or completed erasure per payload.
CREATE UNIQUE INDEX evidence_erasure_one_per_payload ON fuzegate.evidence_erasure_requests
  (payload_digest) WHERE state <> 'REJECTED';

CREATE FUNCTION fuzegate.check_erasure_request() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.request_id, NEW.tenant_id, NEW.payload_digest, NEW.reason_code, NEW.requested_by,
      NEW.requested_at) IS DISTINCT FROM
     (OLD.request_id, OLD.tenant_id, OLD.payload_digest, OLD.reason_code, OLD.requested_by,
      OLD.requested_at)
     OR NOT ((OLD.state = 'REQUESTED' AND NEW.state IN ('APPROVED', 'REJECTED'))
          OR (OLD.state = 'APPROVED' AND NEW.state = 'EXECUTED'
              AND NEW.reviewed_by = OLD.reviewed_by)
          OR (OLD.state = 'EXECUTED' AND NEW.state = 'KEY_DESTROYED'
              AND NEW.reviewed_by = OLD.reviewed_by AND NEW.executed_at = OLD.executed_at)) THEN
    RAISE EXCEPTION 'fuzegate: an erasure request only moves forward through its review'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER evidence_erasure_requests_checked BEFORE UPDATE
  ON fuzegate.evidence_erasure_requests FOR EACH ROW EXECUTE FUNCTION fuzegate.check_erasure_request();
CREATE TRIGGER evidence_erasure_requests_no_delete BEFORE DELETE
  ON fuzegate.evidence_erasure_requests FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER evidence_erasure_requests_no_truncate BEFORE TRUNCATE
  ON fuzegate.evidence_erasure_requests FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- A payload is immutable except for one reviewed change: its content becomes NULL while an
-- approved erasure request for it is being executed (the transaction-local marker is set only by
-- execute_evidence_erasure). Deletion stays forbidden, so the digest and its record remain.
DROP TRIGGER evidence_payloads_append_only ON fuzegate.evidence_payloads;
CREATE FUNCTION fuzegate.check_payload_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.payload_digest, NEW.tenant_id, NEW.payload_class, NEW.created_at)
       IS NOT DISTINCT FROM (OLD.payload_digest, OLD.tenant_id, OLD.payload_class, OLD.created_at)
     AND OLD.content IS NOT NULL AND NEW.content IS NULL
     AND EXISTS (SELECT 1 FROM fuzegate.evidence_erasure_requests e
                  WHERE e.payload_digest = OLD.payload_digest AND e.tenant_id = OLD.tenant_id
                    AND e.state = 'APPROVED'
                    AND e.request_id = current_setting('fuzegate.erasure_request', true)) THEN
    RETURN NEW;
  END IF;
  RAISE EXCEPTION 'fuzegate: evidence payloads change only through a reviewed erasure'
    USING ERRCODE = 'insufficient_privilege';
END
$$;
CREATE TRIGGER evidence_payloads_erasure_only BEFORE UPDATE ON fuzegate.evidence_payloads
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_payload_update();
CREATE TRIGGER evidence_payloads_no_delete BEFORE DELETE ON fuzegate.evidence_payloads
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

-- The mapped, ACTIVE principal of a verified human identity in a tenant, if it holds a role.
CREATE FUNCTION fuzegate.erasure_principal(p_tenant text, p_issuer text, p_subject text,
                                           p_role text) RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT h.principal_id::text FROM fuzegate.human_identities h
   WHERE h.issuer = p_issuer AND h.subject = p_subject AND h.tenant_id = p_tenant
     AND h.status = 'ACTIVE'
     AND fuzegate.holds_control_role(p_tenant, h.principal_id, p_role, '-')
$$;

-- The evidence stream that recorded a payload (its task stream, or the tenant stream).
CREATE FUNCTION fuzegate.payload_stream(p_tenant text, p_payload text, OUT kind text,
                                        OUT stream text)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT r.stream_kind, r.stream_id::text FROM fuzegate.evidence_records r
   WHERE r.tenant_id = p_tenant AND r.payload_digest = p_payload
   ORDER BY r.seq LIMIT 1
$$;

CREATE FUNCTION fuzegate.request_evidence_erasure(
  p_request_id text, p_tenant text, p_payload text, p_reason text, p_issuer text, p_subject text,
  p_mfa boolean) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_principal text;
  v_kind text;
  v_stream text;
BEGIN
  v_principal := fuzegate.erasure_principal(p_tenant, p_issuer, p_subject,
                                            'EVIDENCE_ERASURE_REQUESTER');
  IF v_principal IS NULL THEN
    RETURN 'NOT_AUTHORIZED';
  END IF;
  IF p_mfa IS NOT TRUE THEN
    RETURN 'MFA_REQUIRED';
  END IF;
  IF p_reason IS NULL OR p_reason !~ '^[A-Z][A-Z0-9_]{1,63}$'
     OR p_request_id IS NULL
     OR p_request_id !~ '^[A-Za-z0-9]([A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$'
     OR p_payload IS NULL OR p_payload !~ '^sha256:[0-9a-f]{64}$' THEN
    RETURN 'MALFORMED';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.evidence_payloads
                  WHERE payload_digest = p_payload AND tenant_id = p_tenant) THEN
    RETURN 'PAYLOAD_NOT_FOUND';
  END IF;
  IF EXISTS (SELECT 1 FROM fuzegate.evidence_erasure_requests
              WHERE payload_digest = p_payload AND state <> 'REJECTED') THEN
    RETURN 'ALREADY_REQUESTED';
  END IF;
  SELECT s.kind, s.stream INTO v_kind, v_stream FROM fuzegate.payload_stream(p_tenant, p_payload) s;
  INSERT INTO fuzegate.evidence_erasure_requests (request_id, tenant_id, payload_digest,
      reason_code, requested_by, requested_at, state)
  VALUES (p_request_id, p_tenant, p_payload, p_reason, v_principal, now(), 'REQUESTED');
  PERFORM fuzegate.append_evidence(p_tenant, COALESCE(v_kind, 'TENANT'),
    COALESCE(v_stream, p_tenant), 'EVIDENCE_ERASURE_REQUESTED', jsonb_build_object(
      'task_id', CASE WHEN v_kind = 'TASK' THEN v_stream END,
      'erasure_request_id', p_request_id, 'payload_digest', p_payload,
      'actor_type', 'AUTHORIZED_HUMAN', 'actor_id', v_principal, 'reason_code', p_reason));
  RETURN 'REQUESTED';
END
$$;

CREATE FUNCTION fuzegate.review_evidence_erasure(
  p_request_id text, p_tenant text, p_decision text, p_issuer text, p_subject text,
  p_mfa boolean) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  e fuzegate.evidence_erasure_requests%ROWTYPE;
  v_principal text;
  v_kind text;
  v_stream text;
BEGIN
  SELECT * INTO e FROM fuzegate.evidence_erasure_requests
   WHERE request_id = p_request_id AND tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'REQUEST_NOT_FOUND';
  END IF;
  v_principal := fuzegate.erasure_principal(p_tenant, p_issuer, p_subject,
                                            'EVIDENCE_ERASURE_REVIEWER');
  IF v_principal IS NULL THEN
    RETURN 'NOT_AUTHORIZED';
  END IF;
  IF p_mfa IS NOT TRUE THEN
    RETURN 'MFA_REQUIRED';
  END IF;
  IF v_principal = e.requested_by THEN
    RETURN 'REVIEWER_IS_REQUESTER';
  END IF;
  IF e.state <> 'REQUESTED' THEN
    RETURN 'NOT_PENDING';
  END IF;
  IF p_decision NOT IN ('APPROVE', 'REJECT') THEN
    RETURN 'MALFORMED';
  END IF;
  UPDATE fuzegate.evidence_erasure_requests
     SET state = CASE p_decision WHEN 'APPROVE' THEN 'APPROVED' ELSE 'REJECTED' END,
         reviewed_by = v_principal, reviewed_at = now()
   WHERE request_id = p_request_id;
  SELECT s.kind, s.stream INTO v_kind, v_stream
    FROM fuzegate.payload_stream(p_tenant, e.payload_digest) s;
  PERFORM fuzegate.append_evidence(p_tenant, COALESCE(v_kind, 'TENANT'),
    COALESCE(v_stream, p_tenant),
    CASE p_decision WHEN 'APPROVE' THEN 'EVIDENCE_ERASURE_APPROVED'
                    ELSE 'EVIDENCE_ERASURE_REJECTED' END,
    jsonb_build_object('task_id', CASE WHEN v_kind = 'TASK' THEN v_stream END,
      'erasure_request_id', p_request_id, 'payload_digest', e.payload_digest,
      'actor_type', 'AUTHORIZED_HUMAN', 'actor_id', v_principal,
      'requested_by', e.requested_by::text, 'reason_code', 'REVIEW_' || p_decision));
  RETURN CASE p_decision WHEN 'APPROVE' THEN 'APPROVED' ELSE 'REJECTED' END;
END
$$;

-- Removes the stored content of an approved request's payload and records exactly what that did
-- and did not remove. Idempotent: a repeat returns ALREADY_EXECUTED and writes nothing.
CREATE FUNCTION fuzegate.execute_evidence_erasure(p_request_id text, p_tenant text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  e fuzegate.evidence_erasure_requests%ROWTYPE;
  p fuzegate.evidence_payloads%ROWTYPE;
  v_kind text;
  v_stream text;
BEGIN
  SELECT * INTO e FROM fuzegate.evidence_erasure_requests
   WHERE request_id = p_request_id AND tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'REQUEST_NOT_FOUND';
  END IF;
  IF e.state IN ('EXECUTED', 'KEY_DESTROYED') THEN
    RETURN 'ALREADY_EXECUTED';
  END IF;
  IF e.state <> 'APPROVED' THEN
    RETURN 'NOT_APPROVED';
  END IF;
  SELECT * INTO p FROM fuzegate.evidence_payloads WHERE payload_digest = e.payload_digest;
  PERFORM set_config('fuzegate.erasure_request', p_request_id, true);
  UPDATE fuzegate.evidence_payloads SET content = NULL
   WHERE payload_digest = e.payload_digest AND content IS NOT NULL;
  PERFORM set_config('fuzegate.erasure_request', '', true);
  UPDATE fuzegate.evidence_erasure_requests SET state = 'EXECUTED', executed_at = now()
   WHERE request_id = p_request_id;
  SELECT s.kind, s.stream INTO v_kind, v_stream
    FROM fuzegate.payload_stream(p_tenant, e.payload_digest) s;
  PERFORM fuzegate.append_evidence(p_tenant, COALESCE(v_kind, 'TENANT'),
    COALESCE(v_stream, p_tenant), 'EVIDENCE_PAYLOAD_ERASED', jsonb_build_object(
      'task_id', CASE WHEN v_kind = 'TASK' THEN v_stream END,
      'erasure_request_id', p_request_id, 'payload_digest', e.payload_digest,
      'payload_class', p.payload_class,
      'requested_by', e.requested_by::text, 'reviewed_by', e.reviewed_by::text,
      'actor_type', fuzegate.evidence_service(), 'reason_code', e.reason_code,
      -- What this erasure reached, stated per copy; none of these is a claim about the others.
      'database_copy', 'CONTENT_REMOVED',
      'contract_copy', CASE p.payload_class WHEN 'TASK_OBJECTIVE'
                         THEN 'RETAINED_IN_IMMUTABLE_CONTRACT' ELSE 'NOT_APPLICABLE' END,
      'export_copies', 'KEY_DESTRUCTION_PENDING',
      'backup_copies', 'RETAINED_UNTIL_BACKUP_EXPIRY',
      'integrity_envelope', 'RETAINED_DIGEST_ONLY'));
  RETURN 'EXECUTED';
END
$$;

-- Confirms that the key provider destroyed the export encryption key of an executed erasure, and
-- records how many authorized key disclosures exist outside FuzeGate's control.
CREATE FUNCTION fuzegate.confirm_erasure_key_destroyed(
  p_request_id text, p_tenant text, p_key_ref text, p_disclosures integer) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  e fuzegate.evidence_erasure_requests%ROWTYPE;
  v_kind text;
  v_stream text;
BEGIN
  SELECT * INTO e FROM fuzegate.evidence_erasure_requests
   WHERE request_id = p_request_id AND tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'REQUEST_NOT_FOUND';
  END IF;
  IF e.state = 'KEY_DESTROYED' THEN
    RETURN 'ALREADY_CONFIRMED';
  END IF;
  IF e.state <> 'EXECUTED' THEN
    RETURN 'NOT_EXECUTED';
  END IF;
  IF p_key_ref IS NULL OR p_key_ref !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
     OR p_disclosures IS NULL OR p_disclosures < 0 THEN
    RETURN 'MALFORMED';
  END IF;
  UPDATE fuzegate.evidence_erasure_requests
     SET state = 'KEY_DESTROYED', key_ref = p_key_ref, key_destroyed_at = now()
   WHERE request_id = p_request_id;
  SELECT s.kind, s.stream INTO v_kind, v_stream
    FROM fuzegate.payload_stream(p_tenant, e.payload_digest) s;
  PERFORM fuzegate.append_evidence(p_tenant, COALESCE(v_kind, 'TENANT'),
    COALESCE(v_stream, p_tenant), 'EVIDENCE_PAYLOAD_KEY_DESTROYED', jsonb_build_object(
      'task_id', CASE WHEN v_kind = 'TASK' THEN v_stream END,
      'erasure_request_id', p_request_id, 'payload_digest', e.payload_digest,
      'key_ref', p_key_ref, 'actor_type', fuzegate.evidence_service(),
      'reason_code', 'KEY_DESTROYED',
      'export_copies', 'UNDECRYPTABLE_WITHOUT_DISCLOSED_KEYS',
      'disclosed_key_copies', p_disclosures));
  RETURN 'KEY_DESTROYED';
END
$$;

------------------------------------------------------------------------------------------------
-- 4. Grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.evidence_checkpoints, fuzegate.evidence_erasure_requests FROM PUBLIC;
REVOKE ALL ON FUNCTION
  fuzegate.evidence_batch_digest(text, text, text, bigint, bigint),
  fuzegate.record_evidence_checkpoint(bytea, text),
  fuzegate.check_erasure_request(), fuzegate.check_payload_update(),
  fuzegate.erasure_principal(text, text, text, text),
  fuzegate.payload_stream(text, text),
  fuzegate.request_evidence_erasure(text, text, text, text, text, text, boolean),
  fuzegate.review_evidence_erasure(text, text, text, text, text, boolean),
  fuzegate.execute_evidence_erasure(text, text),
  fuzegate.confirm_erasure_key_destroyed(text, text, text, integer)
  FROM PUBLIC;

GRANT USAGE ON SCHEMA fuzegate TO fuzegate_evidence, fuzegate_privacy;

-- The exporter reads the journal, the payloads it seals for export, the contract versions it
-- discloses, and the schema/config/policy basis it binds; it records checkpoints and nothing else.
GRANT SELECT ON fuzegate.evidence_records, fuzegate.evidence_streams, fuzegate.evidence_payloads,
                fuzegate.evidence_settings, fuzegate.evidence_checkpoints,
                fuzegate.evidence_erasure_requests, fuzegate.task_contract_versions,
                fuzegate.policy_activations, fuzegate.flyway_schema_history
  TO fuzegate_evidence;
GRANT EXECUTE ON FUNCTION fuzegate.record_evidence_checkpoint(bytea, text) TO fuzegate_evidence;

-- The privacy workflow runs the reviewed erasure functions and reads request state and the
-- retention settings; it cannot read payload content, write records or change retention.
GRANT SELECT ON fuzegate.evidence_erasure_requests, fuzegate.evidence_settings,
                fuzegate.flyway_schema_history
  TO fuzegate_privacy;
GRANT EXECUTE ON FUNCTION
  fuzegate.request_evidence_erasure(text, text, text, text, text, text, boolean),
  fuzegate.review_evidence_erasure(text, text, text, text, text, boolean),
  fuzegate.execute_evidence_erasure(text, text),
  fuzegate.confirm_erasure_key_destroyed(text, text, text, integer)
  TO fuzegate_privacy;
