-- FuzeGate V17 (Phase 17): restore fencing, recovery holds, recovered effects and safe operational
-- metrics (ADR-0023). Runs as fuzegate_migrator.
--
-- A database restored from a backup is older than the world outside it: the provider, the
-- independent witness and the customer's write-once export may have seen effects, revocations and
-- approvals that the restored rows do not know. Nothing here lets the restored rows prove "no effect"
-- or revive authority.
--
-- * recovery_fence (one row) is OPEN or FENCED. While FENCED no execution intent, execution attempt
--   (grant claim), reservation, approval grant, dispatch (INTENT_COMMITTED -> DISPATCHING) or task
--   activation/resumption can be recorded, whoever the caller is.
-- * The supervisor compares the journal heads with the witnessed heads (the external high-water
--   mark) and declares the fence when the journal is behind or forked; an operator may declare it too.
--   While the journal is behind, nothing may be appended to it: an append would fork the witnessed
--   chain. The journal is then continued from the verified export, byte for byte.
-- * Declaring puts a recovery hold on every action that is past proposal and not terminal. A held
--   action never commits an intent, claims a grant or dispatches again (its authority predates the
--   restore); before provider reconciliation shows no effect it does not move at all and releases no
--   reservation: the restored rows' silence is not evidence.
-- * Resetting authority (after the journal is continued) re-applies exported terminal task states
--   and assignment revocations, blocks tasks whose exported contract version the restore lost,
--   pauses every remaining ACTIVE task at the next generation, invalidates open approvals and
--   unconsumed grants, and holds every exported intent the restored rows lack.
-- * Provider outcomes, looked up by committed downstream key through the executor, resolve holds.
--   A confirmed effect the restored rows cannot settle is recorded in recovered_effects and keeps
--   its budget: a pinned reservation, or a charge to the task and root-lineage accounts.
-- * The fence lifts only with the journal continued to the witnessed heads, authority reset, every
--   hold resolved and no unexplained provider effect. Tasks stay PAUSED; resuming one is the ordinary
--   freshly validated human review at a new generation.

------------------------------------------------------------------------------------------------
-- 1. The fence
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.recovery_fence (
  fence_id               smallint PRIMARY KEY CHECK (fence_id = 1),
  epoch                  bigint NOT NULL CHECK (epoch >= 0),
  state                  text NOT NULL CHECK (state IN ('OPEN', 'FENCED')),
  journal_state          text NOT NULL CHECK (journal_state IN ('CURRENT', 'BEHIND', 'FORKED',
                                                               'CONTINUED')),
  reason_code            text CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  declared_at            timestamptz,
  declared_by            fuzegate.identifier,
  absence_window_seconds integer NOT NULL DEFAULT 300
    CHECK (absence_window_seconds BETWEEN 1 AND 86400),
  witnessed_heads        jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(witnessed_heads) = 'array'),
  authority_reset_at     timestamptz,
  import_nonce           text,
  lifted_at              timestamptz,
  lifted_by              fuzegate.identifier,
  updated_at             timestamptz NOT NULL DEFAULT now()
);
INSERT INTO fuzegate.recovery_fence (fence_id, epoch, state, journal_state)
VALUES (1, 0, 'OPEN', 'CURRENT');
CREATE TRIGGER recovery_fence_no_delete BEFORE DELETE ON fuzegate.recovery_fence
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER recovery_fence_no_truncate BEFORE TRUNCATE ON fuzegate.recovery_fence
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- The epoch only grows; a fence lifts only from FENCED.
CREATE FUNCTION fuzegate.check_recovery_fence_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.epoch < OLD.epoch OR (NEW.epoch > OLD.epoch AND NEW.state <> 'FENCED') THEN
    RAISE EXCEPTION 'fuzegate: the recovery epoch only grows, and a new epoch starts fenced'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.updated_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER recovery_fence_guarded_update BEFORE UPDATE ON fuzegate.recovery_fence
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_fence_update();

CREATE TABLE fuzegate.recovery_fence_events (
  seq         bigserial PRIMARY KEY,
  epoch       bigint NOT NULL,
  event       text NOT NULL CHECK (event ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  actor       fuzegate.identifier NOT NULL,
  reason_code text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  detail      jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(detail) = 'object'),
  occurred_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER recovery_fence_events_append_only
  BEFORE UPDATE OR DELETE ON fuzegate.recovery_fence_events
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER recovery_fence_events_no_truncate BEFORE TRUNCATE ON fuzegate.recovery_fence_events
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- One hold per action, whichever epoch placed it: an action that predates a restore stays inert.
CREATE TABLE fuzegate.recovery_holds (
  action_id          fuzegate.identifier PRIMARY KEY,
  epoch              bigint NOT NULL,
  tenant_id          fuzegate.identifier NOT NULL,
  task_id            fuzegate.identifier,
  root_task_id       fuzegate.identifier,
  operation          text,
  downstream_key     text CHECK (downstream_key ~ '^fgk-[0-9a-f]{32}$'),
  source             text NOT NULL CHECK (source IN ('RESTORED_ROW', 'EXPORTED_INTENT')),
  held_state         text,
  status             text NOT NULL CHECK (status IN ('OPEN', 'EFFECT_CONFIRMED', 'NO_EFFECT')),
  resolution         text CHECK (resolution ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  provider_reference text CHECK (provider_reference ~ '^[\x21-\x7e]{1,128}$'),
  created_at         timestamptz NOT NULL DEFAULT now(),
  resolved_at        timestamptz,
  CHECK ((status = 'OPEN') = (resolved_at IS NULL))
);
CREATE INDEX recovery_holds_open ON fuzegate.recovery_holds (epoch) WHERE status = 'OPEN';

CREATE FUNCTION fuzegate.check_recovery_hold_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF OLD.status <> 'OPEN'
     OR (NEW.action_id, NEW.epoch, NEW.tenant_id, NEW.task_id, NEW.root_task_id, NEW.operation,
         NEW.downstream_key, NEW.source, NEW.held_state, NEW.created_at)
        IS DISTINCT FROM
        (OLD.action_id, OLD.epoch, OLD.tenant_id, OLD.task_id, OLD.root_task_id, OLD.operation,
         OLD.downstream_key, OLD.source, OLD.held_state, OLD.created_at) THEN
    RAISE EXCEPTION 'fuzegate: a recovery hold is resolved once and never changes afterwards'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER recovery_holds_resolve_once BEFORE UPDATE ON fuzegate.recovery_holds
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_hold_update();
CREATE TRIGGER recovery_holds_no_delete BEFORE DELETE ON fuzegate.recovery_holds
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER recovery_holds_no_truncate BEFORE TRUNCATE ON fuzegate.recovery_holds
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- Provider effects the restored rows cannot settle through the ordinary ledger. UNEXPLAINED is an
-- effect the provider's own records show and nothing in FuzeGate's records or export accounts for.
CREATE TABLE fuzegate.recovered_effects (
  effect_id          bigserial PRIMARY KEY,
  epoch              bigint NOT NULL,
  tenant_id          fuzegate.identifier NOT NULL,
  action_id          fuzegate.identifier,
  task_id            fuzegate.identifier,
  root_task_id       fuzegate.identifier,
  downstream_key     text NOT NULL CHECK (downstream_key ~ '^[\x21-\x7e]{1,128}$'),
  provider_reference text NOT NULL CHECK (provider_reference ~ '^[\x21-\x7e]{1,128}$'),
  amount_minor       bigint NOT NULL CHECK (amount_minor >= 0),
  currency           text NOT NULL CHECK (currency ~ '^[A-Z]{3}$'),
  attribution        text NOT NULL CHECK (attribution IN ('HELD_ACTION', 'UNEXPLAINED')),
  accounting         text NOT NULL CHECK (accounting IN ('RESERVATION_PINNED', 'CHARGED',
                                                         'TASK_NOT_RESTORED', 'NONE')),
  recorded_at        timestamptz NOT NULL DEFAULT now(),
  UNIQUE (tenant_id, downstream_key)
);
CREATE TRIGGER recovered_effects_append_only BEFORE UPDATE OR DELETE ON fuzegate.recovered_effects
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER recovered_effects_no_truncate BEFORE TRUNCATE ON fuzegate.recovered_effects
  FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate();

-- A task whose exported contract version the restore lost cannot be resumed from the restored row.
CREATE TABLE fuzegate.recovery_task_blocks (
  task_id          fuzegate.identifier PRIMARY KEY,
  tenant_id        fuzegate.identifier NOT NULL,
  epoch            bigint NOT NULL,
  reason_code      text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  restored_version integer NOT NULL,
  exported_version integer NOT NULL,
  created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER recovery_task_blocks_append_only
  BEFORE UPDATE OR DELETE ON fuzegate.recovery_task_blocks
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 2. What the fence and the holds refuse
------------------------------------------------------------------------------------------------
CREATE FUNCTION fuzegate.recovery_fenced() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE((SELECT state = 'FENCED' FROM fuzegate.recovery_fence WHERE fence_id = 1), true)
$$;

-- Held and not known to be effect-free.
CREATE FUNCTION fuzegate.recovery_hold_blocks_no_effect(p_action text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM fuzegate.recovery_holds h
                  WHERE h.action_id = p_action AND h.status IN ('OPEN', 'EFFECT_CONFIRMED'))
$$;

-- New authority-bearing rows: nothing while fenced, and never for an action that predates a restore.
CREATE FUNCTION fuzegate.check_recovery_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF fuzegate.recovery_fenced() THEN
    RAISE EXCEPTION 'fuzegate: FG-RECOVERY-FENCED % refused while the recovery fence is up',
      TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF EXISTS (SELECT 1 FROM fuzegate.recovery_holds h WHERE h.action_id = NEW.action_id) THEN
    RAISE EXCEPTION 'fuzegate: FG-RECOVERY-HELD % refused: the action predates a restore',
      TG_TABLE_NAME USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER execution_intents_recovery_fence BEFORE INSERT ON fuzegate.execution_intents
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_insert();
CREATE TRIGGER execution_attempts_recovery_fence BEFORE INSERT ON fuzegate.execution_attempts
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_insert();
CREATE TRIGGER reservations_recovery_fence BEFORE INSERT ON fuzegate.reservations
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_insert();
CREATE TRIGGER approval_grants_recovery_fence BEFORE INSERT ON fuzegate.approval_grants
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_insert();

-- Actions: no dispatch while fenced or held. A held action stays exactly as restored until the
-- provider's records show it had no effect: the restored rows cannot prove "no effect", and any other
-- move would contradict what the continued journal already records for it. DISPATCHING,
-- CANCEL_REQUESTED and UNKNOWN actions still reconcile (they conclude only on provider evidence).
CREATE FUNCTION fuzegate.check_recovery_action() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NEW.state = OLD.state THEN
    RETURN NEW;
  END IF;
  IF NEW.state = 'DISPATCHING'
     AND (fuzegate.recovery_fenced()
          OR EXISTS (SELECT 1 FROM fuzegate.recovery_holds h WHERE h.action_id = NEW.action_id)) THEN
    RAISE EXCEPTION 'fuzegate: FG-RECOVERY-FENCED dispatch refused'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF OLD.state NOT IN ('DISPATCHING', 'CANCEL_REQUESTED', 'UNKNOWN')
     AND fuzegate.recovery_hold_blocks_no_effect(NEW.action_id) THEN
    RAISE EXCEPTION 'fuzegate: FG-RECOVERY-HELD a held action has no provider outcome yet'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER actions_recovery_fence BEFORE UPDATE ON fuzegate.actions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_action();

-- Reservations of held actions are never released before the provider outcome is resolved, and a
-- confirmed effect keeps its reservation.
CREATE FUNCTION fuzegate.check_recovery_reservation() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NEW.state = 'RELEASED' AND OLD.state <> 'RELEASED'
     AND fuzegate.recovery_hold_blocks_no_effect(NEW.action_id)
     AND NOT EXISTS (SELECT 1 FROM fuzegate.actions a
                      WHERE a.action_id = NEW.action_id
                        AND a.state IN ('FAILED_NO_EFFECT', 'CANCELLED')
                        AND EXISTS (SELECT 1 FROM fuzegate.action_state_history s
                                     WHERE s.action_id = a.action_id
                                       AND s.from_state IN ('DISPATCHING', 'CANCEL_REQUESTED',
                                                            'UNKNOWN')
                                       AND s.to_state = a.state)) THEN
    RAISE EXCEPTION 'fuzegate: FG-RECOVERY-HELD a held reservation is not released'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER reservations_recovery_hold BEFORE UPDATE ON fuzegate.reservations
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_reservation();

-- Tasks: no activation or resumption while fenced, nor of a task whose exported version was lost.
CREATE FUNCTION fuzegate.check_recovery_task() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NEW.lifecycle_state = 'ACTIVE' AND OLD.lifecycle_state <> 'ACTIVE' THEN
    IF fuzegate.recovery_fenced() THEN
      RAISE EXCEPTION 'fuzegate: FG-RECOVERY-FENCED task activation refused'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
    IF EXISTS (SELECT 1 FROM fuzegate.recovery_task_blocks b WHERE b.task_id = NEW.task_id) THEN
      RAISE EXCEPTION 'fuzegate: FG-RECOVERY-TASK-BLOCKED the restore lost this task''s current version'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER tasks_recovery_fence BEFORE UPDATE ON fuzegate.tasks
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_task();

-- Held actions resolve on their own when the ordinary reconciler establishes an outcome.
CREATE FUNCTION fuzegate.resolve_recovery_hold_on_outcome() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NEW.state IN ('SUCCEEDED', 'RECONCILED') THEN
    UPDATE fuzegate.recovery_holds SET status = 'EFFECT_CONFIRMED', resolution = 'LEDGER_OUTCOME',
           resolved_at = now()
     WHERE action_id = NEW.action_id AND status = 'OPEN';
  ELSIF NEW.state IN ('FAILED_NO_EFFECT', 'CANCELLED')
        AND OLD.state IN ('DISPATCHING', 'CANCEL_REQUESTED', 'UNKNOWN') THEN
    UPDATE fuzegate.recovery_holds SET status = 'NO_EFFECT', resolution = 'LEDGER_OUTCOME',
           resolved_at = now()
     WHERE action_id = NEW.action_id AND status = 'OPEN';
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER actions_recovery_outcome AFTER UPDATE OF state ON fuzegate.actions
  FOR EACH ROW WHEN (NEW.state IS DISTINCT FROM OLD.state)
  EXECUTE FUNCTION fuzegate.resolve_recovery_hold_on_outcome();

-- While the journal is behind the witnessed heads nothing is appended except the verbatim import
-- of the export (marked by a one-time nonce only the import function knows).
CREATE FUNCTION fuzegate.check_recovery_journal() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1;
  IF f.state = 'FENCED' AND f.journal_state IN ('BEHIND', 'FORKED')
     AND (f.import_nonce IS NULL
          OR current_setting('fuzegate.recovery_import', true) IS DISTINCT FROM f.import_nonce) THEN
    RAISE EXCEPTION 'fuzegate: FG-RECOVERY-JOURNAL-BEHIND the journal is behind its witnessed head'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER evidence_records_recovery_fence BEFORE INSERT ON fuzegate.evidence_records
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_recovery_journal();

------------------------------------------------------------------------------------------------
-- 3. Detection and declaration
------------------------------------------------------------------------------------------------
-- p_witnessed: [{tenant_id, stream_kind, stream_id, seq_to, head_hash}] from the witness's signed
-- state, verified by the caller. CURRENT: every witnessed head is in the journal with the same hash.
-- BEHIND: some stream ends before its witnessed head. FORKED: a witnessed position holds another hash.
CREATE FUNCTION fuzegate.recovery_journal_position(p_witnessed jsonb) RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  w jsonb;
  v_hash text;
  v_head bigint;
  v_result text := 'CURRENT';
BEGIN
  IF jsonb_typeof(p_witnessed) IS DISTINCT FROM 'array' THEN
    RAISE EXCEPTION 'fuzegate: witnessed heads must be an array' USING ERRCODE = 'check_violation';
  END IF;
  FOR w IN SELECT * FROM jsonb_array_elements(p_witnessed) LOOP
    SELECT s.head_seq INTO v_head FROM fuzegate.evidence_streams s
     WHERE s.tenant_id = w ->> 'tenant_id' AND s.stream_kind = w ->> 'stream_kind'
       AND s.stream_id = w ->> 'stream_id';
    IF NOT FOUND OR v_head < (w ->> 'seq_to')::bigint THEN
      v_result := CASE WHEN v_result = 'FORKED' THEN 'FORKED' ELSE 'BEHIND' END;
      CONTINUE;
    END IF;
    SELECT r.record_hash INTO v_hash FROM fuzegate.evidence_records r
     WHERE r.tenant_id = w ->> 'tenant_id' AND r.stream_kind = w ->> 'stream_kind'
       AND r.stream_id = w ->> 'stream_id' AND r.seq = (w ->> 'seq_to')::bigint;
    IF v_hash IS DISTINCT FROM w ->> 'head_hash' THEN
      v_result := 'FORKED';
    END IF;
  END LOOP;
  RETURN v_result;
END
$$;

CREATE FUNCTION fuzegate.declare_recovery_fence(
  p_actor text, p_reason text, p_witnessed jsonb, p_absence_window_seconds integer)
RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
  v_position text := fuzegate.recovery_journal_position(p_witnessed);
  v_held integer;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1 FOR UPDATE;
  IF f.state = 'FENCED' THEN
    RETURN f.epoch;
  END IF;
  UPDATE fuzegate.recovery_fence
     SET epoch = f.epoch + 1, state = 'FENCED', journal_state = v_position, reason_code = p_reason,
         declared_at = now(), declared_by = p_actor,
         absence_window_seconds = p_absence_window_seconds, witnessed_heads = p_witnessed,
         authority_reset_at = NULL, import_nonce = NULL, lifted_at = NULL, lifted_by = NULL
   WHERE fence_id = 1;
  -- Every action past proposal and not terminal: its authority predates the restore, and whether it
  -- had an effect is not known from the restored rows.
  INSERT INTO fuzegate.recovery_holds (action_id, epoch, tenant_id, task_id, root_task_id,
      operation, downstream_key, source, held_state, status)
  SELECT a.action_id, f.epoch + 1, a.tenant_id, a.task_id, t.root_task_id, a.operation,
         i.downstream_key, 'RESTORED_ROW', a.state, 'OPEN'
    FROM fuzegate.actions a
    LEFT JOIN fuzegate.tasks t ON t.task_id = a.task_id
    LEFT JOIN fuzegate.idempotency_records i ON i.action_id = a.action_id
   WHERE a.state IN ('VALIDATED', 'AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED',
                     'DISPATCHING', 'CANCEL_REQUESTED', 'UNKNOWN')
  ON CONFLICT (action_id) DO NOTHING;
  GET DIAGNOSTICS v_held = ROW_COUNT;
  INSERT INTO fuzegate.recovery_fence_events (epoch, event, actor, reason_code, detail)
  VALUES (f.epoch + 1, 'FENCE_DECLARED', p_actor, p_reason,
          jsonb_build_object('journal_state', v_position, 'held_actions', v_held,
                             'witnessed_streams', jsonb_array_length(p_witnessed)));
  RETURN f.epoch + 1;
END
$$;

------------------------------------------------------------------------------------------------
-- 4. Continuing the journal from the verified export
------------------------------------------------------------------------------------------------
-- An unguessable one-time value (core PostgreSQL has no gen_random_bytes without pgcrypto: two
-- random UUIDs from the core generator).
CREATE FUNCTION fuzegate.gen_random_bytes_fallback() RETURNS bytea
LANGUAGE sql VOLATILE SET search_path = pg_catalog, pg_temp AS $$
  SELECT decode(md5(gen_random_uuid()::text || clock_timestamp()::text)
                || md5(gen_random_uuid()::text), 'hex')
$$;

CREATE FUNCTION fuzegate.recovery_begin_import(p_epoch bigint) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
  v_nonce text := encode(fuzegate.gen_random_bytes_fallback(), 'hex');
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1 FOR UPDATE;
  IF f.state <> 'FENCED' OR f.epoch <> p_epoch THEN
    RETURN 'NOT_FENCED';
  END IF;
  IF f.journal_state NOT IN ('BEHIND') THEN
    RETURN 'NOT_BEHIND';
  END IF;
  UPDATE fuzegate.recovery_fence SET import_nonce = v_nonce WHERE fence_id = 1;
  PERFORM set_config('fuzegate.recovery_import', v_nonce, true);
  RETURN 'IMPORTING';
END
$$;

-- One exported record, byte for byte. The chain trigger checks its position, links and hash.
CREATE FUNCTION fuzegate.recovery_import_record(
  p_epoch bigint, p_tenant text, p_kind text, p_stream text, p_seq bigint, p_prev_hash text,
  p_record_hash text, p_record_type text, p_body bytea)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
  s fuzegate.evidence_settings%ROWTYPE;
  b jsonb := convert_from(p_body, 'UTF8')::jsonb;
  v_existing text;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1;
  IF f.state <> 'FENCED' OR f.epoch <> p_epoch OR f.journal_state <> 'BEHIND'
     OR f.import_nonce IS NULL
     OR current_setting('fuzegate.recovery_import', true) IS DISTINCT FROM f.import_nonce THEN
    RETURN 'NOT_IMPORTING';
  END IF;
  SELECT record_hash INTO v_existing FROM fuzegate.evidence_records
   WHERE tenant_id = p_tenant AND stream_kind = p_kind AND stream_id = p_stream AND seq = p_seq;
  IF FOUND THEN
    RETURN CASE WHEN v_existing = p_record_hash THEN 'ALREADY_PRESENT' ELSE 'CONFLICT' END;
  END IF;
  SELECT * INTO s FROM fuzegate.evidence_settings;
  INSERT INTO fuzegate.evidence_streams (tenant_id, stream_kind, stream_id, head_seq, head_hash)
  VALUES (p_tenant, p_kind, p_stream, 0, 'sha256:' || repeat('0', 64))
  ON CONFLICT DO NOTHING;
  -- A sealed payload the restore lost stays referenced with no content: the export holds it.
  IF b ->> 'payload_digest' IS NOT NULL THEN
    INSERT INTO fuzegate.evidence_payloads (payload_digest, tenant_id, payload_class, content)
    VALUES (b ->> 'payload_digest', p_tenant, 'TASK_OBJECTIVE', NULL)
    ON CONFLICT DO NOTHING;
  END IF;
  INSERT INTO fuzegate.evidence_records (tenant_id, stream_kind, stream_id, seq, prev_hash,
      record_hash, record_type, schema_version, hash_domain, task_id, action_id, payload_digest,
      recorded_at, body)
  VALUES (p_tenant, p_kind, p_stream, p_seq, p_prev_hash, p_record_hash, p_record_type,
          b ->> 'schema_version', b ->> 'hash_domain', b ->> 'task_id', b ->> 'action_id',
          b ->> 'payload_digest', (b ->> 'recorded_at')::timestamptz, p_body);
  RETURN 'IMPORTED';
END
$$;

-- One exported checkpoint, recorded exactly as signed (the ordinary continuation checks apply), so
-- later exports continue after the witnessed checkpoints instead of forking them.
CREATE FUNCTION fuzegate.recovery_import_checkpoint(p_epoch bigint, p_body bytea, p_signature text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1;
  IF f.state <> 'FENCED' OR f.epoch <> p_epoch THEN
    RETURN 'NOT_FENCED';
  END IF;
  RETURN fuzegate.record_evidence_checkpoint(p_body, p_signature);
END
$$;

-- The journal now holds every witnessed head: appending may resume.
CREATE FUNCTION fuzegate.recovery_finish_import(p_epoch bigint, p_actor text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
  v_position text;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1 FOR UPDATE;
  IF f.state <> 'FENCED' OR f.epoch <> p_epoch THEN
    RETURN 'NOT_FENCED';
  END IF;
  v_position := fuzegate.recovery_journal_position(f.witnessed_heads);
  IF v_position <> 'CURRENT' THEN
    RETURN 'JOURNAL_' || v_position;
  END IF;
  UPDATE fuzegate.recovery_fence
     SET journal_state = CASE WHEN f.journal_state = 'CURRENT' THEN 'CURRENT' ELSE 'CONTINUED' END,
         import_nonce = NULL
   WHERE fence_id = 1;
  INSERT INTO fuzegate.recovery_fence_events (epoch, event, actor, reason_code)
  VALUES (p_epoch, 'JOURNAL_CONTINUED', p_actor, 'WITNESSED_HEADS_REACHED');
  RETURN 'CONTINUED';
END
$$;

------------------------------------------------------------------------------------------------
-- 5. Resetting authority from the continued journal
------------------------------------------------------------------------------------------------
-- A task move recorded like any other: its lifecycle event, then the state change (the evidence
-- trigger journals it). p_actor_type is one the transition table permits for this move.
CREATE FUNCTION fuzegate.recovery_move_task(
  p_task text, p_to text, p_actor_type text, p_actor text, p_reason text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  t fuzegate.tasks%ROWTYPE;
BEGIN
  SELECT * INTO t FROM fuzegate.tasks WHERE task_id = p_task FOR UPDATE;
  INSERT INTO fuzegate.task_lifecycle_events (event_id, tenant_id, task_id, contract_version,
      from_state, to_state, from_generation, to_generation, actor_type, actor_id, reason_code,
      occurred_at, canonical_body)
  VALUES ('evt-' || gen_random_uuid(), t.tenant_id, t.task_id, t.current_contract_version,
          t.lifecycle_state, p_to, t.lifecycle_generation, t.lifecycle_generation + 1,
          p_actor_type, p_actor, p_reason, now(),
          fuzegate.evidence_canonical(jsonb_build_object(
            'task_id', t.task_id::text, 'from_state', t.lifecycle_state, 'to_state', p_to,
            'from_generation', t.lifecycle_generation,
            'to_generation', t.lifecycle_generation + 1, 'reason_code', p_reason)));
  UPDATE fuzegate.tasks SET lifecycle_state = p_to,
         lifecycle_generation = t.lifecycle_generation + 1, updated_at = now()
   WHERE task_id = p_task;
END
$$;

CREATE FUNCTION fuzegate.recovery_reset_authority(p_epoch bigint, p_actor text) RETURNS jsonb
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
  t record;
  v_terminal integer := 0;
  v_paused integer := 0;
  v_blocked integer := 0;
  v_assignments integer := 0;
  v_approvals integer := 0;
  v_grants integer := 0;
  v_exported integer := 0;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1 FOR UPDATE;
  IF f.state <> 'FENCED' OR f.epoch <> p_epoch THEN
    RETURN jsonb_build_object('status', 'NOT_FENCED');
  END IF;
  IF f.journal_state NOT IN ('CURRENT', 'CONTINUED') THEN
    RETURN jsonb_build_object('status', 'JOURNAL_NOT_CONTINUED');
  END IF;
  IF f.authority_reset_at IS NOT NULL THEN
    RETURN jsonb_build_object('status', 'ALREADY_RESET');
  END IF;

  -- (a) The continued journal holds what the world last saw of each task. A restored row behind it
  -- is set to it silently: those transitions are already recorded, and recording them again would
  -- break the chain's lifecycle continuity. A completed, expired or revoked task therefore stays
  -- terminal. Only this step bypasses the row guards and the task evidence trigger, inside this
  -- owner-run function, while the fence is up; they are re-enabled before anything else changes.
  ALTER TABLE fuzegate.tasks DISABLE TRIGGER tasks_guarded_update;
  ALTER TABLE fuzegate.tasks DISABLE TRIGGER tasks_recovery_fence;
  ALTER TABLE fuzegate.tasks DISABLE TRIGGER evidence_tasks;
  FOR t IN
    SELECT DISTINCT ON (r.task_id) r.task_id, k.tenant_id, k.lifecycle_state AS restored_state,
           k.lifecycle_generation AS restored_generation,
           k.current_contract_version AS restored_version,
           b ->> 'lifecycle_state' AS journal_state,
           (b ->> 'lifecycle_generation')::bigint AS journal_generation,
           (b ->> 'contract_version')::integer AS journal_version
      FROM fuzegate.evidence_records r
      CROSS JOIN LATERAL (SELECT convert_from(r.body, 'UTF8')::jsonb AS b) j
      JOIN fuzegate.tasks k ON k.task_id = r.task_id
     WHERE r.stream_kind = 'TASK' AND r.record_type LIKE 'TASK\_%'
       AND b ? 'lifecycle_state' AND b ? 'lifecycle_generation'
     ORDER BY r.task_id, r.seq DESC
  LOOP
    IF t.journal_version > t.restored_version
       OR t.journal_generation < t.restored_generation THEN
      INSERT INTO fuzegate.recovery_task_blocks (task_id, tenant_id, epoch, reason_code,
          restored_version, exported_version)
      VALUES (t.task_id, t.tenant_id, p_epoch,
              CASE WHEN t.journal_version > t.restored_version
                   THEN 'CONTRACT_VERSION_NOT_RESTORED' ELSE 'RESTORED_AHEAD_OF_JOURNAL' END,
              t.restored_version, t.journal_version)
      ON CONFLICT DO NOTHING;
      v_blocked := v_blocked + 1;
    END IF;
    IF t.journal_generation > t.restored_generation THEN
      UPDATE fuzegate.tasks
         SET lifecycle_state = t.journal_state, lifecycle_generation = t.journal_generation,
             updated_at = now()
       WHERE task_id = t.task_id;
      IF t.journal_state IN ('COMPLETED', 'EXPIRED', 'REVOKED') THEN
        v_terminal := v_terminal + 1;
      END IF;
    END IF;
  END LOOP;
  ALTER TABLE fuzegate.tasks ENABLE TRIGGER tasks_guarded_update;
  ALTER TABLE fuzegate.tasks ENABLE TRIGGER tasks_recovery_fence;
  ALTER TABLE fuzegate.tasks ENABLE TRIGGER evidence_tasks;

  -- (b) Assignments the journal shows revoked stay revoked.
  UPDATE fuzegate.task_bindings g SET revoked_at = now()
   WHERE g.revoked_at IS NULL
     AND EXISTS (SELECT 1 FROM fuzegate.evidence_records r
                  WHERE r.stream_kind = 'TASK' AND r.task_id = g.task_id
                    AND r.record_type = 'TASK_ASSIGNMENT_REVOKED'
                    AND convert_from(r.body, 'UTF8')::jsonb ->> 'binding_id' = g.binding_id);
  GET DIAGNOSTICS v_assignments = ROW_COUNT;

  -- (c) Every task still ACTIVE pauses at the next generation: fresh human review resumes it.
  FOR t IN SELECT task_id FROM fuzegate.tasks WHERE lifecycle_state = 'ACTIVE' ORDER BY task_id LOOP
    PERFORM fuzegate.recovery_move_task(t.task_id, 'PAUSED', 'SUPERVISOR', p_actor,
                                        'RESTORE_FENCED');
    v_paused := v_paused + 1;
  END LOOP;

  -- (d) No approval decided or pending before the restore carries forward. An approval whose grant
  -- the continued journal shows consumed (an intent committed after the backup) is left as the
  -- journal recorded it: voiding it would contradict the chain, and its action is held regardless.
  UPDATE fuzegate.approval_requests r SET status = 'INVALIDATED', status_reason = 'RESTORE_FENCED'
   WHERE (r.status = 'PENDING'
          OR (r.status = 'APPROVED' AND NOT EXISTS (
                SELECT 1 FROM fuzegate.approval_grants g
                 WHERE g.approval_id = r.approval_id AND g.consumed_by_attempt_id IS NOT NULL)))
     AND NOT EXISTS (SELECT 1 FROM fuzegate.evidence_records e
                      WHERE e.action_id = r.action_id AND e.record_type = 'INTENT_COMMITTED');
  GET DIAGNOSTICS v_approvals = ROW_COUNT;
  UPDATE fuzegate.approval_grants g SET revoked_at = now(), revocation_reason = 'RESTORE_FENCED'
   WHERE g.consumed_by_attempt_id IS NULL AND g.revoked_at IS NULL
     AND NOT EXISTS (SELECT 1 FROM fuzegate.evidence_records e
                      WHERE e.action_id = g.action_id AND e.record_type = 'INTENT_COMMITTED');
  GET DIAGNOSTICS v_grants = ROW_COUNT;

  -- (e) Intents the journal recorded that the restored rows lack are held by their exported key.
  INSERT INTO fuzegate.recovery_holds (action_id, epoch, tenant_id, task_id, root_task_id,
      operation, downstream_key, source, held_state, status)
  SELECT DISTINCT ON (r.action_id) r.action_id, p_epoch, r.tenant_id, r.task_id,
         b ->> 'root_task_id', b ->> 'operation', b ->> 'provider_idempotency_key',
         'EXPORTED_INTENT', a.state, 'OPEN'
    FROM fuzegate.evidence_records r
    CROSS JOIN LATERAL (SELECT convert_from(r.body, 'UTF8')::jsonb AS b) j
    LEFT JOIN fuzegate.actions a ON a.action_id = r.action_id
   WHERE r.record_type = 'INTENT_COMMITTED' AND r.action_id IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM fuzegate.execution_intents i
                      WHERE i.action_id = r.action_id)
     AND b ->> 'provider_idempotency_key' ~ '^fgk-[0-9a-f]{32}$'
   ORDER BY r.action_id, r.seq
  ON CONFLICT (action_id) DO NOTHING;
  GET DIAGNOSTICS v_exported = ROW_COUNT;

  UPDATE fuzegate.recovery_fence SET authority_reset_at = now() WHERE fence_id = 1;
  INSERT INTO fuzegate.recovery_fence_events (epoch, event, actor, reason_code, detail)
  VALUES (p_epoch, 'AUTHORITY_RESET', p_actor, 'RESTORE_FENCED',
          jsonb_build_object('terminal_reapplied', v_terminal, 'paused', v_paused,
                             'blocked_tasks', v_blocked, 'assignments_revoked', v_assignments,
                             'approvals_invalidated', v_approvals, 'grants_revoked', v_grants,
                             'exported_intents_held', v_exported));
  RETURN jsonb_build_object('status', 'RESET', 'terminal_reapplied', v_terminal,
                            'paused', v_paused, 'blocked_tasks', v_blocked,
                            'assignments_revoked', v_assignments,
                            'approvals_invalidated', v_approvals, 'grants_revoked', v_grants,
                            'exported_intents_held', v_exported);
END
$$;

------------------------------------------------------------------------------------------------
-- 6. Provider reconciliation of holds
------------------------------------------------------------------------------------------------
-- Holds whose outcome only a provider lookup can establish (pre-dispatch or missing locally).
CREATE FUNCTION fuzegate.recovery_holds_to_look_up(p_limit integer)
RETURNS TABLE (action_id text, tenant_id text, operation text, downstream_key text,
               absence_conclusive boolean)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT h.action_id::text, h.tenant_id::text, h.operation, h.downstream_key,
         now() >= f.declared_at + make_interval(secs => f.absence_window_seconds)
    FROM fuzegate.recovery_holds h
    JOIN fuzegate.recovery_fence f ON f.fence_id = 1
    LEFT JOIN fuzegate.actions a ON a.action_id = h.action_id
   WHERE h.status = 'OPEN' AND h.downstream_key IS NOT NULL
     AND (a.action_id IS NULL
          OR a.state IN ('VALIDATED', 'AWAITING_APPROVAL', 'READY', 'RESERVED', 'INTENT_COMMITTED'))
   ORDER BY h.created_at, h.action_id
   LIMIT least(greatest(p_limit, 1), 500)
$$;

-- Charges a confirmed effect of a task to its task and root-lineage accounts (a settlement the
-- restored ledger lost). Raises (the fence stays) if an account would exceed its limit.
CREATE FUNCTION fuzegate.recovery_charge(p_tenant text, p_task text, p_root text,
                                         p_amount bigint, p_currency text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  d record;
  v_key text;
  v_unit text;
  v_currency text;
  v_amount bigint;
  v_account text;
BEGIN
  FOR d IN SELECT * FROM (VALUES ('TASK', p_task), ('ROOT_LINEAGE', p_root)) AS x(dimension, key)
  LOOP
    FOREACH v_unit IN ARRAY ARRAY['MONEY_MINOR_UNITS', 'EFFECTS'] LOOP
      v_currency := CASE v_unit WHEN 'MONEY_MINOR_UNITS' THEN p_currency ELSE '-' END;
      v_amount := CASE v_unit WHEN 'MONEY_MINOR_UNITS' THEN p_amount ELSE 1 END;
      v_key := d.key;
      IF NOT EXISTS (SELECT 1 FROM fuzegate.budget_policies p
                      WHERE p.tenant_id = p_tenant AND p.dimension = d.dimension
                        AND p.unit = v_unit AND p.currency = v_currency) THEN
        CONTINUE;
      END IF;
      v_account := p_tenant || '|' || d.dimension || '|' || v_key || '|' || v_unit || '|'
                   || v_currency || '|ALL';
      INSERT INTO fuzegate.budget_accounts (account_id, tenant_id, dimension, dim_key, unit,
          currency, period, limit_amount)
      SELECT v_account, p_tenant, d.dimension, v_key, v_unit, v_currency, 'ALL', p.limit_amount
        FROM fuzegate.budget_policies p
       WHERE p.tenant_id = p_tenant AND p.dimension = d.dimension AND p.unit = v_unit
         AND p.currency = v_currency
      ON CONFLICT DO NOTHING;
      UPDATE fuzegate.budget_accounts SET consumed_amount = consumed_amount + v_amount
       WHERE account_id = v_account;
    END LOOP;
  END LOOP;
END
$$;

-- p_outcome: EFFECT_CONFIRMED (the provider holds an effect for the key) or NO_EFFECT (it holds
-- none, conclusive only once the absence window after the declaration has passed).
CREATE FUNCTION fuzegate.recovery_resolve_hold(
  p_action text, p_outcome text, p_provider_reference text, p_amount_minor bigint,
  p_currency text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
  h fuzegate.recovery_holds%ROWTYPE;
  r fuzegate.reservations%ROWTYPE;
  v_accounting text;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1;
  SELECT * INTO h FROM fuzegate.recovery_holds WHERE action_id = p_action FOR UPDATE;
  IF NOT FOUND THEN
    RETURN 'NO_HOLD';
  END IF;
  IF h.status <> 'OPEN' THEN
    RETURN 'ALREADY_' || h.status;
  END IF;
  IF p_outcome = 'NO_EFFECT' THEN
    IF f.declared_at IS NULL
       OR now() < f.declared_at + make_interval(secs => f.absence_window_seconds) THEN
      RETURN 'ABSENCE_NOT_CONCLUSIVE';
    END IF;
    UPDATE fuzegate.recovery_holds SET status = 'NO_EFFECT', resolution = 'PROVIDER_ABSENT',
           resolved_at = now()
     WHERE action_id = p_action;
    RETURN 'NO_EFFECT';
  END IF;
  IF p_outcome <> 'EFFECT_CONFIRMED' OR p_provider_reference IS NULL OR p_amount_minor IS NULL
     OR p_currency IS NULL THEN
    RETURN 'INVALID';
  END IF;
  SELECT * INTO r FROM fuzegate.reservations WHERE action_id = p_action;
  IF FOUND AND r.state IN ('HELD', 'HELD_UNKNOWN') THEN
    v_accounting := 'RESERVATION_PINNED';
  ELSIF FOUND AND r.state = 'SETTLED' THEN
    v_accounting := 'NONE';
  ELSIF h.task_id IS NOT NULL AND EXISTS (SELECT 1 FROM fuzegate.tasks t WHERE t.task_id = h.task_id) THEN
    PERFORM fuzegate.recovery_charge(h.tenant_id, h.task_id,
                                     COALESCE(h.root_task_id,
                                              (SELECT root_task_id FROM fuzegate.tasks
                                                WHERE task_id = h.task_id)),
                                     p_amount_minor, p_currency);
    v_accounting := 'CHARGED';
  ELSE
    v_accounting := 'TASK_NOT_RESTORED';
  END IF;
  INSERT INTO fuzegate.recovered_effects (epoch, tenant_id, action_id, task_id, root_task_id,
      downstream_key, provider_reference, amount_minor, currency, attribution, accounting)
  VALUES (h.epoch, h.tenant_id, h.action_id, h.task_id, h.root_task_id, h.downstream_key,
          p_provider_reference, p_amount_minor, p_currency, 'HELD_ACTION', v_accounting)
  ON CONFLICT (tenant_id, downstream_key) DO NOTHING;
  UPDATE fuzegate.recovery_holds SET status = 'EFFECT_CONFIRMED', resolution = 'PROVIDER_RECORD',
         provider_reference = p_provider_reference, resolved_at = now()
   WHERE action_id = p_action;
  RETURN 'EFFECT_CONFIRMED';
END
$$;

-- An effect in the provider's own records that nothing in FuzeGate accounts for (from the
-- provider's audit listing, compared by the operator's recovery tool). It blocks the lift.
CREATE FUNCTION fuzegate.recovery_report_unexplained(
  p_tenant text, p_downstream_key text, p_provider_reference text, p_amount_minor bigint,
  p_currency text)
RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1;
  IF EXISTS (SELECT 1 FROM fuzegate.idempotency_records i
              WHERE i.tenant_id = p_tenant AND i.downstream_key = p_downstream_key)
     OR EXISTS (SELECT 1 FROM fuzegate.recovery_holds h
                 WHERE h.tenant_id = p_tenant AND h.downstream_key = p_downstream_key) THEN
    RETURN 'EXPLAINED';
  END IF;
  INSERT INTO fuzegate.recovered_effects (epoch, tenant_id, downstream_key, provider_reference,
      amount_minor, currency, attribution, accounting)
  VALUES (f.epoch, p_tenant, p_downstream_key, p_provider_reference, p_amount_minor, p_currency,
          'UNEXPLAINED', 'NONE')
  ON CONFLICT (tenant_id, downstream_key) DO NOTHING;
  RETURN 'UNEXPLAINED';
END
$$;

------------------------------------------------------------------------------------------------
-- 7. Lifting the fence
------------------------------------------------------------------------------------------------
CREATE FUNCTION fuzegate.lift_recovery_fence(p_epoch bigint, p_actor text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  f fuzegate.recovery_fence%ROWTYPE;
  v_code text;
BEGIN
  SELECT * INTO f FROM fuzegate.recovery_fence WHERE fence_id = 1 FOR UPDATE;
  IF f.state <> 'FENCED' OR f.epoch <> p_epoch THEN
    RETURN 'NOT_FENCED';
  END IF;
  v_code := CASE
    WHEN f.journal_state NOT IN ('CURRENT', 'CONTINUED')
      OR fuzegate.recovery_journal_position(f.witnessed_heads) <> 'CURRENT'
      THEN 'JOURNAL_NOT_CONTINUED'
    WHEN f.authority_reset_at IS NULL THEN 'AUTHORITY_NOT_RESET'
    WHEN EXISTS (SELECT 1 FROM fuzegate.recovery_holds WHERE status = 'OPEN') THEN 'HOLDS_OPEN'
    WHEN EXISTS (SELECT 1 FROM fuzegate.recovered_effects WHERE attribution = 'UNEXPLAINED')
      THEN 'UNEXPLAINED_EFFECTS'
    ELSE 'LIFTED'
  END;
  INSERT INTO fuzegate.recovery_fence_events (epoch, event, actor, reason_code)
  VALUES (p_epoch, CASE v_code WHEN 'LIFTED' THEN 'FENCE_LIFTED' ELSE 'LIFT_REFUSED' END,
          p_actor, v_code);
  IF v_code = 'LIFTED' THEN
    UPDATE fuzegate.recovery_fence SET state = 'OPEN', lifted_at = now(), lifted_by = p_actor
     WHERE fence_id = 1;
  END IF;
  RETURN v_code;
END
$$;

-- What probes and the console may know: no heads, nonce or detail.
CREATE FUNCTION fuzegate.recovery_status()
RETURNS TABLE (epoch bigint, state text, journal_state text, authority_reset boolean,
               open_holds bigint, confirmed_effects bigint, unexplained_effects bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT f.epoch, f.state, f.journal_state, f.authority_reset_at IS NOT NULL,
         (SELECT count(*) FROM fuzegate.recovery_holds WHERE status = 'OPEN'),
         (SELECT count(*) FROM fuzegate.recovered_effects WHERE attribution = 'HELD_ACTION'),
         (SELECT count(*) FROM fuzegate.recovered_effects WHERE attribution = 'UNEXPLAINED')
    FROM fuzegate.recovery_fence f WHERE f.fence_id = 1
$$;

------------------------------------------------------------------------------------------------
-- 8. Operational metrics: aggregates only, closed metric and label sets
------------------------------------------------------------------------------------------------
-- Never a tenant, task, run, principal, key, amount of a single action, prompt or free text:
-- counts, ages and fixed labels. Reason codes are mapped to a fixed set; anything else is OTHER.
CREATE FUNCTION fuzegate.metric_reason(p_reason text) RETURNS text
LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
    WHEN p_reason IN ('TASK_SCOPE_VIOLATION', 'TASK_ENVIRONMENT_MISMATCH', 'TASK_STALE',
                      'TASK_STATE_CHANGED', 'TASK_NOT_ACTIVE', 'TASK_UNAVAILABLE',
                      'TASK_LIMIT_EXCEEDED', 'COMPANY_LIMIT_EXCEEDED', 'RATE_LIMITED',
                      'RESTORE_FENCED', 'KILLED')
      THEN p_reason
    WHEN p_reason LIKE 'GRANT\_%' THEN 'GRANT_REFUSED'
    WHEN p_reason LIKE 'APPROVAL\_%' THEN 'APPROVAL_REFUSED'
    WHEN p_reason LIKE 'POLICY\_%' OR p_reason LIKE 'DECISION\_%' THEN 'POLICY_DENIED'
    WHEN p_reason LIKE 'KILL%' THEN 'KILLED'
    ELSE 'OTHER'
  END
$$;

CREATE FUNCTION fuzegate.operational_metrics()
RETURNS TABLE (metric text, label text, value double precision)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT 'unknown_outcomes', '', count(*)::double precision
    FROM fuzegate.actions WHERE state = 'UNKNOWN'
  UNION ALL
  SELECT 'reconciliation_oldest_age_seconds', '',
         COALESCE(extract(epoch FROM now() - min(updated_at)), 0)::double precision
    FROM fuzegate.actions WHERE state = 'UNKNOWN'
  UNION ALL
  SELECT 'reservation_leaks', '', count(*)::double precision
    FROM fuzegate.reservations r
   WHERE r.state = 'HELD' AND r.expires_at < now()
     AND NOT EXISTS (SELECT 1 FROM fuzegate.recovery_holds h WHERE h.action_id = r.action_id)
  UNION ALL
  SELECT 'recovery_pinned_reservations', '', count(*)::double precision
    FROM fuzegate.recovered_effects WHERE accounting = 'RESERVATION_PINNED'
  UNION ALL
  SELECT 'intent_commit_latency_p95_seconds', '',
         COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY extract(epoch FROM
           i.committed_at - s.occurred_at)), 0)::double precision
    FROM fuzegate.execution_intents i
    JOIN fuzegate.action_state_history s
      ON s.action_id = i.action_id AND s.to_state = 'RESERVED'
   WHERE i.committed_at > now() - interval '1 hour'
  UNION ALL
  SELECT 'policy_activation_age_seconds', '',
         COALESCE(extract(epoch FROM now() - max(activated_at)), -1)::double precision
    FROM fuzegate.policy_activations
  UNION ALL
  SELECT 'approval_requests', w.window_label, (SELECT count(*) FROM fuzegate.approval_requests r
                                               WHERE r.created_at > now() - w.span)::double precision
    FROM (VALUES ('5m', interval '5 minutes'), ('1h', interval '1 hour')) AS w(window_label, span)
  UNION ALL
  SELECT 'denials_24h', fuzegate.metric_reason(s.reason_code), count(*)::double precision
    FROM fuzegate.action_state_history s
   WHERE s.to_state = 'DENIED' AND s.occurred_at > now() - interval '24 hours'
   GROUP BY 2
  UNION ALL
  SELECT 'access_denials_24h', fuzegate.metric_reason(a.reason_code), count(*)::double precision
    FROM fuzegate.access_records a
   WHERE a.outcome = 'DENIED' AND a.occurred_at > now() - interval '24 hours'
   GROUP BY 2
  UNION ALL
  SELECT 'tasks', t.lifecycle_state, count(*)::double precision
    FROM fuzegate.tasks t GROUP BY 2
  UNION ALL
  SELECT 'task_changes_rejected_24h', '', count(*)::double precision
    FROM fuzegate.task_change_requests c
   WHERE c.status IN ('REJECTED', 'WITHDRAWN') AND c.created_at > now() - interval '24 hours'
  UNION ALL
  SELECT 'task_stop_after_effects', '', count(*)::double precision
    FROM fuzegate.execution_intents i
    JOIN fuzegate.task_lifecycle_events e
      ON e.task_id = i.task_id AND e.to_state IN ('PAUSED', 'COMPLETED', 'EXPIRED', 'REVOKED')
     AND e.from_generation = i.lifecycle_generation
   WHERE i.committed_at > e.occurred_at
  UNION ALL
  SELECT 'kill_switches', k.state, count(*)::double precision
    FROM fuzegate.kill_switches k GROUP BY 2
  UNION ALL
  SELECT 'kill_propagation_seconds_max_24h', '',
         COALESCE(max(extract(epoch FROM q.recorded_at - k.recorded_at)), 0)::double precision
    FROM fuzegate.containment_events k
    JOIN fuzegate.containment_events q
      ON q.kill_id = k.kill_id AND q.kind = 'QUIESCENCE_REPORT'
   WHERE k.kind IN ('KILL_ENGAGED', 'RUN_KILLED') AND k.recorded_at > now() - interval '24 hours'
  UNION ALL
  SELECT 'kills_without_quiescence_report', '', count(*)::double precision
    FROM fuzegate.containment_events k
   WHERE k.kind IN ('KILL_ENGAGED', 'RUN_KILLED')
     AND NOT EXISTS (SELECT 1 FROM fuzegate.containment_events q
                      WHERE q.kill_id = k.kill_id AND q.kind = 'QUIESCENCE_REPORT')
  UNION ALL
  SELECT 'evidence_unexported_records', '', count(*)::double precision
    FROM fuzegate.evidence_records r
   WHERE r.seq > COALESCE((SELECT max(c.seq_to) FROM fuzegate.evidence_checkpoints c
                            WHERE c.tenant_id = r.tenant_id AND c.stream_kind = r.stream_kind
                              AND c.stream_id = r.stream_id), 0)
  UNION ALL
  SELECT 'evidence_checkpoint_age_seconds', '',
         COALESCE(extract(epoch FROM now() - max(c.recorded_at)), -1)::double precision
    FROM fuzegate.evidence_checkpoints c
  UNION ALL
  SELECT 'recovery_fence', f.state, f.epoch::double precision
    FROM fuzegate.recovery_fence f WHERE f.fence_id = 1
  UNION ALL
  SELECT 'recovery_open_holds', '', count(*)::double precision
    FROM fuzegate.recovery_holds WHERE status = 'OPEN'
$$;

------------------------------------------------------------------------------------------------
-- 9. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.recovery_fence, fuzegate.recovery_fence_events, fuzegate.recovery_holds,
              fuzegate.recovered_effects, fuzegate.recovery_task_blocks FROM PUBLIC;
REVOKE ALL ON SEQUENCE fuzegate.recovery_fence_events_seq_seq,
                       fuzegate.recovered_effects_effect_id_seq FROM PUBLIC;
REVOKE ALL ON FUNCTION
  fuzegate.recovery_fenced(),
  fuzegate.recovery_hold_blocks_no_effect(text),
  fuzegate.resolve_recovery_hold_on_outcome(),
  fuzegate.recovery_journal_position(jsonb),
  fuzegate.declare_recovery_fence(text, text, jsonb, integer),
  fuzegate.recovery_begin_import(bigint),
  fuzegate.gen_random_bytes_fallback(),
  fuzegate.recovery_import_record(bigint, text, text, text, bigint, text, text, text, bytea),
  fuzegate.recovery_finish_import(bigint, text),
  fuzegate.recovery_import_checkpoint(bigint, bytea, text),
  fuzegate.recovery_move_task(text, text, text, text, text),
  fuzegate.recovery_reset_authority(bigint, text),
  fuzegate.recovery_holds_to_look_up(integer),
  fuzegate.recovery_charge(text, text, text, bigint, text),
  fuzegate.recovery_resolve_hold(text, text, text, bigint, text),
  fuzegate.recovery_report_unexplained(text, text, text, bigint, text),
  fuzegate.lift_recovery_fence(bigint, text),
  fuzegate.recovery_status(),
  fuzegate.operational_metrics()
  FROM PUBLIC;

-- The supervisor (incident plane, its own identity and reserved connections) detects, declares,
-- continues the journal, resets authority, reports unexplained effects and lifts the fence.
GRANT EXECUTE ON FUNCTION
  fuzegate.recovery_journal_position(jsonb),
  fuzegate.declare_recovery_fence(text, text, jsonb, integer),
  fuzegate.recovery_begin_import(bigint),
  fuzegate.recovery_import_record(bigint, text, text, text, bigint, text, text, text, bytea),
  fuzegate.recovery_finish_import(bigint, text),
  fuzegate.recovery_import_checkpoint(bigint, bytea, text),
  fuzegate.recovery_reset_authority(bigint, text),
  fuzegate.recovery_report_unexplained(text, text, text, bigint, text),
  fuzegate.lift_recovery_fence(bigint, text)
  TO fuzegate_supervisor;
-- The broker owns the executor port: it looks holds up at the provider and records the outcome.
GRANT EXECUTE ON FUNCTION
  fuzegate.recovery_holds_to_look_up(integer),
  fuzegate.recovery_resolve_hold(text, text, text, bigint, text)
  TO fuzegate_broker;
GRANT EXECUTE ON FUNCTION fuzegate.recovery_status(), fuzegate.operational_metrics()
  TO fuzegate_broker, fuzegate_executor, fuzegate_supervisor, fuzegate_control;
