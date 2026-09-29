-- FuzeGate V6 (Phase 6): atomic budgets, reservations and the workflow side-effect ledger
-- (ADR-0011). Runs as fuzegate_migrator.
--
-- * Counters are never caller-writable. No runtime role may UPDATE a budget account. Reserved and
--   consumed amounts change only in triggers when reservation lines are inserted or a reservation
--   is settled or released. The triggers run as the owner, lock accounts in account_id order, and
--   refuse any change that would take reserved + consumed above the limit.
-- * A reservation may be released only when its action is in a state that establishes no effect,
--   and settled only when an effect is established. A reservation held for an UNKNOWN outcome ends
--   only on authoritative reconciliation evidence. Nothing is ever released because time passed.
-- * Limits change only together with a separately authorized, recorded change in the same
--   transaction. A change never touches reserved or consumed amounts or effect history.
-- * Pilot: delegated or descendant tasks and child runs are rejected; runtime roles may perform
--   only the action transitions of their own actors.

------------------------------------------------------------------------------------------------
-- 0. Pilot lineage rules and runtime actors
------------------------------------------------------------------------------------------------
CREATE FUNCTION fuzegate.check_task_lineage() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.root_task_id IS DISTINCT FROM NEW.task_id THEN
    RAISE EXCEPTION 'fuzegate: delegated or descendant tasks are not supported in the pilot'
      USING ERRCODE = 'feature_not_supported';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER tasks_pilot_lineage BEFORE INSERT ON fuzegate.tasks
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_task_lineage();

ALTER TABLE fuzegate.runs ADD COLUMN parent_run_id fuzegate.identifier;
ALTER TABLE fuzegate.runs
  ADD CONSTRAINT runs_pilot_no_child_runs CHECK (parent_run_id IS NULL);

-- The actors a runtime login role acts as; NULL for the owning role (operations and tests).
CREATE FUNCTION fuzegate.runtime_actors() RETURNS text[]
LANGUAGE sql STABLE AS $$
  SELECT CASE current_user
    WHEN 'fuzegate_broker' THEN ARRAY['BROKER', 'EXPIRY_TIMER']
    WHEN 'fuzegate_executor' THEN ARRAY['EXECUTOR']
    WHEN 'fuzegate_supervisor' THEN ARRAY['SUPERVISOR']
    ELSE NULL
  END
$$;

CREATE FUNCTION fuzegate.check_action_actor() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  actors text[] := fuzegate.runtime_actors();
BEGIN
  IF NEW.state <> OLD.state AND actors IS NOT NULL
     AND NOT EXISTS (SELECT 1 FROM fuzegate.action_state_transitions t
                     WHERE t.from_state = OLD.state AND t.to_state = NEW.state
                       AND t.actor = ANY (actors)) THEN
    RAISE EXCEPTION 'fuzegate: % may not move an action % -> %', current_user, OLD.state, NEW.state
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER actions_runtime_actor BEFORE UPDATE ON fuzegate.actions
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_action_actor();

CREATE FUNCTION fuzegate.check_history_actor() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  actors text[] := fuzegate.runtime_actors();
BEGIN
  IF actors IS NOT NULL AND NOT (NEW.actor = ANY (actors)) THEN
    RAISE EXCEPTION 'fuzegate: % may not record transitions as %', current_user, NEW.actor
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NEW.seq <> COALESCE((SELECT max(h.seq) FROM fuzegate.action_state_history h
                          WHERE h.action_id = NEW.action_id), 0) + 1 THEN
    RAISE EXCEPTION 'fuzegate: action history is gap-free'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.occurred_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER action_state_history_actor BEFORE INSERT ON fuzegate.action_state_history
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_history_actor();

------------------------------------------------------------------------------------------------
-- 1. Company budget policy, settings and recorded limit changes
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.budget_policies (
  tenant_id    fuzegate.identifier NOT NULL,
  dimension    text NOT NULL CHECK (dimension IN ('TENANT', 'USER', 'RUN', 'TOOL', 'DESTINATION',
                                                  'TASK', 'ROOT_LINEAGE')),
  unit         text NOT NULL CHECK (unit IN ('MONEY_MINOR_UNITS', 'COUNT', 'BYTES', 'RECIPIENTS',
                                             'RECORDS', 'TOKENS', 'IN_FLIGHT', 'EFFECTS',
                                             'IRREVERSIBLE_EFFECTS')),
  currency     text NOT NULL CHECK (currency ~ '^[A-Z]{3}$' OR currency = '-'),
  period       text NOT NULL CHECK (period IN ('CUMULATIVE', 'DAY')),
  limit_amount bigint NOT NULL CHECK (limit_amount BETWEEN 0 AND 9007199254740991),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, dimension, unit, currency),
  CHECK ((unit = 'MONEY_MINOR_UNITS') = (currency <> '-')),
  CHECK (period = 'CUMULATIVE'
         OR (unit <> 'IN_FLIGHT' AND dimension NOT IN ('TASK', 'ROOT_LINEAGE', 'RUN')))
);

CREATE TABLE fuzegate.budget_settings (
  tenant_id                   fuzegate.identifier PRIMARY KEY,
  reservation_ttl_seconds     integer NOT NULL CHECK (reservation_ttl_seconds BETWEEN 10 AND 3600),
  max_consecutive_no_progress integer NOT NULL CHECK (max_consecutive_no_progress BETWEEN 1 AND 100),
  created_at                  timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER budget_settings_append_only BEFORE UPDATE OR DELETE ON fuzegate.budget_settings
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.budget_limit_changes (
  change_id          fuzegate.identifier PRIMARY KEY,
  tenant_id          fuzegate.identifier NOT NULL,
  target             text NOT NULL CHECK (target IN ('POLICY', 'ACCOUNT')),
  dimension          text NOT NULL,
  unit               text NOT NULL,
  currency           text NOT NULL,
  account_id         text,
  old_limit          bigint NOT NULL CHECK (old_limit >= 0),
  new_limit          bigint NOT NULL CHECK (new_limit BETWEEN 0 AND 9007199254740991),
  authorized_by_type text NOT NULL CHECK (authorized_by_type IN ('AUTHORIZED_HUMAN', 'TRUSTED_WORKFLOW')),
  authorized_by_id   fuzegate.identifier NOT NULL,
  approval_ref       fuzegate.identifier NOT NULL,
  reason_code        text NOT NULL CHECK (reason_code ~ '^[A-Z][A-Z0-9_]{1,63}$'),
  recorded_at        timestamptz NOT NULL DEFAULT now(),
  recorded_txid      bigint NOT NULL DEFAULT txid_current(),
  CHECK ((target = 'ACCOUNT') = (account_id IS NOT NULL))
);

CREATE FUNCTION fuzegate.stamp_limit_change() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.recorded_at := now();
  NEW.recorded_txid := txid_current();
  RETURN NEW;
END
$$;
CREATE TRIGGER budget_limit_changes_stamped BEFORE INSERT ON fuzegate.budget_limit_changes
  FOR EACH ROW EXECUTE FUNCTION fuzegate.stamp_limit_change();
CREATE TRIGGER budget_limit_changes_append_only
  BEFORE UPDATE OR DELETE ON fuzegate.budget_limit_changes
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE FUNCTION fuzegate.check_policy_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.tenant_id, NEW.dimension, NEW.unit, NEW.currency, NEW.period, NEW.created_at)
     IS DISTINCT FROM (OLD.tenant_id, OLD.dimension, OLD.unit, OLD.currency, OLD.period, OLD.created_at)
  THEN
    RAISE EXCEPTION 'fuzegate: only a budget policy''s limit may change'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.limit_amount <> OLD.limit_amount AND NOT EXISTS (
       SELECT 1 FROM fuzegate.budget_limit_changes c
       WHERE c.target = 'POLICY' AND c.tenant_id = NEW.tenant_id AND c.dimension = NEW.dimension
         AND c.unit = NEW.unit AND c.currency = NEW.currency
         AND c.old_limit = OLD.limit_amount AND c.new_limit = NEW.limit_amount
         AND c.recorded_txid = txid_current()) THEN
    RAISE EXCEPTION 'fuzegate: a limit changes only with a recorded, authorized change'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER budget_policies_guarded_update BEFORE UPDATE ON fuzegate.budget_policies
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_policy_update();
CREATE TRIGGER budget_policies_no_delete BEFORE DELETE ON fuzegate.budget_policies
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 2. Budget accounts: one row per tenant, dimension key, unit, currency and window
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.budget_accounts (
  account_id      text PRIMARY KEY CHECK (length(account_id) <= 512),
  tenant_id       fuzegate.identifier NOT NULL,
  dimension       text NOT NULL,
  dim_key         fuzegate.identifier NOT NULL,
  unit            text NOT NULL,
  currency        text NOT NULL,
  period          text NOT NULL CHECK (period ~ '^(ALL|D[0-9]{8})$'),
  limit_amount    bigint NOT NULL CHECK (limit_amount BETWEEN 0 AND 9007199254740991),
  reserved_amount bigint NOT NULL DEFAULT 0 CHECK (reserved_amount >= 0),
  consumed_amount bigint NOT NULL DEFAULT 0 CHECK (consumed_amount >= 0),
  created_at      timestamptz NOT NULL DEFAULT now(),
  CHECK (reserved_amount + consumed_amount <= limit_amount),
  CHECK (account_id = tenant_id || '|' || dimension || '|' || dim_key || '|' || unit || '|'
                      || currency || '|' || period),
  UNIQUE (tenant_id, dimension, dim_key, unit, currency, period),
  FOREIGN KEY (tenant_id, dimension, unit, currency)
    REFERENCES fuzegate.budget_policies (tenant_id, dimension, unit, currency)
);

CREATE FUNCTION fuzegate.check_account_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  p fuzegate.budget_policies%ROWTYPE;
BEGIN
  SELECT * INTO p FROM fuzegate.budget_policies
   WHERE tenant_id = NEW.tenant_id AND dimension = NEW.dimension AND unit = NEW.unit
     AND currency = NEW.currency;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'fuzegate: no budget policy for this account'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.limit_amount > p.limit_amount
     OR (p.period = 'CUMULATIVE') <> (NEW.period = 'ALL')
     OR (p.period = 'DAY' AND NEW.period <> 'D' || to_char(now() AT TIME ZONE 'UTC', 'YYYYMMDD'))
  THEN
    RAISE EXCEPTION 'fuzegate: an account starts at most at its policy limit, in the current window'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.reserved_amount := 0;
  NEW.consumed_amount := 0;
  NEW.created_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER budget_accounts_checked_insert BEFORE INSERT ON fuzegate.budget_accounts
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_account_insert();

CREATE FUNCTION fuzegate.check_account_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.account_id, NEW.tenant_id, NEW.dimension, NEW.dim_key, NEW.unit, NEW.currency,
      NEW.period, NEW.created_at)
     IS DISTINCT FROM
     (OLD.account_id, OLD.tenant_id, OLD.dimension, OLD.dim_key, OLD.unit, OLD.currency,
      OLD.period, OLD.created_at) THEN
    RAISE EXCEPTION 'fuzegate: a budget account''s identity is immutable'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.limit_amount <> OLD.limit_amount THEN
    IF (NEW.reserved_amount, NEW.consumed_amount)
       IS DISTINCT FROM (OLD.reserved_amount, OLD.consumed_amount) THEN
      RAISE EXCEPTION 'fuzegate: a limit change never changes reserved or consumed amounts'
        USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (
         SELECT 1 FROM fuzegate.budget_limit_changes c
         WHERE c.target = 'ACCOUNT' AND c.account_id = NEW.account_id
           AND c.old_limit = OLD.limit_amount AND c.new_limit = NEW.limit_amount
           AND c.recorded_txid = txid_current()) THEN
      RAISE EXCEPTION 'fuzegate: a limit changes only with a recorded, authorized change'
        USING ERRCODE = 'insufficient_privilege';
    END IF;
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER budget_accounts_guarded_update BEFORE UPDATE ON fuzegate.budget_accounts
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_account_update();
CREATE TRIGGER budget_accounts_no_delete BEFORE DELETE ON fuzegate.budget_accounts
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

-- Locks the given accounts in one deterministic order (account_id, C collation) and returns them.
-- The broker needs the locks but no UPDATE privilege, so this runs as the owner. Every path that
-- changes counters locks accounts in the same order, so concurrent reservations never deadlock.
CREATE FUNCTION fuzegate.lock_budget_accounts(ids text[]) RETURNS SETOF fuzegate.budget_accounts
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, fuzegate AS $$
  SELECT * FROM fuzegate.budget_accounts
   WHERE account_id = ANY (ids)
   ORDER BY account_id COLLATE "C"
   FOR UPDATE
$$;

------------------------------------------------------------------------------------------------
-- 3. Reservations (V2 table) bound to their action, run and task limits
------------------------------------------------------------------------------------------------
-- The table has had no writer before V6, so the new columns can be NOT NULL.
ALTER TABLE fuzegate.reservations
  ADD COLUMN run_id               fuzegate.identifier NOT NULL,
  ADD COLUMN principal_id         fuzegate.identifier NOT NULL,
  ADD COLUMN workload_id          fuzegate.identifier NOT NULL,
  ADD COLUMN lifecycle_generation bigint NOT NULL,
  ADD COLUMN max_attempts         integer NOT NULL CHECK (max_attempts BETWEEN 1 AND 6),
  ADD COLUMN task_deadline        timestamptz NOT NULL,
  ADD COLUMN created_at           timestamptz NOT NULL DEFAULT now(),
  ADD COLUMN created_txid         bigint NOT NULL DEFAULT txid_current(),
  ADD COLUMN resolved_at          timestamptz;

CREATE FUNCTION fuzegate.check_reservation_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  a fuzegate.actions%ROWTYPE;
BEGIN
  SELECT * INTO a FROM fuzegate.actions WHERE action_id = NEW.action_id;
  IF NOT FOUND OR a.state <> 'RESERVED' THEN
    RAISE EXCEPTION 'fuzegate: a reservation is created only as its action becomes RESERVED'
      USING ERRCODE = 'check_violation';
  END IF;
  IF (a.tenant_id, a.task_id, a.contract_version, a.contract_digest, a.lifecycle_generation)
     IS DISTINCT FROM
     (NEW.tenant_id, NEW.task_id, NEW.contract_version, NEW.contract_digest,
      NEW.lifecycle_generation) THEN
    RAISE EXCEPTION 'fuzegate: a reservation repeats its action''s tenant and task binding'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.root_task_id IS DISTINCT FROM
     (SELECT t.root_task_id FROM fuzegate.tasks t WHERE t.task_id = NEW.task_id) THEN
    RAISE EXCEPTION 'fuzegate: a reservation carries its task''s root lineage'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.state <> 'HELD' OR NEW.resolved_at IS NOT NULL OR NEW.expires_at <= now() THEN
    RAISE EXCEPTION 'fuzegate: reservations start HELD and unexpired'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.created_at := now();
  NEW.created_txid := txid_current();
  RETURN NEW;
END
$$;
CREATE TRIGGER reservations_checked_insert BEFORE INSERT ON fuzegate.reservations
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_reservation_insert();

-- Replaces the V2 rule: the reservation moves only with the outcome its action establishes.
CREATE OR REPLACE FUNCTION fuzegate.check_reservation_update() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  act text;
  reconciled_success boolean;
  reconciled_none boolean;
BEGIN
  IF (NEW.reservation_id, NEW.action_id, NEW.tenant_id, NEW.task_id, NEW.contract_version,
      NEW.contract_digest, NEW.root_task_id, NEW.expires_at, NEW.canonical_body, NEW.run_id,
      NEW.principal_id, NEW.workload_id, NEW.lifecycle_generation, NEW.max_attempts,
      NEW.task_deadline, NEW.created_at, NEW.created_txid)
     IS DISTINCT FROM
     (OLD.reservation_id, OLD.action_id, OLD.tenant_id, OLD.task_id, OLD.contract_version,
      OLD.contract_digest, OLD.root_task_id, OLD.expires_at, OLD.canonical_body, OLD.run_id,
      OLD.principal_id, OLD.workload_id, OLD.lifecycle_generation, OLD.max_attempts,
      OLD.task_deadline, OLD.created_at, OLD.created_txid) THEN
    RAISE EXCEPTION 'fuzegate: only a reservation''s state may change'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT state INTO act FROM fuzegate.actions WHERE action_id = NEW.action_id;
  SELECT bool_or(r.outcome = 'SUCCEEDED'), bool_or(r.outcome = 'FAILED_NO_EFFECT')
    INTO reconciled_success, reconciled_none
    FROM fuzegate.outcome_receipts r
   WHERE r.action_id = NEW.action_id AND r.source = 'RECONCILIATION';
  IF NOT (
       (OLD.state = 'HELD' AND NEW.state = 'HELD_UNKNOWN' AND act IN ('UNKNOWN', 'RECONCILED'))
    OR (OLD.state = 'HELD' AND NEW.state = 'SETTLED' AND act = 'SUCCEEDED')
    OR (OLD.state = 'HELD' AND NEW.state = 'RELEASED'
        AND act IN ('DENIED', 'CANCELLED', 'FAILED_NO_EFFECT'))
    OR (OLD.state = 'HELD_UNKNOWN' AND NEW.state = 'SETTLED' AND act = 'RECONCILED'
        AND COALESCE(reconciled_success, false))
    OR (OLD.state = 'HELD_UNKNOWN' AND NEW.state = 'RELEASED' AND act = 'RECONCILED'
        AND COALESCE(reconciled_none, false) AND NOT COALESCE(reconciled_success, false))) THEN
    RAISE EXCEPTION 'fuzegate: reservation % -> % not allowed while its action is %',
      OLD.state, NEW.state, act
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.resolved_at := CASE WHEN NEW.state IN ('SETTLED', 'RELEASED') THEN now() END;
  RETURN NEW;
END
$$;

------------------------------------------------------------------------------------------------
-- 4. Reservation lines: the only way capacity is reserved
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.reservation_lines (
  reservation_id  fuzegate.identifier NOT NULL REFERENCES fuzegate.reservations (reservation_id),
  account_id      text NOT NULL REFERENCES fuzegate.budget_accounts (account_id),
  dimension       text NOT NULL,
  unit            text NOT NULL,
  semantics       text NOT NULL CHECK (semantics IN ('CONSUMABLE', 'REQUEST', 'GAUGE')),
  amount          bigint NOT NULL CHECK (amount BETWEEN 0 AND 9007199254740991),
  effective_limit bigint NOT NULL CHECK (effective_limit >= 0),
  settled_amount  bigint CHECK (settled_amount >= 0),
  PRIMARY KEY (reservation_id, account_id),
  CHECK (semantics = CASE unit WHEN 'IN_FLIGHT' THEN 'GAUGE' WHEN 'COUNT' THEN 'REQUEST'
                               ELSE 'CONSUMABLE' END),
  CHECK (settled_amount IS NULL OR (semantics = 'CONSUMABLE' AND settled_amount <= amount))
);

CREATE FUNCTION fuzegate.reserve_line() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, fuzegate AS $$
DECLARE
  r fuzegate.reservations%ROWTYPE;
  acct fuzegate.budget_accounts%ROWTYPE;
BEGIN
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = NEW.reservation_id;
  IF r.state <> 'HELD' OR r.created_txid <> txid_current() THEN
    RAISE EXCEPTION 'fuzegate: lines are added only while their reservation is being created'
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT * INTO acct FROM fuzegate.budget_accounts WHERE account_id = NEW.account_id FOR UPDATE;
  IF acct.tenant_id <> r.tenant_id OR acct.dimension <> NEW.dimension OR acct.unit <> NEW.unit
     OR NEW.settled_amount IS NOT NULL THEN
    RAISE EXCEPTION 'fuzegate: a line charges an account of its own tenant, dimension and unit'
      USING ERRCODE = 'check_violation';
  END IF;
  IF acct.reserved_amount + acct.consumed_amount + NEW.amount
     > LEAST(acct.limit_amount, NEW.effective_limit) THEN
    RAISE EXCEPTION 'fuzegate: budget exceeded on %', NEW.account_id
      USING ERRCODE = 'check_violation';
  END IF;
  UPDATE fuzegate.budget_accounts SET reserved_amount = reserved_amount + NEW.amount
   WHERE account_id = NEW.account_id;
  RETURN NEW;
END
$$;
CREATE TRIGGER reservation_lines_reserve BEFORE INSERT ON fuzegate.reservation_lines
  FOR EACH ROW EXECUTE FUNCTION fuzegate.reserve_line();

CREATE FUNCTION fuzegate.check_line_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.reservation_id, NEW.account_id, NEW.dimension, NEW.unit, NEW.semantics, NEW.amount,
      NEW.effective_limit)
     IS DISTINCT FROM
     (OLD.reservation_id, OLD.account_id, OLD.dimension, OLD.unit, OLD.semantics, OLD.amount,
      OLD.effective_limit)
     OR OLD.settled_amount IS NOT NULL
     OR NOT EXISTS (SELECT 1 FROM fuzegate.reservations r
                    WHERE r.reservation_id = NEW.reservation_id
                      AND r.state IN ('HELD', 'HELD_UNKNOWN')) THEN
    RAISE EXCEPTION 'fuzegate: a line records its measured amount once, before settlement'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER reservation_lines_guarded_update BEFORE UPDATE ON fuzegate.reservation_lines
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_line_update();
CREATE TRIGGER reservation_lines_no_delete BEFORE DELETE ON fuzegate.reservation_lines
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 5. Workflow side-effect ledger and run progress
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.side_effect_ledger (
  action_id        fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.actions (action_id),
  reservation_id   fuzegate.identifier NOT NULL UNIQUE
                     REFERENCES fuzegate.reservations (reservation_id),
  tenant_id        fuzegate.identifier NOT NULL,
  root_task_id     fuzegate.identifier NOT NULL,
  task_id          fuzegate.identifier NOT NULL,
  contract_version integer NOT NULL,
  run_id           fuzegate.identifier NOT NULL,
  principal_id     fuzegate.identifier NOT NULL,
  workload_id      fuzegate.identifier NOT NULL,
  operation        text NOT NULL,
  effect_class     text NOT NULL CHECK (effect_class IN ('MONEY_MOVEMENT', 'DATA_EGRESS', 'EXTERNAL_WRITE')),
  capabilities     text[] NOT NULL,
  destination_id   fuzegate.identifier,
  recipient_digest fuzegate.digest,
  amount_minor     bigint CHECK (amount_minor BETWEEN 0 AND 9007199254740991),
  currency         text CHECK (currency ~ '^[A-Z]{3}$'),
  records          bigint NOT NULL CHECK (records >= 0),
  irreversible     boolean NOT NULL,
  -- Scheduling is unsupported in the pilot; the column keeps the ledger's shape for Phase 20+.
  scheduled        boolean NOT NULL DEFAULT false CHECK (NOT scheduled),
  status           text NOT NULL CHECK (status IN ('RESERVED', 'UNKNOWN', 'CONFIRMED', 'NONE')),
  recorded_at      timestamptz NOT NULL DEFAULT now(),
  resolved_at      timestamptz,
  CHECK ((amount_minor IS NULL) = (currency IS NULL))
);

CREATE FUNCTION fuzegate.check_ledger_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  r fuzegate.reservations%ROWTYPE;
BEGIN
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = NEW.reservation_id;
  IF NOT FOUND OR r.created_txid <> txid_current() OR r.action_id <> NEW.action_id
     OR (r.tenant_id, r.root_task_id, r.task_id, r.contract_version, r.run_id, r.principal_id,
         r.workload_id)
        IS DISTINCT FROM
        (NEW.tenant_id, NEW.root_task_id, NEW.task_id, NEW.contract_version, NEW.run_id,
         NEW.principal_id, NEW.workload_id)
     OR NEW.operation IS DISTINCT FROM
        (SELECT a.operation FROM fuzegate.actions a WHERE a.action_id = NEW.action_id) THEN
    RAISE EXCEPTION 'fuzegate: a ledger entry is written with, and repeats, its reservation'
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.status := 'RESERVED';
  NEW.recorded_at := now();
  NEW.resolved_at := NULL;
  RETURN NEW;
END
$$;
CREATE TRIGGER side_effect_ledger_checked_insert BEFORE INSERT ON fuzegate.side_effect_ledger
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_ledger_insert();

CREATE FUNCTION fuzegate.check_ledger_update() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  IF (NEW.action_id, NEW.reservation_id, NEW.tenant_id, NEW.root_task_id, NEW.task_id,
      NEW.contract_version, NEW.run_id, NEW.principal_id, NEW.workload_id, NEW.operation,
      NEW.effect_class, NEW.capabilities, NEW.destination_id, NEW.recipient_digest,
      NEW.amount_minor, NEW.currency, NEW.records, NEW.irreversible, NEW.scheduled,
      NEW.recorded_at)
     IS DISTINCT FROM
     (OLD.action_id, OLD.reservation_id, OLD.tenant_id, OLD.root_task_id, OLD.task_id,
      OLD.contract_version, OLD.run_id, OLD.principal_id, OLD.workload_id, OLD.operation,
      OLD.effect_class, OLD.capabilities, OLD.destination_id, OLD.recipient_digest,
      OLD.amount_minor, OLD.currency, OLD.records, OLD.irreversible, OLD.scheduled,
      OLD.recorded_at)
     OR NOT ((OLD.status = 'RESERVED' AND NEW.status IN ('UNKNOWN', 'CONFIRMED', 'NONE'))
             OR (OLD.status = 'UNKNOWN' AND NEW.status IN ('CONFIRMED', 'NONE'))) THEN
    RAISE EXCEPTION 'fuzegate: ledger entries only move toward a known outcome'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER side_effect_ledger_guarded_update BEFORE UPDATE ON fuzegate.side_effect_ledger
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_ledger_update();
CREATE TRIGGER side_effect_ledger_no_delete BEFORE DELETE ON fuzegate.side_effect_ledger
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.run_progress (
  run_id                  fuzegate.identifier PRIMARY KEY,
  tenant_id               fuzegate.identifier NOT NULL,
  consecutive_no_progress integer NOT NULL DEFAULT 0 CHECK (consecutive_no_progress >= 0),
  updated_at              timestamptz NOT NULL DEFAULT now()
);

CREATE FUNCTION fuzegate.check_run_progress_insert() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  NEW.consecutive_no_progress := 0;
  NEW.updated_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER run_progress_starts_at_zero BEFORE INSERT ON fuzegate.run_progress
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_run_progress_insert();
CREATE TRIGGER run_progress_no_delete BEFORE DELETE ON fuzegate.run_progress
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 6. Applying a reservation outcome (the only place counters move after reservation)
------------------------------------------------------------------------------------------------
CREATE FUNCTION fuzegate.apply_reservation_outcome() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, fuzegate AS $$
DECLARE
  l fuzegate.reservation_lines%ROWTYPE;
BEGIN
  IF NEW.state = OLD.state THEN
    RETURN NULL;
  END IF;
  IF NEW.state IN ('SETTLED', 'RELEASED') THEN
    FOR l IN SELECT * FROM fuzegate.reservation_lines
              WHERE reservation_id = NEW.reservation_id
              ORDER BY account_id COLLATE "C" LOOP
      UPDATE fuzegate.budget_accounts
         SET reserved_amount = reserved_amount - l.amount,
             consumed_amount = consumed_amount + CASE
               WHEN l.semantics = 'GAUGE' THEN 0
               WHEN l.semantics = 'REQUEST' THEN l.amount
               WHEN NEW.state = 'SETTLED' THEN COALESCE(l.settled_amount, l.amount)
               ELSE 0 END
       WHERE account_id = l.account_id;
    END LOOP;
    UPDATE fuzegate.side_effect_ledger
       SET status = CASE NEW.state WHEN 'SETTLED' THEN 'CONFIRMED' ELSE 'NONE' END,
           resolved_at = now()
     WHERE reservation_id = NEW.reservation_id;
    UPDATE fuzegate.run_progress
       SET consecutive_no_progress =
             CASE NEW.state WHEN 'SETTLED' THEN 0 ELSE consecutive_no_progress + 1 END,
           updated_at = now()
     WHERE run_id = NEW.run_id;
  ELSIF NEW.state = 'HELD_UNKNOWN' THEN
    UPDATE fuzegate.side_effect_ledger SET status = 'UNKNOWN'
     WHERE reservation_id = NEW.reservation_id;
  END IF;
  RETURN NULL;
END
$$;
CREATE TRIGGER reservations_apply_outcome AFTER UPDATE ON fuzegate.reservations
  FOR EACH ROW EXECUTE FUNCTION fuzegate.apply_reservation_outcome();

------------------------------------------------------------------------------------------------
-- 7. Execution intents need a held reservation within the task's retry and time limits
------------------------------------------------------------------------------------------------
CREATE FUNCTION fuzegate.check_intent_reservation() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  r fuzegate.reservations%ROWTYPE;
BEGIN
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = NEW.reservation_id;
  IF NOT FOUND OR r.action_id <> NEW.action_id OR r.state <> 'HELD' THEN
    RAISE EXCEPTION 'fuzegate: an execution intent needs its action''s held reservation'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.attempt_number > r.max_attempts THEN
    RAISE EXCEPTION 'fuzegate: attempt % exceeds the task retry limit', NEW.attempt_number
      USING ERRCODE = 'check_violation';
  END IF;
  IF now() >= r.task_deadline THEN
    RAISE EXCEPTION 'fuzegate: the task wall-time limit has passed'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
CREATE TRIGGER execution_intents_reserved BEFORE INSERT ON fuzegate.execution_intents
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_intent_reservation();

------------------------------------------------------------------------------------------------
-- 8. Operator-readable state (views; no counter is writable through them)
------------------------------------------------------------------------------------------------
CREATE VIEW fuzegate.budget_account_status AS
  SELECT account_id, tenant_id, dimension, dim_key, unit, currency, period, limit_amount,
         reserved_amount, consumed_amount,
         limit_amount - reserved_amount - consumed_amount AS available_amount
    FROM fuzegate.budget_accounts;

CREATE VIEW fuzegate.reservation_status AS
  SELECT r.reservation_id, r.action_id, r.tenant_id, r.task_id, r.root_task_id, r.run_id,
         r.state AS reservation_state, a.state AS action_state, r.created_at, r.expires_at,
         r.resolved_at, l.operation, l.effect_class, l.amount_minor, l.currency,
         l.destination_id, l.status AS effect_status,
         (r.state = 'HELD_UNKNOWN' OR a.state IN ('UNKNOWN', 'DISPATCHING', 'CANCEL_REQUESTED'))
           AS outcome_uncertain,
         (r.state IN ('HELD', 'HELD_UNKNOWN') AND r.expires_at <= now()) AS past_ttl
    FROM fuzegate.reservations r
    JOIN fuzegate.actions a ON a.action_id = r.action_id
    LEFT JOIN fuzegate.side_effect_ledger l ON l.action_id = r.action_id;

CREATE VIEW fuzegate.unknown_outcomes AS
  SELECT * FROM fuzegate.reservation_status WHERE outcome_uncertain;

CREATE VIEW fuzegate.task_effect_totals AS
  SELECT tenant_id, root_task_id, task_id, currency,
         count(*) FILTER (WHERE status = 'CONFIRMED') AS confirmed_effects,
         count(*) FILTER (WHERE status IN ('RESERVED', 'UNKNOWN')) AS outstanding_effects,
         count(*) FILTER (WHERE status = 'UNKNOWN') AS unknown_effects,
         COALESCE(sum(amount_minor) FILTER (WHERE status = 'CONFIRMED'), 0) AS confirmed_amount_minor,
         COALESCE(sum(amount_minor) FILTER (WHERE status IN ('RESERVED', 'UNKNOWN')), 0)
           AS outstanding_amount_minor,
         count(DISTINCT recipient_digest) FILTER (WHERE status <> 'NONE') AS recipients,
         count(DISTINCT destination_id) FILTER (WHERE status <> 'NONE') AS destinations,
         count(*) FILTER (WHERE irreversible AND status <> 'NONE') AS irreversible_effects
    FROM fuzegate.side_effect_ledger
   GROUP BY tenant_id, root_task_id, task_id, currency;

------------------------------------------------------------------------------------------------
-- 9. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON ALL TABLES IN SCHEMA fuzegate FROM PUBLIC;
REVOKE ALL ON FUNCTION fuzegate.reserve_line(), fuzegate.apply_reservation_outcome() FROM PUBLIC;
REVOKE ALL ON FUNCTION fuzegate.lock_budget_accounts(text[]) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fuzegate.lock_budget_accounts(text[]) TO fuzegate_broker;

GRANT SELECT ON fuzegate.budget_policies, fuzegate.budget_settings, fuzegate.budget_accounts,
                fuzegate.budget_limit_changes, fuzegate.reservations, fuzegate.reservation_lines,
                fuzegate.side_effect_ledger, fuzegate.run_progress, fuzegate.action_state_history,
                fuzegate.task_lifecycle_events, fuzegate.outcome_receipts,
                fuzegate.action_state_transitions
  TO fuzegate_broker;
GRANT INSERT ON fuzegate.budget_accounts, fuzegate.reservations, fuzegate.reservation_lines,
                fuzegate.side_effect_ledger, fuzegate.run_progress, fuzegate.action_state_history
  TO fuzegate_broker;
GRANT UPDATE (state, state_version, updated_at) ON fuzegate.actions TO fuzegate_broker;
GRANT UPDATE (state) ON fuzegate.reservations TO fuzegate_broker;
GRANT UPDATE (settled_amount) ON fuzegate.reservation_lines TO fuzegate_broker;

-- Operators (and the supervisor's containment path) read state through views only.
GRANT SELECT ON fuzegate.budget_account_status, fuzegate.reservation_status,
                fuzegate.unknown_outcomes, fuzegate.task_effect_totals
  TO fuzegate_broker, fuzegate_supervisor;
