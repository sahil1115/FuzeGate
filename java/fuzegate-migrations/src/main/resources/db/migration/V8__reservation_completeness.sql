-- FuzeGate V8 (Checkpoint B1): an effect's reservation is complete, keyed to its own accounts and
-- recorded in the side-effect ledger (ADR-0011 section 4.2). Runs as fuzegate_migrator.
--
-- Defect in V7, found by Checkpoint B1 on real PostgreSQL: reserve_line checked a TASK or
-- ROOT_LINEAGE recipient line against the side-effect ledger only when an entry was FOUND. A
-- broker-role transaction could therefore commit a refund's reservation with zero recipient lines
-- and no ledger entry. It settled at zero, so the recipient it paid was counted nowhere, and a
-- further distinct recipient fitted under the task ceiling (three recipients against a ceiling of
-- two). The same shape also let an effect escape the ledger's history. Related holes of the same
-- kind: an entry naming no recipient for a money movement, a reservation of an effect without its
-- recipient or money lines, and a TASK line charged to another task's account.
--
-- Rules (the ledger already follows them; the database now enforces them independently):
-- * Every operation except the read-only support.read is an effect, so a new operation is treated
--   as an effect until declared otherwise (fail closed).
-- * An effect's side-effect ledger entry is written before any of its reservation lines, and a
--   reservation of an effect commits only with that entry (deferred constraint trigger).
-- * A MONEY_MOVEMENT or DATA_EGRESS entry names its recipient.
-- * At commit, an effect's reservation has a RECIPIENTS line on its TASK and ROOT_LINEAGE accounts,
--   and, when the entry records an amount, a money line on each covering that amount in its
--   currency. (Whether a recipient line may be 0 is still decided per line, V7.)
-- * TENANT, USER, RUN, TASK and ROOT_LINEAGE lines charge the accounts keyed by the reservation's
--   own tenant, initiating principal, run, task and root task.

CREATE FUNCTION fuzegate.effect_free_operation(p_operation text) RETURNS boolean
LANGUAGE sql IMMUTABLE AS $$
  SELECT p_operation = 'support.read'
$$;

CREATE OR REPLACE FUNCTION fuzegate.reserve_line() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, fuzegate AS $$
DECLARE
  r fuzegate.reservations%ROWTYPE;
  acct fuzegate.budget_accounts%ROWTYPE;
  e fuzegate.side_effect_ledger%ROWTYPE;
  op text;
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
  IF acct.dim_key IS DISTINCT FROM (CASE NEW.dimension
       WHEN 'TENANT' THEN r.tenant_id
       WHEN 'USER' THEN r.principal_id
       WHEN 'RUN' THEN r.run_id
       WHEN 'TASK' THEN r.task_id
       WHEN 'ROOT_LINEAGE' THEN r.root_task_id
       ELSE acct.dim_key END) THEN
    RAISE EXCEPTION 'fuzegate: a line charges its reservation''s own % account', NEW.dimension
      USING ERRCODE = 'check_violation';
  END IF;
  SELECT operation INTO op FROM fuzegate.actions WHERE action_id = r.action_id;
  SELECT * INTO e FROM fuzegate.side_effect_ledger WHERE reservation_id = NEW.reservation_id;
  IF NOT FOUND AND NOT fuzegate.effect_free_operation(op) THEN
    RAISE EXCEPTION 'fuzegate: an effect''s ledger entry is written before its reservation lines'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.unit = 'RECIPIENTS' AND NEW.dimension IN ('TASK', 'ROOT_LINEAGE')
     AND e.recipient_digest IS NOT NULL AND NEW.amount < 1
     AND NOT fuzegate.recipient_confirmed_elsewhere(
           r.tenant_id, NEW.dimension, acct.dim_key, e.recipient_digest, r.action_id) THEN
    RAISE EXCEPTION 'fuzegate: an unconfirmed recipient must be counted on %', NEW.account_id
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

CREATE OR REPLACE FUNCTION fuzegate.check_ledger_insert() RETURNS trigger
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
  IF EXISTS (SELECT 1 FROM fuzegate.reservation_lines l
              WHERE l.reservation_id = NEW.reservation_id) THEN
    RAISE EXCEPTION 'fuzegate: the ledger entry is written before its reservation lines'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.effect_class IN ('MONEY_MOVEMENT', 'DATA_EGRESS') AND NEW.recipient_digest IS NULL THEN
    RAISE EXCEPTION 'fuzegate: a % effect names its recipient', NEW.effect_class
      USING ERRCODE = 'check_violation';
  END IF;
  NEW.status := 'RESERVED';
  NEW.recorded_at := now();
  NEW.resolved_at := NULL;
  RETURN NEW;
END
$$;

-- Runs at commit (or at the end of the statement if a session makes it IMMEDIATE, which fails
-- closed because the entry and lines cannot exist yet).
CREATE FUNCTION fuzegate.check_reservation_complete() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  op text;
  e fuzegate.side_effect_ledger%ROWTYPE;
  lineage text;
BEGIN
  SELECT operation INTO op FROM fuzegate.actions WHERE action_id = NEW.action_id;
  IF fuzegate.effect_free_operation(op) THEN
    RETURN NULL;
  END IF;
  SELECT * INTO e FROM fuzegate.side_effect_ledger WHERE reservation_id = NEW.reservation_id;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'fuzegate: an effect''s reservation commits only with its ledger entry'
      USING ERRCODE = 'check_violation';
  END IF;
  FOREACH lineage IN ARRAY ARRAY['TASK', 'ROOT_LINEAGE'] LOOP
    IF NOT EXISTS (SELECT 1 FROM fuzegate.reservation_lines l
                    WHERE l.reservation_id = NEW.reservation_id AND l.dimension = lineage
                      AND l.unit = 'RECIPIENTS') THEN
      RAISE EXCEPTION 'fuzegate: an effect''s reservation counts its recipients on %', lineage
        USING ERRCODE = 'check_violation';
    END IF;
    IF e.amount_minor IS NOT NULL AND NOT EXISTS (
         SELECT 1 FROM fuzegate.reservation_lines l
           JOIN fuzegate.budget_accounts a ON a.account_id = l.account_id
          WHERE l.reservation_id = NEW.reservation_id AND l.dimension = lineage
            AND l.unit = 'MONEY_MINOR_UNITS' AND a.currency = e.currency
            AND l.amount >= e.amount_minor) THEN
      RAISE EXCEPTION 'fuzegate: an effect''s reservation covers its amount on %', lineage
        USING ERRCODE = 'check_violation';
    END IF;
  END LOOP;
  RETURN NULL;
END
$$;
CREATE CONSTRAINT TRIGGER reservations_complete AFTER INSERT ON fuzegate.reservations
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_reservation_complete();

REVOKE ALL ON FUNCTION fuzegate.effect_free_operation(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fuzegate.effect_free_operation(text) TO fuzegate_broker;
REVOKE ALL ON FUNCTION fuzegate.check_reservation_complete() FROM PUBLIC;
