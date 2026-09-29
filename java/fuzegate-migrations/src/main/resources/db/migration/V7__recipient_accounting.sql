-- FuzeGate V7 (Phase 6 repair): distinct-recipient accounting that no sequence can undercount
-- (ADR-0011 section 4). Runs as fuzegate_migrator.
--
-- Defect in V6 + ledger: a reservation to a recipient that another PENDING (reserved or UNKNOWN)
-- effect already named reserved 0 recipient capacity. When that other hold was released, the
-- recipient was no longer counted, although the second effect could still happen. Afterwards a
-- new recipient fitted, so actual distinct recipients could exceed the task ceiling.
--
-- Rule (enforced here and in the ledger):
-- * A recipient line of a TASK or ROOT_LINEAGE account may charge 0 only when an effect to the
--   same recipient is already CONFIRMED in that lineage (a confirmation is final). Otherwise it
--   charges 1, even if other pending effects name the same recipient: pending duplicates are
--   counted more than once (conservative) while they are pending.
-- * At settlement a recipient line may consume less than it reserved only when another effect to
--   the same recipient is CONFIRMED in that lineage at that moment; the ledger takes the
--   reservation's account locks first, so concurrent settlements see each other.
-- * The ledger entry (which names the recipient) is written before the reservation's lines.

CREATE OR REPLACE FUNCTION fuzegate.recipient_confirmed_elsewhere(
    p_tenant text, p_dimension text, p_key text, p_recipient text, p_action text)
RETURNS boolean
LANGUAGE sql STABLE AS $$
  SELECT EXISTS (
    SELECT 1 FROM fuzegate.side_effect_ledger l
     WHERE l.tenant_id = p_tenant
       AND l.recipient_digest = p_recipient
       AND l.status = 'CONFIRMED'
       AND l.action_id <> p_action
       AND CASE p_dimension WHEN 'TASK' THEN l.task_id = p_key
                            WHEN 'ROOT_LINEAGE' THEN l.root_task_id = p_key
                            ELSE false END)
$$;

CREATE OR REPLACE FUNCTION fuzegate.reserve_line() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, fuzegate AS $$
DECLARE
  r fuzegate.reservations%ROWTYPE;
  acct fuzegate.budget_accounts%ROWTYPE;
  e fuzegate.side_effect_ledger%ROWTYPE;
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
  IF NEW.unit = 'RECIPIENTS' AND NEW.dimension IN ('TASK', 'ROOT_LINEAGE') THEN
    SELECT * INTO e FROM fuzegate.side_effect_ledger WHERE reservation_id = NEW.reservation_id;
    IF FOUND AND e.recipient_digest IS NOT NULL AND NEW.amount < 1
       AND NOT fuzegate.recipient_confirmed_elsewhere(
             r.tenant_id, NEW.dimension, acct.dim_key, e.recipient_digest, r.action_id) THEN
      RAISE EXCEPTION 'fuzegate: an unconfirmed recipient must be counted on %', NEW.account_id
        USING ERRCODE = 'check_violation';
    END IF;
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
  NEW.status := 'RESERVED';
  NEW.recorded_at := now();
  NEW.resolved_at := NULL;
  RETURN NEW;
END
$$;

CREATE OR REPLACE FUNCTION fuzegate.check_line_update() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  r fuzegate.reservations%ROWTYPE;
  e fuzegate.side_effect_ledger%ROWTYPE;
  line_key text;
BEGIN
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = NEW.reservation_id;
  IF (NEW.reservation_id, NEW.account_id, NEW.dimension, NEW.unit, NEW.semantics, NEW.amount,
      NEW.effective_limit)
     IS DISTINCT FROM
     (OLD.reservation_id, OLD.account_id, OLD.dimension, OLD.unit, OLD.semantics, OLD.amount,
      OLD.effective_limit)
     OR OLD.settled_amount IS NOT NULL
     OR r.state NOT IN ('HELD', 'HELD_UNKNOWN') THEN
    RAISE EXCEPTION 'fuzegate: a line records its measured amount once, before settlement'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.unit = 'RECIPIENTS' AND NEW.settled_amount IS NOT NULL
     AND NEW.settled_amount < NEW.amount THEN
    SELECT * INTO e FROM fuzegate.side_effect_ledger WHERE reservation_id = NEW.reservation_id;
    SELECT a.dim_key INTO line_key FROM fuzegate.budget_accounts a
     WHERE a.account_id = NEW.account_id;
    IF NOT FOUND OR e.recipient_digest IS NULL
       OR NOT fuzegate.recipient_confirmed_elsewhere(
             r.tenant_id, NEW.dimension, line_key, e.recipient_digest, r.action_id) THEN
      RAISE EXCEPTION 'fuzegate: a recipient is consumed unless it is already confirmed'
        USING ERRCODE = 'check_violation';
    END IF;
  END IF;
  RETURN NEW;
END
$$;

REVOKE ALL ON FUNCTION fuzegate.recipient_confirmed_elsewhere(text, text, text, text, text)
  FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fuzegate.recipient_confirmed_elsewhere(text, text, text, text, text)
  TO fuzegate_broker;
