-- FuzeGate V26 (LUW-P2): containment of unresolved same-target refunds (approved 2026-10-09 for the
-- provisional ENV-LOCAL slice; design docs/test-reports/luw-p2-refund-containment-design.md §3, §7, §23;
-- ADR-0010/0011/0012/0014/0015/0019 notes). Runs as fuzegate_migrator.
--
-- Rule. For one tenant and one destination, at most ONE active claim exists per order and per payment.
-- A refund reservation owns two claims (ORDER, PAYMENT) from the transaction that creates it until the
-- reservation is SETTLED or RELEASED, so the claims persist through HELD and HELD_UNKNOWN (including an
-- action already RECONCILED whose hold is not yet settled). A second refund naming the same order or
-- the same payment cannot reserve: its claim insert conflicts, the reservation transaction rolls back,
-- and the broker denies the action before anything is held, charged, committed or sent.
--
-- Mutual exclusion is the partial unique index, not a prior SELECT. Claims are written ONLY by the
-- SECURITY DEFINER function below, in the reservation's own transaction; no runtime role has any
-- privilege on the table. A deferred constraint on reservations (as V8 does for the effect-ledger entry)
-- makes the omission of a refund's claims impossible to commit, and the release trigger frees the claims
-- in the same transaction that resolves the reservation. Claims are not an approval, a policy fact or a
-- semantic deduplication, and they do not claim exactly-once effects.
--
-- Upgrade (local, development-only): the old writers (broker, settlement and reconciliation workers) must
-- be stopped first. This migration locks the reservations table, then REFUSES to apply while any refund
-- reservation is HELD or HELD_UNKNOWN. It never clears UNKNOWN, releases a hold or deletes evidence, and
-- there is no back-fill. A concurrent rolling upgrade is not supported.

-- Bounded: if a writer still holds the table, the migration fails instead of waiting indefinitely.
SET LOCAL lock_timeout = '10s';
LOCK TABLE fuzegate.reservations IN SHARE ROW EXCLUSIVE MODE;

CREATE FUNCTION fuzegate.assert_no_unresolved_refund_reservations() RETURNS void
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_held bigint;
  v_unknown bigint;
BEGIN
  SELECT count(*) FILTER (WHERE r.state = 'HELD'),
         count(*) FILTER (WHERE r.state = 'HELD_UNKNOWN')
    INTO v_held, v_unknown
    FROM fuzegate.reservations r
    JOIN fuzegate.actions a ON a.action_id = r.action_id
   WHERE a.operation = 'refund.create' AND r.state IN ('HELD', 'HELD_UNKNOWN');
  IF v_held + v_unknown > 0 THEN
    RAISE EXCEPTION 'fuzegate: V26 refuses to apply while % refund reservation(s) are HELD and % are HELD_UNKNOWN; stop the old writers and let them resolve; nothing was changed',
      v_held, v_unknown USING ERRCODE = 'object_not_in_prerequisite_state';
  END IF;
END
$$;
REVOKE ALL ON FUNCTION fuzegate.assert_no_unresolved_refund_reservations() FROM PUBLIC;

SELECT fuzegate.assert_no_unresolved_refund_reservations();

CREATE TABLE fuzegate.refund_target_claims (
  reservation_id fuzegate.identifier NOT NULL REFERENCES fuzegate.reservations (reservation_id),
  key_kind       text NOT NULL CHECK (key_kind IN ('ORDER', 'PAYMENT')),
  action_id      fuzegate.identifier NOT NULL REFERENCES fuzegate.actions (action_id),
  tenant_id      fuzegate.identifier NOT NULL,
  destination_id fuzegate.identifier NOT NULL,
  key_value      fuzegate.identifier NOT NULL,
  claimed_at     timestamptz NOT NULL DEFAULT now(),
  released_at    timestamptz,
  release_reason text CHECK (release_reason IN ('SETTLED', 'RELEASED')),
  PRIMARY KEY (reservation_id, key_kind),
  CHECK ((released_at IS NULL) = (release_reason IS NULL))
);

-- The mutual exclusion: one active claim per tenant, destination, kind and value.
CREATE UNIQUE INDEX refund_target_claims_active
  ON fuzegate.refund_target_claims (tenant_id, destination_id, key_kind, key_value)
  WHERE released_at IS NULL;

-- Claims never change except for their single release, and are never deleted.
CREATE FUNCTION fuzegate.check_refund_claim_update() RETURNS trigger
LANGUAGE plpgsql SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF (NEW.reservation_id, NEW.key_kind, NEW.action_id, NEW.tenant_id, NEW.destination_id,
      NEW.key_value, NEW.claimed_at)
     IS DISTINCT FROM
     (OLD.reservation_id, OLD.key_kind, OLD.action_id, OLD.tenant_id, OLD.destination_id,
      OLD.key_value, OLD.claimed_at)
     OR OLD.released_at IS NOT NULL OR NEW.released_at IS NULL THEN
    RAISE EXCEPTION 'fuzegate: a refund claim changes only by its one release'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION fuzegate.check_refund_claim_update() FROM PUBLIC;
CREATE TRIGGER refund_target_claims_guarded_update BEFORE UPDATE ON fuzegate.refund_target_claims
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_refund_claim_update();
CREATE TRIGGER refund_target_claims_no_delete BEFORE DELETE ON fuzegate.refund_target_claims
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();
CREATE TRIGGER refund_target_claims_no_truncate BEFORE TRUNCATE ON fuzegate.refund_target_claims
  EXECUTE FUNCTION fuzegate.forbid_mutation();

-- The ONLY writer. Returns CLAIMED, BLOCKED (another active claim holds a key) or INVALID (empty
-- identifiers, a reservation that is not this transaction's own HELD refund reservation, or claims that
-- already exist). A claim lock wait that outlasts two seconds raises SQLSTATE 55P03 (the broker retries
-- it within its bounded attempts); the transaction-local lock_timeout is restored on success, and a
-- failed transaction is rolled back whole by the caller. ORDER is always inserted before PAYMENT.
CREATE FUNCTION fuzegate.claim_refund_targets(
  p_reservation text, p_action text, p_tenant text, p_destination text,
  p_order text, p_payment text) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  r fuzegate.reservations%ROWTYPE;
  v_op text;
  v_previous text;
  v_rows integer;
BEGIN
  IF coalesce(p_reservation, '') = '' OR coalesce(p_action, '') = '' OR coalesce(p_tenant, '') = ''
     OR coalesce(p_destination, '') = '' OR coalesce(p_order, '') = ''
     OR coalesce(p_payment, '') = '' THEN
    RETURN 'INVALID';
  END IF;
  SELECT * INTO r FROM fuzegate.reservations WHERE reservation_id = p_reservation;
  SELECT operation INTO v_op FROM fuzegate.actions WHERE action_id = p_action;
  IF NOT FOUND OR r.reservation_id IS NULL OR r.created_txid <> txid_current()
     OR r.state <> 'HELD' OR r.action_id <> p_action OR r.tenant_id <> p_tenant
     OR v_op <> 'refund.create' THEN
    RETURN 'INVALID';
  END IF;
  IF EXISTS (SELECT 1 FROM fuzegate.refund_target_claims c
              WHERE c.reservation_id = p_reservation) THEN
    RETURN 'INVALID';
  END IF;
  v_previous := current_setting('lock_timeout');
  PERFORM set_config('lock_timeout', '2s', true);
  BEGIN
    INSERT INTO fuzegate.refund_target_claims
           (reservation_id, key_kind, action_id, tenant_id, destination_id, key_value)
    VALUES (p_reservation, 'ORDER', p_action, p_tenant, p_destination, p_order)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN
      PERFORM set_config('lock_timeout', v_previous, true);
      RETURN 'BLOCKED';
    END IF;
    INSERT INTO fuzegate.refund_target_claims
           (reservation_id, key_kind, action_id, tenant_id, destination_id, key_value)
    VALUES (p_reservation, 'PAYMENT', p_action, p_tenant, p_destination, p_payment)
    ON CONFLICT DO NOTHING;
    GET DIAGNOSTICS v_rows = ROW_COUNT;
    IF v_rows = 0 THEN
      PERFORM set_config('lock_timeout', v_previous, true);
      RETURN 'BLOCKED';
    END IF;
  EXCEPTION WHEN lock_not_available THEN
    RAISE EXCEPTION 'fuzegate: refund claim lock wait expired' USING ERRCODE = 'lock_not_available';
  END;
  PERFORM set_config('lock_timeout', v_previous, true);
  RETURN 'CLAIMED';
END
$$;
REVOKE ALL ON FUNCTION fuzegate.claim_refund_targets(text, text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fuzegate.claim_refund_targets(text, text, text, text, text, text)
  TO fuzegate_broker;

-- Release: the claims end in the same transaction that resolves the reservation, whichever code
-- resolved it (settlement, release, expiry, the stale-authority sweeper). HELD_UNKNOWN keeps them.
CREATE FUNCTION fuzegate.release_refund_target_claims() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  UPDATE fuzegate.refund_target_claims
     SET released_at = now(), release_reason = NEW.state
   WHERE reservation_id = NEW.reservation_id AND released_at IS NULL;
  RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fuzegate.release_refund_target_claims() FROM PUBLIC;
CREATE TRIGGER reservations_release_refund_claims AFTER UPDATE OF state ON fuzegate.reservations
  FOR EACH ROW
  WHEN (OLD.state IN ('HELD', 'HELD_UNKNOWN') AND NEW.state IN ('SETTLED', 'RELEASED'))
  EXECUTE FUNCTION fuzegate.release_refund_target_claims();

-- Completeness, enforced independently of the broker's code (as V8 does for the ledger entry): a
-- refund reservation commits only with exactly its two claims, in its own tenant and in the same
-- destination as its side-effect ledger entry. Existing reservations are untouched (INSERT only).
CREATE FUNCTION fuzegate.check_refund_claims_complete() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_op text;
  v_destination text;
BEGIN
  SELECT operation INTO v_op FROM fuzegate.actions WHERE action_id = NEW.action_id;
  IF v_op IS DISTINCT FROM 'refund.create' THEN
    RETURN NULL;
  END IF;
  SELECT destination_id INTO v_destination
    FROM fuzegate.side_effect_ledger WHERE reservation_id = NEW.reservation_id;
  IF v_destination IS NULL
     OR (SELECT count(*) FROM fuzegate.refund_target_claims c
          WHERE c.reservation_id = NEW.reservation_id AND c.action_id = NEW.action_id
            AND c.tenant_id = NEW.tenant_id AND c.destination_id = v_destination
            AND c.released_at IS NULL AND c.key_kind IN ('ORDER', 'PAYMENT')) <> 2 THEN
    RAISE EXCEPTION 'fuzegate: a refund reservation commits only with its ORDER and PAYMENT target claims'
      USING ERRCODE = 'check_violation';
  END IF;
  RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION fuzegate.check_refund_claims_complete() FROM PUBLIC;
-- Named to sort AFTER V8's reservations_complete, so the earlier completeness rules refuse first.
CREATE CONSTRAINT TRIGGER reservations_refund_claims_complete AFTER INSERT ON fuzegate.reservations
  DEFERRABLE INITIALLY DEFERRED
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_refund_claims_complete();
