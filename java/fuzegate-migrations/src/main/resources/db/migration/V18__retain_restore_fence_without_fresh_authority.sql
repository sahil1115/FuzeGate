-- Provisional LOCAL repair of G18-02 and G18-05b (ADR-0023 amendment), not Phase 18 acceptance.
-- V17's witnessed journal can omit an acknowledged kill (asynchronous mirror) and the policy
-- activation ledger itself rolls back. CURRENT, reset, provider absence, renewed leases and
-- valid signatures therefore cannot establish current kill/run/policy authority.
--
-- Fail closed: retain the cell-wide fence even when the V17 reconciliation checks pass.
-- No local boolean, restored high-water mark, actor string or elapsed-time override is a proof.
-- Reopening requires a separately designed and verified external freshness/authorized recovery
-- protocol; this migration intentionally supplies NO bypass. Legitimate reopening is BLOCKED.
-- Existing journal ordering, holds, budgets, consumed approvals and UNKNOWN reconciliation are
-- unchanged, as are the independent supervisor's kill functions, pools and reserved slots.
-- The restore operator must still fence before client access; detection/pre-V17 access gating
-- are distinct OPEN gaps G18-04/G18-16. Never edit the applied V17 migration.

CREATE OR REPLACE FUNCTION fuzegate.lift_recovery_fence(p_epoch bigint, p_actor text) RETURNS text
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
    ELSE 'AUTHORITY_FRESHNESS_UNPROVEN'
  END;
  INSERT INTO fuzegate.recovery_fence_events (epoch, event, actor, reason_code)
  VALUES (p_epoch, 'LIFT_REFUSED', p_actor, v_code);
  RETURN v_code;
END
$$;

-- CREATE OR REPLACE retains V17 ownership/ACLs; repeat the intended boundary explicitly.
REVOKE ALL ON FUNCTION fuzegate.lift_recovery_fence(bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fuzegate.lift_recovery_fence(bigint, text) TO fuzegate_supervisor;
