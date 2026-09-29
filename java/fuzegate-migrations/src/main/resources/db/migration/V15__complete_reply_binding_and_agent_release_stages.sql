-- Phase 12 repair: retain database verification of the Java envelope digest. Envelopes that
-- carry the complete reply binding use a new domain; historical v1 records remain unchanged.
DO $$
DECLARE
  v_name text;
  v_count integer;
BEGIN
  SELECT count(*), min(conname) INTO v_count, v_name
    FROM pg_catalog.pg_constraint
   WHERE conrelid = 'fuzegate.approval_requests'::regclass AND contype = 'c'
     AND position('fuzegate:approval-envelope:v1' in pg_catalog.pg_get_constraintdef(oid)) > 0;
  IF v_count <> 1 THEN
    RAISE EXCEPTION 'expected exactly one approval envelope digest constraint';
  END IF;
  EXECUTE format('ALTER TABLE fuzegate.approval_requests DROP CONSTRAINT %I', v_name);
END
$$;

ALTER TABLE fuzegate.approval_requests ADD CONSTRAINT approval_requests_envelope_domain_check
  CHECK (envelope_digest = fuzegate.record_digest(
    CASE WHEN (convert_from(envelope_body, 'UTF8')::jsonb -> 'state') ? 'reply_binding'
         THEN 'fuzegate:approval-envelope:v2' ELSE 'fuzegate:approval-envelope:v1' END,
    envelope_body));

-- The credential-free control service validates the run label displayed in the exact preview.
-- Read-only; it cannot raise, replace or erase labels.
GRANT SELECT ON fuzegate.run_labels TO fuzegate_control;

-- Response checks are distinct from an agent's outbound reply proposal and executor release.
ALTER TABLE fuzegate.canary_fragment_hits DROP CONSTRAINT canary_fragment_hits_stage_check;
ALTER TABLE fuzegate.canary_fragment_hits ADD CONSTRAINT canary_fragment_hits_stage_check
  CHECK (stage IN ('BROKER_PROPOSAL', 'EXECUTOR_RELEASE', 'AGENT_RELEASE'));
ALTER TABLE fuzegate.release_tripwires DROP CONSTRAINT release_tripwires_stage_check;
ALTER TABLE fuzegate.release_tripwires ADD CONSTRAINT release_tripwires_stage_check
  CHECK (stage IN ('BROKER_PROPOSAL', 'EXECUTOR_RELEASE', 'AGENT_RELEASE'));
