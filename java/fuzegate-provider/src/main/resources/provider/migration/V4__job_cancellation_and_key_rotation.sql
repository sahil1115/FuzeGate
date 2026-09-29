-- Synthetic provider V4 (TEST FIXTURE, Phase 11). Two provider capabilities containment uses, both
-- enforced by the provider itself:
-- * Job cancellation by id: a pending asynchronous refund can be cancelled while its order allows
--   it (job_cancellable). A cancelled job has no effect (the refundable amount is given back) and
--   is recorded as its own append-only outcome, like a failed one. An order flagged
--   job_cancellable = false accepts jobs the provider cannot cancel.
-- * Executor key rotation: the executor, authenticated with its current key, replaces it with a
--   new key (only its SHA-256 is sent). The old key stops working at once. Rotations are
--   append-only; the latest one is the executor key, else the configured one.
-- All data is synthetic.

ALTER TABLE provider.orders
  ADD COLUMN job_cancellable boolean NOT NULL DEFAULT true;

-- Captured when a job is accepted; NULL for synchronous refunds and for jobs accepted before V4
-- (treated as not cancellable).
ALTER TABLE provider.refunds ADD COLUMN job_cancellable boolean;

ALTER TABLE provider.refund_job_outcomes DROP CONSTRAINT refund_job_outcomes_status_check;
ALTER TABLE provider.refund_job_outcomes
  ADD CONSTRAINT refund_job_outcomes_status_check
    CHECK (status IN ('COMPLETED', 'FAILED', 'CANCELLED'));

CREATE OR REPLACE VIEW provider.refund_states AS
SELECT r.refund_id, r.tenant_id, r.order_id, r.amount_minor, r.currency, r.payment_id,
       r.idempotency_key, r.request_fingerprint, COALESCE(o.status, r.status) AS status,
       r.job_id, r.job_deadline, r.created_at, r.job_cancellable
  FROM provider.refunds r
  LEFT JOIN provider.refund_job_outcomes o ON o.job_id = r.job_id;

CREATE TABLE provider.executor_key_rotations (
  seq        bigserial PRIMARY KEY,
  key_sha256 text NOT NULL CHECK (key_sha256 ~ '^[0-9a-f]{64}$'),
  rotated_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER executor_key_rotations_append_only BEFORE UPDATE OR DELETE
  ON provider.executor_key_rotations FOR EACH ROW EXECUTE FUNCTION provider.forbid_mutation();
