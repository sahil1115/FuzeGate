-- Synthetic provider V3 (TEST FIXTURE, Phase 10). Two provider behaviours reconciliation must
-- handle, both enforced by the provider itself:
-- * Asynchronous settlement: an order flagged ASYNC accepts a refund as a pending job (202) with a
--   job id, a cancellation capability and a deadline. The back office later completes or fails it;
--   a failed job has no effect (the refundable amount is given back). Refunds stay append-only: a
--   job's outcome is its own append-only record, and a refund's effective status is that outcome
--   when there is one (provider.refund_states).
-- * Request deadlines: a refund request may carry the latest instant at which the provider may
--   start executing it. A request that reaches execution later (for example after waiting for a
--   lock) is refused with no effect, so an absent refund is conclusive after that deadline.
-- All data is synthetic.

ALTER TABLE provider.orders
  ADD COLUMN settlement text NOT NULL DEFAULT 'SYNC' CHECK (settlement IN ('SYNC', 'ASYNC'));

ALTER TABLE provider.refunds
  ADD COLUMN status       text NOT NULL DEFAULT 'COMPLETED'
    CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED')),
  ADD COLUMN job_id       text UNIQUE,
  ADD COLUMN job_deadline timestamptz,
  ADD CONSTRAINT refunds_job_consistent CHECK ((job_id IS NULL) = (job_deadline IS NULL));

CREATE TABLE provider.refund_job_outcomes (
  job_id     text PRIMARY KEY REFERENCES provider.refunds (job_id),
  status     text NOT NULL CHECK (status IN ('COMPLETED', 'FAILED')),
  settled_at timestamptz NOT NULL DEFAULT now()
);
CREATE TRIGGER refund_job_outcomes_append_only BEFORE UPDATE OR DELETE
  ON provider.refund_job_outcomes FOR EACH ROW EXECUTE FUNCTION provider.forbid_mutation();

CREATE VIEW provider.refund_states AS
SELECT r.refund_id, r.tenant_id, r.order_id, r.amount_minor, r.currency, r.payment_id,
       r.idempotency_key, r.request_fingerprint, COALESCE(o.status, r.status) AS status,
       r.job_id, r.job_deadline, r.created_at
  FROM provider.refunds r
  LEFT JOIN provider.refund_job_outcomes o ON o.job_id = r.job_id;
