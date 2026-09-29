-- FuzeGate V4 (Phase 4): principal and workload operation authority, the durable policy bundle
-- activation ledger (anti-rollback) and the policy reference on access records. Runs as
-- fuzegate_migrator.
--
-- * Principal and workload authority are trusted registry records, like the workload registry in
--   V3. Only the migration role (and later the control plane) writes them; the broker reads them.
-- * policy_activations is append-only and strictly increasing per tenant and environment: the
--   database refuses a rollback or an equivocating revision even if a broker tried to record one.
-- * policy_stagings records when a pending bundle was first seen, using the database clock, so the
--   review delay for privilege expansion cannot be shortened by a broker's clock.
-- * Bundles themselves are signed files verified against pinned keys; they are not stored here.

------------------------------------------------------------------------------------------------
-- 1. Principal and workload operation authority (TINV-02)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.principals (
  tenant_id    fuzegate.identifier NOT NULL,
  principal_id fuzegate.identifier NOT NULL,
  status       text NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED')),
  created_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, principal_id)
);

CREATE TABLE fuzegate.principal_operation_grants (
  tenant_id    fuzegate.identifier NOT NULL,
  principal_id fuzegate.identifier NOT NULL,
  operation    text NOT NULL
    CHECK (operation IN ('support.read', 'refund.create', 'customer.reply', 'model.generate')),
  granted_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, principal_id, operation),
  FOREIGN KEY (tenant_id, principal_id) REFERENCES fuzegate.principals (tenant_id, principal_id)
);

CREATE TABLE fuzegate.workload_operation_grants (
  tenant_id   fuzegate.identifier NOT NULL,
  workload_id fuzegate.identifier NOT NULL,
  operation   text NOT NULL
    CHECK (operation IN ('support.read', 'refund.create', 'customer.reply', 'model.generate')),
  granted_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, workload_id, operation),
  FOREIGN KEY (tenant_id, workload_id) REFERENCES fuzegate.workloads (tenant_id, workload_id)
);

------------------------------------------------------------------------------------------------
-- 2. Policy bundle activation ledger (anti-rollback, ADR-0009)
------------------------------------------------------------------------------------------------
CREATE TABLE fuzegate.policy_activations (
  tenant_id     fuzegate.identifier NOT NULL,
  environment   text NOT NULL CHECK (environment IN ('SANDBOX', 'STAGING', 'PRODUCTION')),
  revision      bigint NOT NULL CHECK (revision >= 1),
  bundle_digest fuzegate.digest NOT NULL,
  change_class  text NOT NULL CHECK (change_class IN ('NARROWING', 'EXPANSION')),
  activated_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, environment, revision)
);

CREATE FUNCTION fuzegate.check_policy_activation() RETURNS trigger
LANGUAGE plpgsql AS $$
DECLARE
  highest bigint;
BEGIN
  -- Serialize writers for this tenant and environment, then require a strictly higher revision.
  PERFORM pg_advisory_xact_lock(hashtext('fuzegate.policy_activations:' || NEW.tenant_id
                                         || ':' || NEW.environment));
  SELECT max(revision) INTO highest FROM fuzegate.policy_activations
   WHERE tenant_id = NEW.tenant_id AND environment = NEW.environment;
  IF highest IS NOT NULL AND NEW.revision <= highest THEN
    RAISE EXCEPTION 'fuzegate: policy revision % is not above the active revision %',
      NEW.revision, highest USING ERRCODE = 'check_violation';
  END IF;
  NEW.activated_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER policy_activations_monotonic BEFORE INSERT ON fuzegate.policy_activations
  FOR EACH ROW EXECUTE FUNCTION fuzegate.check_policy_activation();
CREATE TRIGGER policy_activations_append_only BEFORE UPDATE OR DELETE
  ON fuzegate.policy_activations
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

CREATE TABLE fuzegate.policy_stagings (
  tenant_id     fuzegate.identifier NOT NULL,
  environment   text NOT NULL CHECK (environment IN ('SANDBOX', 'STAGING', 'PRODUCTION')),
  revision      bigint NOT NULL CHECK (revision >= 1),
  bundle_digest fuzegate.digest NOT NULL,
  first_seen_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, environment, revision, bundle_digest)
);

CREATE FUNCTION fuzegate.stamp_policy_staging() RETURNS trigger
LANGUAGE plpgsql AS $$
BEGIN
  -- The delay clock is the database's, never a caller-supplied time.
  NEW.first_seen_at := now();
  RETURN NEW;
END
$$;
CREATE TRIGGER policy_stagings_db_clock BEFORE INSERT ON fuzegate.policy_stagings
  FOR EACH ROW EXECUTE FUNCTION fuzegate.stamp_policy_staging();
CREATE TRIGGER policy_stagings_append_only BEFORE UPDATE OR DELETE ON fuzegate.policy_stagings
  FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation();

------------------------------------------------------------------------------------------------
-- 3. Policy reference on access records (which bundle decided)
------------------------------------------------------------------------------------------------
ALTER TABLE fuzegate.access_records
  ADD COLUMN policy_bundle_digest fuzegate.digest,
  ADD COLUMN policy_revision      bigint CHECK (policy_revision >= 1),
  ADD CONSTRAINT access_records_policy_pair
    CHECK ((policy_bundle_digest IS NULL) = (policy_revision IS NULL));

------------------------------------------------------------------------------------------------
-- 4. Runtime grants (least privilege)
------------------------------------------------------------------------------------------------
REVOKE ALL ON fuzegate.principals, fuzegate.principal_operation_grants,
              fuzegate.workload_operation_grants, fuzegate.policy_activations,
              fuzegate.policy_stagings FROM PUBLIC;

GRANT SELECT ON fuzegate.principals, fuzegate.principal_operation_grants,
                fuzegate.workload_operation_grants
  TO fuzegate_broker;
-- The broker records activations of bundles it verified against pinned keys; it cannot change or
-- delete any recorded activation, and the trigger refuses rollback and equivocation.
GRANT SELECT, INSERT ON fuzegate.policy_activations, fuzegate.policy_stagings TO fuzegate_broker;
