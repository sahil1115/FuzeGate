-- ADR-0025, provisional ENV-LOCAL attestation hardening of V19. DEV/CI synthetic evidence only.
-- A row, digest or reference here never proves control of an external provider or custodian;
-- provider-verified evidence is not available locally and is refused (BLOCKED). No public path,
-- tenant-home routing, production signup or restore reopening is added.

-- Trusted local environment, written only by the schema owner. Absent means every attestation is
-- refused and no tenant is complete.
CREATE TABLE fuzegate.local_attestation_environment (
  singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
  environment text NOT NULL CHECK (environment IN ('DEV', 'CI')),
  set_at timestamptz NOT NULL DEFAULT now()
);

-- The human identity that submitted the tenant record; it must be an ACTIVE mapped identity.
CREATE TABLE fuzegate.local_tenant_provisioning (
  tenant_id fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.local_tenants,
  issuer text NOT NULL,
  subject text NOT NULL,
  recorded_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (issuer, subject) REFERENCES fuzegate.human_identities (issuer, subject)
);

-- An attestor is a verified identity mapped to this tenant (fuzegate.human_identities), enrolled by
-- the schema owner only. Development identity assurance is the only kind accepted locally.
CREATE TABLE fuzegate.local_tenant_attestors (
  tenant_id fuzegate.identifier NOT NULL REFERENCES fuzegate.local_tenants,
  issuer text NOT NULL,
  subject text NOT NULL,
  principal_id fuzegate.identifier NOT NULL,
  identity_assurance text NOT NULL CHECK (identity_assurance = 'DEVELOPMENT_SIMULATED'),
  enrolled_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, issuer, subject),
  FOREIGN KEY (issuer, subject, tenant_id, principal_id)
    REFERENCES fuzegate.human_identities (issuer, subject, tenant_id, principal_id)
);

CREATE TABLE fuzegate.local_tenant_attestor_revocations (
  tenant_id fuzegate.identifier NOT NULL,
  issuer text NOT NULL,
  subject text NOT NULL,
  revoked_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, issuer, subject),
  FOREIGN KEY (tenant_id, issuer, subject)
    REFERENCES fuzegate.local_tenant_attestors (tenant_id, issuer, subject)
);

-- Configuration amendments. Version 1 is the V19 record; each amendment makes a new current
-- version that needs its own bindings and verifications. Attestations never carry forward.
ALTER TABLE fuzegate.local_tenant_bindings
  DROP CONSTRAINT local_tenant_bindings_configuration_version_check;
ALTER TABLE fuzegate.local_tenant_bindings
  ADD CONSTRAINT local_tenant_bindings_configuration_version_range
  CHECK (configuration_version BETWEEN 1 AND 1000);

CREATE TABLE fuzegate.local_tenant_configuration_amendments (
  tenant_id fuzegate.identifier NOT NULL REFERENCES fuzegate.local_tenants,
  configuration_version integer NOT NULL CHECK (configuration_version BETWEEN 2 AND 1000),
  amended_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, configuration_version)
);

CREATE SEQUENCE fuzegate.local_verification_ids;

CREATE TABLE fuzegate.local_tenant_binding_verifications (
  verification_id bigint PRIMARY KEY DEFAULT nextval('fuzegate.local_verification_ids'),
  tenant_id fuzegate.identifier NOT NULL,
  configuration_version integer NOT NULL,
  kind text NOT NULL,
  binding_digest text NOT NULL CHECK (binding_digest ~ '^[0-9a-f]{64}$'),
  evidence_kind text NOT NULL CHECK (evidence_kind = 'SYNTHETIC_FIXTURE'),
  evidence_reference text NOT NULL CHECK (evidence_reference ~ '^synthetic:[A-Za-z0-9._:/-]{1,240}$'),
  evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
  attestor_issuer text NOT NULL,
  attestor_subject text NOT NULL,
  environment text NOT NULL CHECK (environment IN ('DEV', 'CI')),
  verified_at timestamptz NOT NULL DEFAULT now(),
  valid_until timestamptz NOT NULL,
  CHECK (valid_until > verified_at AND valid_until <= verified_at + interval '30 days'),
  FOREIGN KEY (tenant_id, configuration_version, kind)
    REFERENCES fuzegate.local_tenant_bindings (tenant_id, configuration_version, kind),
  FOREIGN KEY (tenant_id, attestor_issuer, attestor_subject)
    REFERENCES fuzegate.local_tenant_attestors (tenant_id, issuer, subject)
);

CREATE TABLE fuzegate.local_tenant_human_verifications (
  verification_id bigint PRIMARY KEY DEFAULT nextval('fuzegate.local_verification_ids'),
  tenant_id fuzegate.identifier NOT NULL REFERENCES fuzegate.local_tenants,
  issuer text NOT NULL,
  subject text NOT NULL,
  role text NOT NULL CHECK (role IN ('CUSTOMER_SECURITY_ADMIN', 'ACCOUNT_OWNER', 'SECOND_APPROVER')),
  evidence_kind text NOT NULL CHECK (evidence_kind = 'SYNTHETIC_FIXTURE'),
  evidence_reference text NOT NULL CHECK (evidence_reference ~ '^synthetic:[A-Za-z0-9._:/-]{1,240}$'),
  evidence_digest text NOT NULL CHECK (evidence_digest ~ '^[0-9a-f]{64}$'),
  attestor_issuer text NOT NULL,
  attestor_subject text NOT NULL,
  environment text NOT NULL CHECK (environment IN ('DEV', 'CI')),
  verified_at timestamptz NOT NULL DEFAULT now(),
  valid_until timestamptz NOT NULL,
  CHECK (valid_until > verified_at AND valid_until <= verified_at + interval '30 days'),
  FOREIGN KEY (tenant_id, attestor_issuer, attestor_subject)
    REFERENCES fuzegate.local_tenant_attestors (tenant_id, issuer, subject)
);

CREATE TABLE fuzegate.local_tenant_verification_revocations (
  verification_id bigint PRIMARY KEY,
  revoked_by_issuer text NOT NULL,
  revoked_by_subject text NOT NULL,
  revoked_at timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE name text;
BEGIN
  FOREACH name IN ARRAY ARRAY['local_attestation_environment', 'local_tenant_provisioning',
    'local_tenant_attestors', 'local_tenant_attestor_revocations',
    'local_tenant_configuration_amendments', 'local_tenant_binding_verifications',
    'local_tenant_human_verifications', 'local_tenant_verification_revocations'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON fuzegate.%I '
      || 'FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation()', name || '_immutable', name);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON fuzegate.%I '
      || 'FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate()', name || '_no_truncate', name);
  END LOOP;
END $$;

CREATE FUNCTION fuzegate.local_tenant_current_version(p_tenant text) RETURNS integer
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT COALESCE((SELECT max(configuration_version)
                   FROM fuzegate.local_tenant_configuration_amendments
                   WHERE tenant_id = p_tenant), 1)
$$;

-- Bindings may only target the current version; version 1 is closed once the tenant activates.
CREATE OR REPLACE FUNCTION fuzegate.local_binding_before_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM 1 FROM fuzegate.local_tenants WHERE tenant_id = NEW.tenant_id FOR UPDATE;
  IF NEW.configuration_version <> fuzegate.local_tenant_current_version(NEW.tenant_id) THEN
    RAISE EXCEPTION 'binding must target the current configuration version'
      USING ERRCODE = 'check_violation';
  END IF;
  IF NEW.configuration_version = 1 AND
     EXISTS (SELECT 1 FROM fuzegate.local_tenant_activations WHERE tenant_id = NEW.tenant_id) THEN
    RAISE EXCEPTION 'local tenant already activated' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;

CREATE FUNCTION fuzegate.local_provisioning_before_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM fuzegate.human_identities h
                 JOIN fuzegate.principals p
                   ON p.tenant_id = h.tenant_id AND p.principal_id = h.principal_id
                 WHERE h.issuer = NEW.issuer AND h.subject = NEW.subject
                   AND h.status = 'ACTIVE' AND p.status = 'ACTIVE') THEN
    RAISE EXCEPTION 'provisioner is not a verified active identity'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER local_provisioning_insert_guard BEFORE INSERT ON fuzegate.local_tenant_provisioning
  FOR EACH ROW EXECUTE FUNCTION fuzegate.local_provisioning_before_insert();

CREATE FUNCTION fuzegate.local_binding_digest(p_tenant text, p_version integer, p_kind text)
RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT encode(sha256(convert_to(concat_ws(E'\n', 'fuzegate.local-tenant-binding.v1',
           b.tenant_id, b.configuration_version::text, b.mode, b.kind, b.provider_id,
           b.custodian_id, b.endpoint), 'UTF8')), 'hex')
  FROM fuzegate.local_tenant_bindings b
  WHERE b.tenant_id = p_tenant AND b.configuration_version = p_version AND b.kind = p_kind
$$;

-- A current attestor: enrolled, not revoked, still an ACTIVE identity of this tenant, not the
-- sponsor or the provisioner (by identity or by principal), holding no approval/task role and
-- not itself a verified tenant human. Rechecked on every use, never cached.
CREATE FUNCTION fuzegate.local_attestor_current(p_tenant text, p_issuer text, p_subject text)
RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM fuzegate.local_attestation_environment)
    AND EXISTS (
      SELECT 1 FROM fuzegate.local_tenant_attestors a
      JOIN fuzegate.local_tenants t ON t.tenant_id = a.tenant_id
      JOIN fuzegate.human_identities h
        ON h.issuer = a.issuer AND h.subject = a.subject AND h.tenant_id = a.tenant_id
       AND h.principal_id = a.principal_id AND h.status = 'ACTIVE'
      JOIN fuzegate.principals p
        ON p.tenant_id = a.tenant_id AND p.principal_id = a.principal_id AND p.status = 'ACTIVE'
      WHERE a.tenant_id = p_tenant AND a.issuer = p_issuer AND a.subject = p_subject
        AND NOT EXISTS (SELECT 1 FROM fuzegate.local_tenant_attestor_revocations r
                        WHERE r.tenant_id = a.tenant_id AND r.issuer = a.issuer
                          AND r.subject = a.subject)
        AND (a.issuer, a.subject) IS DISTINCT FROM (t.sponsor_issuer, t.sponsor_subject)
        AND NOT EXISTS (SELECT 1 FROM fuzegate.human_identities s
                        WHERE s.issuer = t.sponsor_issuer AND s.subject = t.sponsor_subject
                          AND s.tenant_id = a.tenant_id AND s.principal_id = a.principal_id)
        AND NOT EXISTS (SELECT 1 FROM fuzegate.local_tenant_provisioning v
                        LEFT JOIN fuzegate.human_identities vh
                          ON vh.issuer = v.issuer AND vh.subject = v.subject
                        WHERE v.tenant_id = a.tenant_id
                          AND ((v.issuer, v.subject) = (a.issuer, a.subject)
                               OR (vh.tenant_id = a.tenant_id
                                   AND vh.principal_id = a.principal_id)))
        AND NOT EXISTS (SELECT 1 FROM fuzegate.control_roles c
                        WHERE c.tenant_id = a.tenant_id AND c.principal_id = a.principal_id
                          AND c.revoked_at IS NULL)
        AND NOT EXISTS (SELECT 1 FROM fuzegate.local_tenant_human_verifications hv
                        WHERE hv.tenant_id = a.tenant_id AND hv.issuer = a.issuer
                          AND hv.subject = a.subject))
$$;

CREATE FUNCTION fuzegate.local_verification_current(
  p_id bigint, p_tenant text, p_environment text, p_valid_until timestamptz,
  p_attestor_issuer text, p_attestor_subject text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT p_valid_until > now()
    AND p_environment = (SELECT environment FROM fuzegate.local_attestation_environment)
    AND NOT EXISTS (SELECT 1 FROM fuzegate.local_tenant_verification_revocations r
                    WHERE r.verification_id = p_id)
    AND fuzegate.local_attestor_current(p_tenant, p_attestor_issuer, p_attestor_subject)
$$;

CREATE FUNCTION fuzegate.local_human_current(
  p_tenant text, p_issuer text, p_subject text, p_role text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM fuzegate.local_tenant_human_verifications hv
    JOIN fuzegate.human_identities h
      ON h.issuer = hv.issuer AND h.subject = hv.subject AND h.tenant_id = hv.tenant_id
     AND h.status = 'ACTIVE'
    WHERE hv.tenant_id = p_tenant AND hv.issuer = p_issuer AND hv.subject = p_subject
      AND (p_role IS NULL OR hv.role = p_role)
      AND fuzegate.local_verification_current(hv.verification_id, hv.tenant_id, hv.environment,
            hv.valid_until, hv.attestor_issuer, hv.attestor_subject))
$$;

CREATE OR REPLACE FUNCTION fuzegate.local_tenant_complete(p_tenant text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM fuzegate.local_tenants t
    WHERE t.tenant_id = p_tenant
      AND EXISTS (SELECT 1 FROM fuzegate.local_attestation_environment)
      AND EXISTS (SELECT 1 FROM fuzegate.local_tenant_provisioning v
                  JOIN fuzegate.human_identities h
                    ON h.issuer = v.issuer AND h.subject = v.subject AND h.status = 'ACTIVE'
                  WHERE v.tenant_id = t.tenant_id)
      AND fuzegate.local_human_current(t.tenant_id, t.sponsor_issuer, t.sponsor_subject,
                                       t.sponsor_role)
      AND (SELECT count(DISTINCT b.kind) FROM fuzegate.local_tenant_bindings b
           JOIN fuzegate.local_tenant_binding_verifications bv
             ON bv.tenant_id = b.tenant_id AND bv.configuration_version = b.configuration_version
            AND bv.kind = b.kind
           WHERE b.tenant_id = t.tenant_id
             AND b.configuration_version = fuzegate.local_tenant_current_version(t.tenant_id)
             AND bv.binding_digest = fuzegate.local_binding_digest(b.tenant_id,
                   b.configuration_version, b.kind)
             AND fuzegate.local_verification_current(bv.verification_id, bv.tenant_id,
                   bv.environment, bv.valid_until, bv.attestor_issuer, bv.attestor_subject)) = 8)
$$;

-- Eligibility only (never an approval or grant): both humans need current V20 verifications.
CREATE OR REPLACE FUNCTION fuzegate.local_independent_approver_eligible(
  p_tenant text, p_initiator_issuer text, p_initiator_subject text,
  p_approver_issuer text, p_approver_subject text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT (p_initiator_issuer, p_initiator_subject)
           IS DISTINCT FROM (p_approver_issuer, p_approver_subject)
    AND fuzegate.local_human_current(p_tenant, p_initiator_issuer, p_initiator_subject, NULL)
    AND fuzegate.local_human_current(p_tenant, p_approver_issuer, p_approver_subject,
                                     'SECOND_APPROVER')
    AND EXISTS (SELECT 1 FROM fuzegate.local_tenants t
                JOIN fuzegate.local_tenant_activations a ON a.tenant_id = t.tenant_id
                WHERE t.tenant_id = p_tenant AND t.mode = 'MANAGED_INDIVIDUAL'
                  AND a.configuration_version = t.configuration_version
                  AND NOT EXISTS (SELECT 1 FROM fuzegate.local_tenant_revocations r
                                  WHERE r.tenant_id = t.tenant_id))
    AND fuzegate.local_tenant_complete(p_tenant)
$$;

-- Schema owner only: enrol a verified tenant identity as a local attestor.
CREATE FUNCTION fuzegate.local_enroll_attestor(p_tenant text, p_issuer text, p_subject text)
RETURNS void
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_principal text;
BEGIN
  SELECT principal_id INTO v_principal FROM fuzegate.human_identities
    WHERE issuer = p_issuer AND subject = p_subject AND tenant_id = p_tenant
      AND status = 'ACTIVE';
  IF v_principal IS NULL THEN
    RAISE EXCEPTION 'attestor is not a verified identity of this tenant'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  INSERT INTO fuzegate.local_tenant_attestors
    (tenant_id, issuer, subject, principal_id, identity_assurance)
    VALUES (p_tenant, p_issuer, p_subject, v_principal, 'DEVELOPMENT_SIMULATED');
  IF NOT fuzegate.local_attestor_current(p_tenant, p_issuer, p_subject) THEN
    RAISE EXCEPTION 'attestor must be distinct from sponsor, provisioner and approvers'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
END $$;

CREATE FUNCTION fuzegate.local_revoke_attestor(p_tenant text, p_issuer text, p_subject text)
RETURNS void
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  INSERT INTO fuzegate.local_tenant_attestor_revocations (tenant_id, issuer, subject)
  VALUES (p_tenant, p_issuer, p_subject) ON CONFLICT DO NOTHING
$$;

CREATE FUNCTION fuzegate.local_amend_configuration(p_tenant text) RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_next integer;
BEGIN
  PERFORM 1 FROM fuzegate.local_tenants WHERE tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'unknown local tenant' USING ERRCODE = 'foreign_key_violation';
  END IF;
  v_next := fuzegate.local_tenant_current_version(p_tenant) + 1;
  INSERT INTO fuzegate.local_tenant_configuration_amendments (tenant_id, configuration_version)
    VALUES (p_tenant, v_next);
  RETURN v_next;
END $$;

CREATE FUNCTION fuzegate.local_check_attestation(
  p_tenant text, p_evidence_kind text, p_attestor_issuer text, p_attestor_subject text)
RETURNS text
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_environment text;
BEGIN
  SELECT environment INTO v_environment FROM fuzegate.local_attestation_environment;
  IF v_environment IS NULL THEN
    RAISE EXCEPTION 'synthetic attestation is permitted only in DEV or CI'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF p_evidence_kind IS DISTINCT FROM 'SYNTHETIC_FIXTURE' THEN
    RAISE EXCEPTION 'provider-verified evidence is not available locally (BLOCKED)'
      USING ERRCODE = 'feature_not_supported';
  END IF;
  IF NOT fuzegate.local_attestor_current(p_tenant, p_attestor_issuer, p_attestor_subject) THEN
    RAISE EXCEPTION 'attestor is not a current, distinct, verified tenant identity'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  RETURN v_environment;
END $$;

CREATE FUNCTION fuzegate.local_record_binding_verification(
  p_tenant text, p_version integer, p_kind text, p_expected_binding_digest text,
  p_evidence_kind text, p_evidence_reference text, p_evidence_digest text,
  p_valid_until timestamptz, p_attestor_issuer text, p_attestor_subject text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_environment text;
  v_id bigint;
BEGIN
  v_environment := fuzegate.local_check_attestation(
    p_tenant, p_evidence_kind, p_attestor_issuer, p_attestor_subject);
  IF p_version IS DISTINCT FROM fuzegate.local_tenant_current_version(p_tenant) THEN
    RAISE EXCEPTION 'verification must target the current configuration version'
      USING ERRCODE = 'check_violation';
  END IF;
  IF fuzegate.local_binding_digest(p_tenant, p_version, p_kind)
       IS DISTINCT FROM p_expected_binding_digest THEN
    RAISE EXCEPTION 'binding changed or absent' USING ERRCODE = 'check_violation';
  END IF;
  INSERT INTO fuzegate.local_tenant_binding_verifications
    (tenant_id, configuration_version, kind, binding_digest, evidence_kind, evidence_reference,
     evidence_digest, attestor_issuer, attestor_subject, environment, valid_until)
    VALUES (p_tenant, p_version, p_kind, p_expected_binding_digest, p_evidence_kind,
            p_evidence_reference, p_evidence_digest, p_attestor_issuer, p_attestor_subject,
            v_environment, p_valid_until)
    RETURNING verification_id INTO v_id;
  RETURN v_id;
END $$;

CREATE FUNCTION fuzegate.local_record_human_verification(
  p_tenant text, p_issuer text, p_subject text, p_role text,
  p_evidence_kind text, p_evidence_reference text, p_evidence_digest text,
  p_valid_until timestamptz, p_attestor_issuer text, p_attestor_subject text) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
  v_environment text;
  v_id bigint;
BEGIN
  v_environment := fuzegate.local_check_attestation(
    p_tenant, p_evidence_kind, p_attestor_issuer, p_attestor_subject);
  IF (p_issuer, p_subject) = (p_attestor_issuer, p_attestor_subject) THEN
    RAISE EXCEPTION 'an attestor cannot verify itself' USING ERRCODE = 'insufficient_privilege';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM fuzegate.human_identities
                 WHERE issuer = p_issuer AND subject = p_subject AND tenant_id = p_tenant
                   AND status = 'ACTIVE') THEN
    RAISE EXCEPTION 'human is not a verified identity of this tenant'
      USING ERRCODE = 'insufficient_privilege';
  END IF;
  INSERT INTO fuzegate.local_tenant_human_verifications
    (tenant_id, issuer, subject, role, evidence_kind, evidence_reference, evidence_digest,
     attestor_issuer, attestor_subject, environment, valid_until)
    VALUES (p_tenant, p_issuer, p_subject, p_role, p_evidence_kind, p_evidence_reference,
            p_evidence_digest, p_attestor_issuer, p_attestor_subject, v_environment, p_valid_until)
    RETURNING verification_id INTO v_id;
  RETURN v_id;
END $$;

-- Revocation only narrows: any enrolled attestor of the verification's tenant may revoke it.
CREATE FUNCTION fuzegate.local_revoke_verification(
  p_id bigint, p_attestor_issuer text, p_attestor_subject text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_tenant text;
BEGIN
  SELECT tenant_id INTO v_tenant FROM (
    SELECT tenant_id FROM fuzegate.local_tenant_binding_verifications WHERE verification_id = p_id
    UNION ALL
    SELECT tenant_id FROM fuzegate.local_tenant_human_verifications WHERE verification_id = p_id) x;
  IF v_tenant IS NULL OR NOT EXISTS (
       SELECT 1 FROM fuzegate.local_tenant_attestors
       WHERE tenant_id = v_tenant AND issuer = p_attestor_issuer
         AND subject = p_attestor_subject) THEN
    RETURN false;
  END IF;
  INSERT INTO fuzegate.local_tenant_verification_revocations
    (verification_id, revoked_by_issuer, revoked_by_subject)
    VALUES (p_id, p_attestor_issuer, p_attestor_subject) ON CONFLICT DO NOTHING;
  RETURN true;
END $$;

CREATE FUNCTION fuzegate.local_activate_tenant_attested(
  p_tenant text, p_attestor_issuer text, p_attestor_subject text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_principal text;
BEGIN
  PERFORM 1 FROM fuzegate.local_tenants WHERE tenant_id = p_tenant FOR UPDATE;
  IF NOT FOUND
     OR NOT fuzegate.local_attestor_current(p_tenant, p_attestor_issuer, p_attestor_subject)
     OR NOT fuzegate.local_tenant_complete(p_tenant)
     OR EXISTS (SELECT 1 FROM fuzegate.local_tenant_revocations WHERE tenant_id = p_tenant) THEN
    RETURN false;
  END IF;
  SELECT principal_id INTO v_principal FROM fuzegate.local_tenant_attestors
    WHERE tenant_id = p_tenant AND issuer = p_attestor_issuer AND subject = p_attestor_subject;
  INSERT INTO fuzegate.local_tenant_activations (tenant_id, configuration_version, activated_by)
    VALUES (p_tenant, 1, v_principal) ON CONFLICT DO NOTHING;
  RETURN true;
END $$;

-- Close V19's free-text attestation and activation paths.
REVOKE INSERT ON fuzegate.local_tenant_binding_attestations, fuzegate.local_tenant_verified_humans
  FROM fuzegate_tenant_attestor;
REVOKE EXECUTE ON FUNCTION fuzegate.local_activate_tenant(text, text) FROM fuzegate_tenant_attestor;

REVOKE ALL ON fuzegate.local_attestation_environment, fuzegate.local_tenant_provisioning,
  fuzegate.local_tenant_attestors, fuzegate.local_tenant_attestor_revocations,
  fuzegate.local_tenant_configuration_amendments, fuzegate.local_tenant_binding_verifications,
  fuzegate.local_tenant_human_verifications, fuzegate.local_tenant_verification_revocations
  FROM PUBLIC;
REVOKE ALL ON SEQUENCE fuzegate.local_verification_ids FROM PUBLIC;
REVOKE ALL ON FUNCTION fuzegate.local_tenant_current_version(text),
  fuzegate.local_provisioning_before_insert(), fuzegate.local_binding_digest(text, integer, text),
  fuzegate.local_attestor_current(text, text, text),
  fuzegate.local_verification_current(bigint, text, text, timestamptz, text, text),
  fuzegate.local_human_current(text, text, text, text),
  fuzegate.local_enroll_attestor(text, text, text), fuzegate.local_revoke_attestor(text, text, text),
  fuzegate.local_amend_configuration(text),
  fuzegate.local_check_attestation(text, text, text, text),
  fuzegate.local_record_binding_verification(text, integer, text, text, text, text, text,
    timestamptz, text, text),
  fuzegate.local_record_human_verification(text, text, text, text, text, text, text,
    timestamptz, text, text),
  fuzegate.local_revoke_verification(bigint, text, text),
  fuzegate.local_activate_tenant_attested(text, text, text) FROM PUBLIC;

GRANT INSERT ON fuzegate.local_tenant_provisioning TO fuzegate_tenant_provisioner;
GRANT EXECUTE ON FUNCTION fuzegate.local_amend_configuration(text) TO fuzegate_tenant_provisioner;
GRANT EXECUTE ON FUNCTION
  fuzegate.local_record_binding_verification(text, integer, text, text, text, text, text,
    timestamptz, text, text),
  fuzegate.local_record_human_verification(text, text, text, text, text, text, text,
    timestamptz, text, text),
  fuzegate.local_revoke_verification(bigint, text, text),
  fuzegate.local_activate_tenant_attested(text, text, text)
  TO fuzegate_tenant_attestor;
