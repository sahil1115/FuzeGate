-- ADR-0025, provisional ENV-LOCAL only. No public signup, deployment admission, or restore reopen.
-- The dedicated provisioner and attestor are distinct database principals. Target verification
-- remains a human/operational decision; an attestation here is only a local fixture assertion.

CREATE TABLE fuzegate.local_tenants (
  tenant_id fuzegate.identifier PRIMARY KEY,
  input_version integer NOT NULL CHECK (input_version = 1),
  configuration_version integer NOT NULL CHECK (configuration_version = 1),
  mode text NOT NULL CHECK (mode IN ('ENTERPRISE_CUSTOMER_OPERATED', 'MANAGED_INDIVIDUAL')),
  home_cell fuzegate.identifier NOT NULL UNIQUE,
  sponsor_issuer text NOT NULL CHECK (length(sponsor_issuer) BETWEEN 1 AND 512),
  sponsor_subject text NOT NULL CHECK (length(sponsor_subject) BETWEEN 1 AND 256),
  sponsor_role text NOT NULL CHECK (sponsor_role IN ('CUSTOMER_SECURITY_ADMIN', 'ACCOUNT_OWNER')),
  created_at timestamptz NOT NULL DEFAULT now(),
  CHECK ((mode = 'ENTERPRISE_CUSTOMER_OPERATED' AND sponsor_role = 'CUSTOMER_SECURITY_ADMIN')
      OR (mode = 'MANAGED_INDIVIDUAL' AND sponsor_role = 'ACCOUNT_OWNER')),
  UNIQUE (tenant_id, mode)
);

CREATE TABLE fuzegate.local_tenant_bindings (
  tenant_id fuzegate.identifier NOT NULL REFERENCES fuzegate.local_tenants,
  configuration_version integer NOT NULL CHECK (configuration_version = 1),
  mode text NOT NULL CHECK (mode IN ('ENTERPRISE_CUSTOMER_OPERATED', 'MANAGED_INDIVIDUAL')),
  kind text NOT NULL CHECK (kind IN ('HUMAN_IDENTITY', 'OPERATOR_IDENTITY',
    'POLICY_SIGNING', 'KEY_RETIREMENT', 'EVIDENCE_WITNESS', 'CURRENT_AUTHORITY',
    'CREDENTIALS', 'RETENTION')),
  provider_id fuzegate.identifier NOT NULL,
  custodian_id fuzegate.identifier NOT NULL,
  endpoint text NOT NULL CHECK (length(endpoint) BETWEEN 1 AND 1024
    AND endpoint ~ '^https://[^/?#@[:space:]]+(/[^?#[:space:]]*)?$'),
  PRIMARY KEY (tenant_id, configuration_version, kind),
  FOREIGN KEY (tenant_id, mode) REFERENCES fuzegate.local_tenants (tenant_id, mode)
);

CREATE TABLE fuzegate.local_tenant_binding_attestations (
  tenant_id fuzegate.identifier NOT NULL,
  configuration_version integer NOT NULL,
  kind text NOT NULL,
  verifier fuzegate.identifier NOT NULL,
  verified_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, configuration_version, kind),
  FOREIGN KEY (tenant_id, configuration_version, kind)
    REFERENCES fuzegate.local_tenant_bindings (tenant_id, configuration_version, kind)
);

CREATE TABLE fuzegate.local_tenant_verified_humans (
  tenant_id fuzegate.identifier NOT NULL REFERENCES fuzegate.local_tenants,
  issuer text NOT NULL CHECK (length(issuer) BETWEEN 1 AND 512),
  subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 256),
  role text NOT NULL CHECK (role IN ('CUSTOMER_SECURITY_ADMIN', 'ACCOUNT_OWNER', 'SECOND_APPROVER')),
  verifier fuzegate.identifier NOT NULL,
  verified_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (tenant_id, issuer, subject, role)
);

CREATE TABLE fuzegate.local_tenant_activations (
  tenant_id fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.local_tenants,
  configuration_version integer NOT NULL CHECK (configuration_version = 1),
  activated_by fuzegate.identifier NOT NULL,
  activated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE fuzegate.local_tenant_revocations (
  tenant_id fuzegate.identifier PRIMARY KEY REFERENCES fuzegate.local_tenants,
  revoked_by fuzegate.identifier NOT NULL,
  revoked_at timestamptz NOT NULL DEFAULT now()
);

DO $$
DECLARE name text;
BEGIN
  FOREACH name IN ARRAY ARRAY['local_tenants', 'local_tenant_bindings',
    'local_tenant_binding_attestations', 'local_tenant_verified_humans',
    'local_tenant_activations', 'local_tenant_revocations'] LOOP
    EXECUTE format('CREATE TRIGGER %I BEFORE UPDATE OR DELETE ON fuzegate.%I '
      || 'FOR EACH ROW EXECUTE FUNCTION fuzegate.forbid_mutation()', name || '_immutable', name);
    EXECUTE format('CREATE TRIGGER %I BEFORE TRUNCATE ON fuzegate.%I '
      || 'FOR EACH STATEMENT EXECUTE FUNCTION fuzegate.forbid_truncate()', name || '_no_truncate', name);
  END LOOP;
END $$;

-- A binding can never be appended after activation. All local configuration is first-version only;
-- later mutation/version roll-forward needs a separately reviewed protocol.
CREATE FUNCTION fuzegate.local_binding_before_insert() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
  PERFORM 1 FROM fuzegate.local_tenants WHERE tenant_id = NEW.tenant_id FOR UPDATE;
  IF EXISTS (SELECT 1 FROM fuzegate.local_tenant_activations WHERE tenant_id = NEW.tenant_id) THEN
    RAISE EXCEPTION 'local tenant already activated' USING ERRCODE = 'check_violation';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER local_binding_insert_guard BEFORE INSERT ON fuzegate.local_tenant_bindings
  FOR EACH ROW EXECUTE FUNCTION fuzegate.local_binding_before_insert();

CREATE FUNCTION fuzegate.local_tenant_complete(p_tenant text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM fuzegate.local_tenants t
    WHERE t.tenant_id = p_tenant
      AND EXISTS (
        SELECT 1 FROM fuzegate.local_tenant_verified_humans h
        WHERE h.tenant_id = t.tenant_id AND h.issuer = t.sponsor_issuer
          AND h.subject = t.sponsor_subject AND h.role = t.sponsor_role)
      AND (SELECT count(*) FROM fuzegate.local_tenant_bindings b
           JOIN fuzegate.local_tenant_binding_attestations a
             ON a.tenant_id = b.tenant_id
            AND a.configuration_version = b.configuration_version AND a.kind = b.kind
           WHERE b.tenant_id = t.tenant_id
             AND b.configuration_version = t.configuration_version) = 8)
$$;

CREATE FUNCTION fuzegate.local_activate_tenant(p_tenant text, p_verifier text) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE v_version integer;
BEGIN
  SELECT configuration_version INTO v_version FROM fuzegate.local_tenants
    WHERE tenant_id = p_tenant FOR UPDATE;
  IF v_version IS NULL OR NOT fuzegate.local_tenant_complete(p_tenant) OR
     EXISTS (SELECT 1 FROM fuzegate.local_tenant_revocations WHERE tenant_id = p_tenant) THEN
    RETURN false;
  END IF;
  INSERT INTO fuzegate.local_tenant_activations
    (tenant_id, configuration_version, activated_by)
    VALUES (p_tenant, v_version, p_verifier) ON CONFLICT DO NOTHING;
  RETURN true;
END $$;

CREATE FUNCTION fuzegate.local_tenant_home_admitted(p_tenant text, p_home text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM fuzegate.local_tenants t
    JOIN fuzegate.local_tenant_activations a ON a.tenant_id = t.tenant_id
    WHERE t.tenant_id = p_tenant AND t.home_cell = p_home
      AND a.configuration_version = t.configuration_version
      AND NOT EXISTS (SELECT 1 FROM fuzegate.local_tenant_revocations r
                      WHERE r.tenant_id = t.tenant_id)
      AND fuzegate.local_tenant_complete(t.tenant_id))
$$;

-- This is only an eligibility predicate, never an action approval or grant.
CREATE FUNCTION fuzegate.local_independent_approver_eligible(
  p_tenant text, p_initiator_issuer text, p_initiator_subject text,
  p_approver_issuer text, p_approver_subject text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
  SELECT (p_initiator_issuer, p_initiator_subject)
           IS DISTINCT FROM (p_approver_issuer, p_approver_subject)
    AND EXISTS (SELECT 1 FROM fuzegate.local_tenant_verified_humans i
                WHERE i.tenant_id = p_tenant AND i.issuer = p_initiator_issuer
                  AND i.subject = p_initiator_subject)
    AND EXISTS (SELECT 1 FROM fuzegate.local_tenant_verified_humans h
                WHERE h.tenant_id = p_tenant AND h.issuer = p_approver_issuer
                  AND h.subject = p_approver_subject AND h.role = 'SECOND_APPROVER')
    AND EXISTS (SELECT 1 FROM fuzegate.local_tenants t
                JOIN fuzegate.local_tenant_activations a ON a.tenant_id = t.tenant_id
                WHERE t.tenant_id = p_tenant AND t.mode = 'MANAGED_INDIVIDUAL'
                  AND a.configuration_version = t.configuration_version
                  AND NOT EXISTS (SELECT 1 FROM fuzegate.local_tenant_revocations r
                                  WHERE r.tenant_id = t.tenant_id))
    AND fuzegate.local_tenant_complete(p_tenant)
$$;

REVOKE ALL ON fuzegate.local_tenants, fuzegate.local_tenant_bindings,
  fuzegate.local_tenant_binding_attestations, fuzegate.local_tenant_verified_humans,
  fuzegate.local_tenant_activations, fuzegate.local_tenant_revocations FROM PUBLIC;
GRANT USAGE ON SCHEMA fuzegate TO fuzegate_tenant_provisioner, fuzegate_tenant_attestor;
GRANT INSERT ON fuzegate.local_tenants, fuzegate.local_tenant_bindings
  TO fuzegate_tenant_provisioner;
GRANT INSERT ON fuzegate.local_tenant_binding_attestations,
  fuzegate.local_tenant_verified_humans, fuzegate.local_tenant_revocations
  TO fuzegate_tenant_attestor;
REVOKE ALL ON FUNCTION fuzegate.local_binding_before_insert(),
  fuzegate.local_tenant_complete(text), fuzegate.local_activate_tenant(text, text),
  fuzegate.local_tenant_home_admitted(text, text),
  fuzegate.local_independent_approver_eligible(text, text, text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION fuzegate.local_activate_tenant(text, text) TO fuzegate_tenant_attestor;
GRANT EXECUTE ON FUNCTION fuzegate.local_tenant_home_admitted(text, text),
  fuzegate.local_independent_approver_eligible(text, text, text, text, text)
  TO fuzegate_broker;
