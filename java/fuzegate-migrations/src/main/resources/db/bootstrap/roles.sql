-- FuzeGate PostgreSQL bootstrap (ADR-0002 item 6). Run once per database by a superuser.
--
-- Creates one login role per trusted component plus the migration role, WITHOUT passwords.
-- Passwords are set separately from uncommitted secrets (deploy/compose/postgres/10-bootstrap.sh,
-- or the test fixture). Idempotent. Must be executable over plain JDBC (no psql meta-commands).
--
-- Roles:
--   fuzegate_migrator   owns the fuzegate schema; used only by the Flyway migration job
--   fuzegate_broker     broker runtime role
--   fuzegate_executor   executor runtime role
--   fuzegate_supervisor supervisor (kill path) runtime role, separate pool and credentials
--   fuzegate_control    control plane runtime role (approvals, task administration; Phase 7)
--   fuzegate_evidence   evidence exporter: reads the journal, records signed checkpoints (Phase 14)
--   fuzegate_privacy    reviewed evidence-payload erasure workflow (Phase 14)
--   fuzegate_tenant_provisioner trusted ENV-LOCAL tenant configuration writer (ADR-0025)
--   fuzegate_tenant_attestor separate ENV-LOCAL custody/identity verifier (ADR-0025)
-- Further roles are added by the phases that need them. Re-running this file on an
-- existing database adds roles that are missing, so it must be run before newer migrations.

DO $$
DECLARE
  role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY['fuzegate_migrator', 'fuzegate_broker', 'fuzegate_executor', 'fuzegate_supervisor', 'fuzegate_control',
                                   'fuzegate_evidence', 'fuzegate_privacy',
                                   'fuzegate_tenant_provisioner', 'fuzegate_tenant_attestor'] LOOP
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = role_name) THEN
      EXECUTE format(
        'CREATE ROLE %I LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS',
        role_name);
    END IF;
  END LOOP;
END
$$;

DO $$
BEGIN
  EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
  EXECUTE format(
    'GRANT CONNECT ON DATABASE %I TO fuzegate_migrator, fuzegate_broker, fuzegate_executor, fuzegate_supervisor, fuzegate_control, fuzegate_evidence, fuzegate_privacy, fuzegate_tenant_provisioner, fuzegate_tenant_attestor',
    current_database());
END
$$;

-- The kill path's reserved database capacity (Phase 11, ADR-0016): the supervisor may use the
-- connection slots PostgreSQL keeps back from ordinary roles (the server's reserved_connections
-- setting), so exhausting the ordinary slots cannot lock it out. Granted with INHERIT because the
-- roles are NOINHERIT by default.
GRANT pg_use_reserved_connections TO fuzegate_supervisor WITH INHERIT TRUE;

-- Nothing may be created in the public schema.
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS fuzegate AUTHORIZATION fuzegate_migrator;
REVOKE ALL ON SCHEMA fuzegate FROM PUBLIC;
