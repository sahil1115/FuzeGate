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
-- Further roles (evidence writer, control) are added by the phases that need them.

DO $$
DECLARE
  role_name text;
BEGIN
  FOREACH role_name IN ARRAY ARRAY['fuzegate_migrator', 'fuzegate_broker', 'fuzegate_executor', 'fuzegate_supervisor'] LOOP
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
    'GRANT CONNECT ON DATABASE %I TO fuzegate_migrator, fuzegate_broker, fuzegate_executor, fuzegate_supervisor',
    current_database());
END
$$;

-- Nothing may be created in the public schema.
REVOKE ALL ON SCHEMA public FROM PUBLIC;

CREATE SCHEMA IF NOT EXISTS fuzegate AUTHORIZATION fuzegate_migrator;
REVOKE ALL ON SCHEMA fuzegate FROM PUBLIC;
