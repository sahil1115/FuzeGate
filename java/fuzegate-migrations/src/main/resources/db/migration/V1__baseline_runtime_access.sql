-- FuzeGate V1 (Phase 1): baseline only. No application tables yet; contracts and state arrive in
-- Phase 2+. Runs as fuzegate_migrator, which owns schema "fuzegate" (see db/bootstrap/roles.sql).
--
-- Runtime roles may use the schema and read the migration history (for readiness checks) but may
-- not create objects. Table privileges are granted explicitly, per table, by later migrations.

GRANT USAGE ON SCHEMA fuzegate TO fuzegate_broker, fuzegate_executor, fuzegate_supervisor;

GRANT SELECT ON TABLE fuzegate.flyway_schema_history
  TO fuzegate_broker, fuzegate_executor, fuzegate_supervisor;
