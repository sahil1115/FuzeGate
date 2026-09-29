#!/bin/sh
# Synthetic provider database (TEST FIXTURE). Runs once on first initialization of an empty data
# volume, after 10-bootstrap.sh. The provider gets its own role and database; FuzeGate roles cannot
# connect to it, and the provider role cannot connect to the FuzeGate database.
set -e

: "${FUZEGATE_PROVIDER_DB_PASSWORD:?missing; run: python scripts/dev.py secrets}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v provider_pw="$FUZEGATE_PROVIDER_DB_PASSWORD" <<'SQL'
CREATE ROLE provider_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS
  PASSWORD :'provider_pw';
CREATE DATABASE fuzegate_provider OWNER provider_app;
SQL

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname fuzegate_provider <<'SQL'
REVOKE ALL ON DATABASE fuzegate_provider FROM PUBLIC;
GRANT CONNECT ON DATABASE fuzegate_provider TO provider_app;
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA provider AUTHORIZATION provider_app;
SQL
