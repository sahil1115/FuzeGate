#!/bin/sh
# FuzeGate local PostgreSQL bootstrap. The postgres image runs this once, on first initialization of
# an empty data volume. It creates the component roles (db/bootstrap/roles.sql) and then sets their
# passwords from the uncommitted .env, via psql variables so values are never echoed.
set -e

: "${FUZEGATE_DB_MIGRATOR_PASSWORD:?missing; run: python scripts/dev.py secrets}"
: "${FUZEGATE_DB_BROKER_PASSWORD:?missing; run: python scripts/dev.py secrets}"
: "${FUZEGATE_DB_EXECUTOR_PASSWORD:?missing; run: python scripts/dev.py secrets}"
: "${FUZEGATE_DB_SUPERVISOR_PASSWORD:?missing; run: python scripts/dev.py secrets}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" --file /fuzegate/roles.sql

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
  -v migrator_pw="$FUZEGATE_DB_MIGRATOR_PASSWORD" \
  -v broker_pw="$FUZEGATE_DB_BROKER_PASSWORD" \
  -v executor_pw="$FUZEGATE_DB_EXECUTOR_PASSWORD" \
  -v supervisor_pw="$FUZEGATE_DB_SUPERVISOR_PASSWORD" <<'SQL'
ALTER ROLE fuzegate_migrator PASSWORD :'migrator_pw';
ALTER ROLE fuzegate_broker PASSWORD :'broker_pw';
ALTER ROLE fuzegate_executor PASSWORD :'executor_pw';
ALTER ROLE fuzegate_supervisor PASSWORD :'supervisor_pw';
SQL
