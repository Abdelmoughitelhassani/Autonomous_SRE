#!/usr/bin/env bash
# Runs once, on first database initialisation (docker-entrypoint-initdb.d).
# Creates least-privilege roles: one per service schema plus a read-only role
# used by postgres_exporter today and by investigation agents later.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<-EOSQL
    CREATE ROLE orders_svc    LOGIN PASSWORD '${ORDERS_DB_PASSWORD}';
    CREATE ROLE payments_svc  LOGIN PASSWORD '${PAYMENTS_DB_PASSWORD}';
    CREATE ROLE inventory_svc LOGIN PASSWORD '${INVENTORY_DB_PASSWORD}';
    CREATE ROLE sre_readonly  LOGIN PASSWORD '${READONLY_DB_PASSWORD}';
    GRANT pg_monitor TO sre_readonly;
    GRANT pg_read_all_stats TO sre_readonly;
    ALTER ROLE orders_svc    SET search_path = orders, public;
    ALTER ROLE payments_svc  SET search_path = payments, public;
    ALTER ROLE inventory_svc SET search_path = inventory, public;
EOSQL
