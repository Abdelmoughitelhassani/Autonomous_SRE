-- Extensions used by the whole platform.
CREATE EXTENSION IF NOT EXISTS pg_stat_statements;
CREATE EXTENSION IF NOT EXISTS pgcrypto;  -- gen_random_uuid()

-- One schema per service.  Services only see their own schema (search_path +
-- grants); cross-service data only travels through HTTP APIs or events.
CREATE SCHEMA IF NOT EXISTS orders    AUTHORIZATION orders_svc;
CREATE SCHEMA IF NOT EXISTS payments  AUTHORIZATION payments_svc;
CREATE SCHEMA IF NOT EXISTS inventory AUTHORIZATION inventory_svc;

-- Read-only visibility for monitoring / future investigation agents.
GRANT USAGE ON SCHEMA orders, payments, inventory TO sre_readonly;
ALTER DEFAULT PRIVILEGES FOR ROLE orders_svc    IN SCHEMA orders    GRANT SELECT ON TABLES TO sre_readonly;
ALTER DEFAULT PRIVILEGES FOR ROLE payments_svc  IN SCHEMA payments  GRANT SELECT ON TABLES TO sre_readonly;
ALTER DEFAULT PRIVILEGES FOR ROLE inventory_svc IN SCHEMA inventory GRANT SELECT ON TABLES TO sre_readonly;
