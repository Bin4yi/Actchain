-- =============================================================================
-- Bootstrap least-privilege PostgreSQL roles BEFORE Flyway migrations run.
--
-- Role separation:
--   1. actchain_migrator : Owns schemas/tables and runs Flyway DDL migrations.
--   2. actchain_app      : Runtime application role (NOSUPERUSER, NOBYPASSRLS).
--                          Every query MUST pass through RLS policies bound to
--                          current_setting('app.current_tenant', true).
-- =============================================================================

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'actchain_migrator') THEN
        CREATE ROLE actchain_migrator
            LOGIN
            PASSWORD 'actchain_migrator_dev'
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'actchain_app') THEN
        CREATE ROLE actchain_app
            LOGIN
            PASSWORD 'actchain_app_dev'
            NOSUPERUSER
            NOCREATEDB
            NOCREATEROLE
            NOREPLICATION
            NOBYPASSRLS;
    END IF;
END
$$;

GRANT CONNECT ON DATABASE actchain TO actchain_migrator, actchain_app;
GRANT CREATE, USAGE ON SCHEMA public TO actchain_migrator;
GRANT USAGE ON SCHEMA public TO actchain_app;
