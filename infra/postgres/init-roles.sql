-- Sanad Control Plane — PostgreSQL 17 Initialization & Least-Privilege Role Separation
-- Enforces MASTER_BLUEPRINT Section 4.3:
--   1. Extensions: pgvector & pgcrypto
--   2. 13 isolated vertical module schemas
--   3. Separated roles: app_migrator (DDL), app_runtime (DML only, STRICT NOBYPASSRLS), app_worker

CREATE EXTENSION IF NOT EXISTS vector;
CREATE EXTENSION IF NOT EXISTS pgcrypto;

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_migrator') THEN
        CREATE ROLE app_migrator LOGIN PASSWORD 'CHANGE_ME_LOCAL_DEV_MIGRATOR'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_runtime') THEN
        CREATE ROLE app_runtime LOGIN PASSWORD 'CHANGE_ME_LOCAL_DEV_RUNTIME'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;

    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'app_worker') THEN
        CREATE ROLE app_worker LOGIN PASSWORD 'CHANGE_ME_LOCAL_DEV_WORKER'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$$;

-- Create all 13 isolated vertical module schemas owned by app_migrator
CREATE SCHEMA IF NOT EXISTS tenancy AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS iam     AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS agents  AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS dir     AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS act     AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS net     AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS fw      AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS vault   AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS assess  AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS ai      AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS notify  AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS report  AUTHORIZATION app_migrator;
CREATE SCHEMA IF NOT EXISTS audit   AUTHORIZATION app_migrator;

-- Revoke public create on public schema and grant strictly scoped DML to app_runtime & app_worker
REVOKE CREATE ON SCHEMA public FROM PUBLIC;

DO $$
DECLARE
    s text;
    schemas text[] := ARRAY[
        'tenancy', 'iam', 'agents', 'dir', 'act', 'net',
        'fw', 'vault', 'assess', 'ai', 'notify', 'report', 'audit'
    ];
BEGIN
    FOREACH s IN ARRAY schemas LOOP
        EXECUTE format('GRANT USAGE ON SCHEMA %I TO app_runtime, app_worker;', s);
        EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE app_migrator IN SCHEMA %I GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO app_runtime, app_worker;', s);
        EXECUTE format('ALTER DEFAULT PRIVILEGES FOR ROLE app_migrator IN SCHEMA %I GRANT USAGE, SELECT ON SEQUENCES TO app_runtime, app_worker;', s);
    END LOOP;
END
$$;
