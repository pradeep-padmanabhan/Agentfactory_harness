-- 0001 foundation: verify the platform, lock down the panasa schema.
-- Runs as panasa_migrator (owner of the panasa schema). Roles, database-level privileges
-- and extensions are provisioned outside the migrations (deploy/local/postgres/initdb,
-- or the VPC infrastructure) because they need elevated rights.

DO $verify$
DECLARE
    pgvector text;
    location text;
BEGIN
    IF current_setting('server_version_num')::integer < 170000 THEN
        RAISE EXCEPTION 'PostgreSQL 17 or later is required';
    END IF;
    SELECT e.extversion, n.nspname INTO pgvector, location
    FROM pg_extension e JOIN pg_namespace n ON n.oid = e.extnamespace
    WHERE e.extname = 'vector';
    IF pgvector IS NULL THEN
        RAISE EXCEPTION 'the pgvector extension is not installed';
    END IF;
    IF location <> 'extensions' THEN
        RAISE EXCEPTION 'pgvector must be installed in the extensions schema';
    END IF;
    IF string_to_array(pgvector, '.')::integer[] < ARRAY[0, 8, 0] THEN
        RAISE EXCEPTION 'pgvector % is older than 0.8.0', pgvector;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panasa_factory')
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panasa_runtime')
       OR NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panasa_ops') THEN
        RAISE EXCEPTION 'the application roles are not provisioned';
    END IF;
END
$verify$;

REVOKE ALL ON SCHEMA panasa FROM PUBLIC;
GRANT USAGE ON SCHEMA panasa TO panasa_factory, panasa_runtime, panasa_ops;
REVOKE ALL ON panasa.schema_migrations FROM PUBLIC;
GRANT SELECT ON panasa.schema_migrations TO panasa_factory, panasa_runtime, panasa_ops;

-- Nothing created later by the migration role is reachable unless a migration grants it.
ALTER DEFAULT PRIVILEGES IN SCHEMA panasa REVOKE ALL ON TABLES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA panasa REVOKE ALL ON SEQUENCES FROM PUBLIC;
ALTER DEFAULT PRIVILEGES IN SCHEMA panasa REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC;
