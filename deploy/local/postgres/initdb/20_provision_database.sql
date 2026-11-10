-- Database-level provisioning for one Panasa database (run by the bootstrap superuser /
-- the platform administrator, once per database). Roles are cluster-level: 10_roles.sh.
-- The integration tests run this same file to provision isolated test databases.

DO $provision$
BEGIN
    EXECUTE format('REVOKE ALL ON DATABASE %I FROM PUBLIC', current_database());
    -- Tenant login roles connect through their privilege group (inherited CONNECT);
    -- nobody gets TEMPORARY (no temporary objects or pg_temp functions for tenants).
    EXECUTE format(
        'GRANT CONNECT ON DATABASE %I TO panasa_migrator, panasa_factory, panasa_runtime, '
        'panasa_ops, panasa_provisioner, panasa_decider, panasa_secadmin, panasa_record_relay',
        current_database()
    );
    -- The migration role creates (and therefore owns) the panasa schema.
    EXECUTE format('GRANT CREATE ON DATABASE %I TO panasa_migrator', current_database());
END
$provision$;

REVOKE ALL ON SCHEMA public FROM PUBLIC;

-- Extensions live in their own schema: application roles get USAGE on it, never CREATE,
-- and nothing can be created in public.
CREATE SCHEMA IF NOT EXISTS extensions;
REVOKE ALL ON SCHEMA extensions FROM PUBLIC;
GRANT USAGE ON SCHEMA extensions TO panasa_migrator, panasa_factory, panasa_runtime, panasa_ops;
-- Built-in procedural language: tenants never create functions (no CREATE on any schema).
REVOKE USAGE ON LANGUAGE plpgsql FROM PUBLIC;
GRANT USAGE ON LANGUAGE plpgsql TO panasa_migrator;
CREATE EXTENSION IF NOT EXISTS vector WITH SCHEMA extensions;
CREATE EXTENSION IF NOT EXISTS pg_stat_statements WITH SCHEMA extensions;
