-- 0022 the customer approval relay and signed activation revocations (D16-C D3, 2026-11-10;
-- design D16C_DB_0021_PREFLIGHT_F4_INGESTION.md Part D, D16C_DB_0022_RELAY_REVOCATION.md).
--
-- * panasa_record_relay is a NOLOGIN group created by cluster bootstrap (initdb/10_roles.sh,
--   or deploy/local/postgres/add_record_relay_role.sql on an existing cluster). Each tenant's
--   relay login (pt_<digest>_relay) inherits it and is bound to its tenant like every other
--   tenant login.
-- * The relay is now the ONLY writer of customer approvals: it may INSERT (never read, update
--   or delete) its own tenant's activation records and revocations. The Factory's INSERT on
--   activation_records is revoked (it keeps SELECT). The relay verifies every signature
--   before inserting, but trust never comes from the database: the Decision Authority
--   re-verifies every record and revocation with its own trust file at decision time.
-- * activation_revocations is append-only for every application role; the decider reads it.
--   A verified revocation stops the activation it names (by activation digest) from
--   authorising work that ran at or after its effective_from.

DO $relay$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'panasa_record_relay'
                   AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls) THEN
        RAISE EXCEPTION 'cluster bootstrap must create the NOLOGIN group panasa_record_relay';
    END IF;
END
$relay$;

-- 1. The relay as a tenant workload.
ALTER TABLE panasa.tenant_roles DROP CONSTRAINT tenant_roles_kind_check;
ALTER TABLE panasa.tenant_roles ADD CONSTRAINT tenant_roles_kind_check
    CHECK (kind IN ('factory', 'runtime', 'decider', 'relay'));

CREATE OR REPLACE FUNCTION panasa.register_tenant_role(role_name name, tenant text, workload text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    r pg_catalog.pg_roles%ROWTYPE;
    expected name := CASE workload WHEN 'factory' THEN 'panasa_factory'
                                   WHEN 'runtime' THEN 'panasa_runtime'
                                   WHEN 'decider' THEN 'panasa_decider'
                                   WHEN 'relay' THEN 'panasa_record_relay' END;
    other name;
BEGIN
    IF expected IS NULL THEN
        RAISE EXCEPTION 'unknown workload kind';
    END IF;
    SELECT * INTO r FROM pg_catalog.pg_roles WHERE rolname = role_name;
    IF NOT FOUND OR NOT r.rolcanlogin OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
       OR r.rolcreatedb OR r.rolreplication THEN
        RAISE EXCEPTION 'role is not a plain login role';
    END IF;
    IF NOT pg_catalog.pg_has_role(role_name, expected, 'USAGE') THEN
        RAISE EXCEPTION 'role does not inherit the % privileges', expected;
    END IF;
    FOREACH other IN ARRAY ARRAY['panasa_factory', 'panasa_runtime', 'panasa_decider',
                                 'panasa_record_relay', 'panasa_secadmin', 'panasa_ops',
                                 'panasa_migrator', 'panasa_provisioner']::name[] LOOP
        IF other <> expected AND pg_catalog.pg_has_role(role_name, other, 'MEMBER') THEN
            RAISE EXCEPTION 'role holds privileges beyond its workload';
        END IF;
    END LOOP;
    -- Idempotent for the SAME binding; a role is never re-bound to another tenant or kind.
    IF EXISTS (SELECT 1 FROM panasa.tenant_roles t WHERE t.role_name = register_tenant_role.role_name) THEN
        IF NOT EXISTS (SELECT 1 FROM panasa.tenant_roles t
                       WHERE t.role_name = register_tenant_role.role_name
                         AND t.tenant_id = tenant AND t.kind = workload) THEN
            RAISE EXCEPTION 'role is already bound to another tenant or workload';
        END IF;
        RETURN;
    END IF;
    INSERT INTO panasa.tenant_roles (role_name, tenant_id, kind)
        VALUES (register_tenant_role.role_name, tenant, workload);
END
$$;
REVOKE ALL ON FUNCTION panasa.register_tenant_role(name, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.register_tenant_role(name, text, text) TO panasa_provisioner;

-- 2. What the relay needs and nothing more: the schema, its own tenant binding, the schema
-- ledger (to refuse an incompatible database) and its tenant's audit chain.
GRANT USAGE ON SCHEMA panasa TO panasa_record_relay;
GRANT SELECT ON panasa.schema_migrations TO panasa_record_relay;
GRANT EXECUTE ON FUNCTION panasa.session_tenant() TO panasa_record_relay;
GRANT EXECUTE ON FUNCTION panasa.append_audit_event(text) TO panasa_record_relay;

-- 3. Activation records: the relay is the only writer.
REVOKE INSERT ON panasa.activation_records FROM panasa_factory;
GRANT INSERT ON panasa.activation_records TO panasa_record_relay;
CREATE POLICY relay_insert ON panasa.activation_records FOR INSERT TO panasa_record_relay
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));

-- 4. Signed activation revocations (append-only).
CREATE TABLE panasa.activation_revocations (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL CHECK (version >= 1),
    environment text NOT NULL CHECK (environment IN ('production', 'development', 'test')),
    activation_digest text NOT NULL CHECK (activation_digest ~ '^[0-9a-f]{64}$'),
    revocation_digest text NOT NULL CHECK (revocation_digest ~ '^[0-9a-f]{64}$'),
    signed_revocation text NOT NULL CHECK (length(signed_revocation) <= 16384),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, version, revocation_digest)
);
ALTER TABLE panasa.activation_revocations ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.activation_revocations FORCE ROW LEVEL SECURITY;
CREATE POLICY relay_insert ON panasa.activation_revocations FOR INSERT TO panasa_record_relay
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY decider_read ON panasa.activation_revocations FOR SELECT TO panasa_decider
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON panasa.activation_revocations FROM PUBLIC;
GRANT INSERT ON panasa.activation_revocations TO panasa_record_relay;
GRANT SELECT ON panasa.activation_revocations TO panasa_decider;
