-- 0028 Audit evidence export role and run-state index (D16F F7.2, P1-7 / F72-D4; approved
-- 2026-11-26 for PREPARATION AND TESTING ON DISPOSABLE DATABASES ONLY). GATED: applied only by
-- `panasa-db migrate --activate audit_evidence_export`, on disposable databases. Never applied
-- to a persistent database without separate approval. Additive. Independent of 0019 and
-- 0024-0027. The runtime does not depend on it: every F7.2 code path works without it.
--
-- * panasa_audit_exporter is a NOLOGIN group created by cluster bootstrap
--   (initdb/10_roles.sh, or deploy/local/postgres/add_audit_exporter_role.sql on an existing
--   cluster). Each tenant's exporter login inherits it and is bound to its tenant like every
--   other tenant login (kind 'exporter').
-- * It may only READ its own tenant's audit chain: SELECT on audit_events and
--   audit_chain_heads under row-level security with the same tenant condition as the runtime
--   (session tenant AND app.tenant_id). No INSERT, UPDATE or DELETE anywhere, no other table,
--   no BYPASSRLS, no function that writes. The runtime's and the Factory's privileges are
--   unchanged: the runtime keeps appending through panasa.append_audit_event only.
-- * checkpoints_saved_at: (tenant_id, agent_id, created_at) for the recovery sweeps and the
--   terminal-state sweep (``PgStateProvider.run_ids`` / ``run_states`` filter on created_at
--   per tenant and agent). Measured before/after in the F7.2 evidence.

DO $exporter$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'panasa_audit_exporter'
                   AND NOT rolcanlogin AND NOT rolsuper AND NOT rolbypassrls
                   AND NOT rolcreaterole AND NOT rolcreatedb) THEN
        RAISE EXCEPTION 'cluster bootstrap must create the NOLOGIN group panasa_audit_exporter';
    END IF;
END
$exporter$;

-- 1. The exporter as a tenant workload.
ALTER TABLE panasa.tenant_roles DROP CONSTRAINT tenant_roles_kind_check;
ALTER TABLE panasa.tenant_roles ADD CONSTRAINT tenant_roles_kind_check
    CHECK (kind IN ('factory', 'runtime', 'decider', 'relay', 'exporter'));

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
                                   WHEN 'relay' THEN 'panasa_record_relay'
                                   WHEN 'exporter' THEN 'panasa_audit_exporter' END;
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
                                 'panasa_record_relay', 'panasa_audit_exporter',
                                 'panasa_secadmin', 'panasa_ops', 'panasa_migrator',
                                 'panasa_provisioner']::name[] LOOP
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

-- 2. What the exporter needs and nothing more: the schema, its own tenant binding, the schema
-- ledger (to refuse an incompatible database) and READ access to its tenant's audit chain.
GRANT USAGE ON SCHEMA panasa TO panasa_audit_exporter;
GRANT SELECT ON panasa.schema_migrations TO panasa_audit_exporter;
GRANT EXECUTE ON FUNCTION panasa.session_tenant() TO panasa_audit_exporter;

GRANT SELECT ON panasa.audit_events TO panasa_audit_exporter;
CREATE POLICY exporter_read ON panasa.audit_events FOR SELECT TO panasa_audit_exporter
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));

GRANT SELECT ON panasa.audit_chain_heads TO panasa_audit_exporter;
CREATE POLICY exporter_read ON panasa.audit_chain_heads FOR SELECT TO panasa_audit_exporter
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));

-- 3. The run-state sweeps' index.
CREATE INDEX checkpoints_saved_at ON panasa.checkpoints (tenant_id, agent_id, created_at);
