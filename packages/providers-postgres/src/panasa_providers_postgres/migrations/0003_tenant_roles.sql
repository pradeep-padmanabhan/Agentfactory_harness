-- 0003 tenant-bound database roles (D16-C decision 1).
--
-- The tenant boundary is the AUTHENTICATED database login, not a session variable:
--   * every tenant workload logs in with its OWN role (panasa_provisioner creates it);
--   * panasa.tenant_roles maps that login role to exactly one tenant; nobody but the
--     migration role (owner) and the registration function can read or change it;
--   * panasa.session_tenant() resolves session_user (which a non-superuser cannot change:
--     tenant roles have SET FALSE on their group and SET SESSION AUTHORIZATION needs
--     superuser) through that mapping;
--   * every tenant policy requires tenant_id = session_tenant() AND = app.tenant_id: the
--     application setting is now defence in depth only, and can only NARROW access.
-- A compromised tenant runtime running arbitrary SQL with its own credential therefore
-- cannot read, change or insert another tenant's rows (tests/test_tenant_isolation.py).

CREATE TABLE panasa.tenant_roles (
    role_name name PRIMARY KEY,
    tenant_id text NOT NULL CHECK (tenant_id <> '' AND length(tenant_id) <= 128),
    kind text NOT NULL CHECK (kind IN ('factory', 'runtime')),
    created_at timestamptz NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, kind, role_name)
);
REVOKE ALL ON panasa.tenant_roles FROM PUBLIC;

CREATE FUNCTION panasa.session_tenant() RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
    SET search_path = pg_catalog
    AS $$ SELECT tenant_id FROM panasa.tenant_roles WHERE role_name = session_user $$;
REVOKE ALL ON FUNCTION panasa.session_tenant() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.session_tenant() TO panasa_factory, panasa_runtime;

-- Registration: only the provisioner, and only for a role that is safe to bind.
CREATE FUNCTION panasa.register_tenant_role(role_name name, tenant text, workload text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    r pg_catalog.pg_roles%ROWTYPE;
    expected name := CASE workload WHEN 'factory' THEN 'panasa_factory'
                                   WHEN 'runtime' THEN 'panasa_runtime' END;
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
    IF pg_catalog.pg_has_role(role_name, 'panasa_ops', 'MEMBER')
       OR pg_catalog.pg_has_role(role_name, 'panasa_migrator', 'MEMBER')
       OR pg_catalog.pg_has_role(role_name, 'panasa_provisioner', 'MEMBER')
       OR pg_catalog.pg_has_role(role_name,
            CASE workload WHEN 'factory' THEN 'panasa_runtime' ELSE 'panasa_factory' END,
            'MEMBER') THEN
        RAISE EXCEPTION 'role holds privileges beyond its workload';
    END IF;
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
GRANT USAGE ON SCHEMA panasa TO panasa_provisioner;  -- functions only: no table privilege
REVOKE ALL ON FUNCTION panasa.register_tenant_role(name, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.register_tenant_role(name, text, text) TO panasa_provisioner;

CREATE FUNCTION panasa.unregister_tenant_role(role_name name) RETURNS void
    LANGUAGE sql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$ DELETE FROM panasa.tenant_roles WHERE tenant_roles.role_name = unregister_tenant_role.role_name $$;
REVOKE ALL ON FUNCTION panasa.unregister_tenant_role(name) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.unregister_tenant_role(name) TO panasa_provisioner;

-- Tenant policies: bound to the login role's tenant (initplan: evaluated once per query).
DROP POLICY tenant_isolation ON panasa.knowledge_bases;
DROP POLICY tenant_isolation ON panasa.kb_documents;
DROP POLICY tenant_isolation ON panasa.kb_chunks;
DROP POLICY tenant_isolation ON panasa.kb_object_tombstones;

CREATE POLICY tenant_isolation ON panasa.knowledge_bases
    TO panasa_factory, panasa_runtime
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON panasa.kb_documents
    TO panasa_factory
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON panasa.kb_chunks
    TO panasa_factory, panasa_runtime
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON panasa.kb_object_tombstones
    TO panasa_factory
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
