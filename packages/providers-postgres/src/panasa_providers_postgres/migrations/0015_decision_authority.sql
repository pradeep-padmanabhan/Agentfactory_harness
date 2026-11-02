-- 0015 the Decision Authority's database principal (D16-C D-B, FR-1/FR-2; additive).
--
-- panasa_decider is a NOLOGIN group created by cluster bootstrap (initdb/10_roles.sh). Each
-- tenant's Decision Authority logs in with its OWN role (pt_<digest>_decider), registered
-- here like the Factory and runtime logins. The group reads what a decision depends on and
-- writes ONLY decision columns, nonces, evidence and (through append_audit_event) the
-- decision's audit event. Nothing is revoked from the runtime here: that is per tenant
-- (0016, decision_enforcement) and then global (0017).

-- 1. A third tenant workload kind. A login belongs to exactly one workload group and to no
--    administrative group (panasa_secadmin included).
ALTER TABLE panasa.tenant_roles DROP CONSTRAINT tenant_roles_kind_check;
ALTER TABLE panasa.tenant_roles ADD CONSTRAINT tenant_roles_kind_check
    CHECK (kind IN ('factory', 'runtime', 'decider'));

CREATE OR REPLACE FUNCTION panasa.register_tenant_role(role_name name, tenant text, workload text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    r pg_catalog.pg_roles%ROWTYPE;
    expected name := CASE workload WHEN 'factory' THEN 'panasa_factory'
                                   WHEN 'runtime' THEN 'panasa_runtime'
                                   WHEN 'decider' THEN 'panasa_decider' END;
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

-- 2. Schema access and the two shared functions.
GRANT USAGE ON SCHEMA panasa TO panasa_decider, panasa_secadmin;
GRANT SELECT ON panasa.schema_migrations TO panasa_decider, panasa_secadmin;
GRANT EXECUTE ON FUNCTION panasa.session_tenant() TO panasa_decider;
GRANT EXECUTE ON FUNCTION panasa.append_audit_event(text) TO panasa_decider;

-- 3. Read what a decision depends on; write only the decision columns.
GRANT SELECT ON panasa.reviews, panasa.reconciliation_items, panasa.tool_attempts,
    panasa.business_operations, panasa.operator_assertion_nonces,
    panasa.operator_decision_evidence TO panasa_decider;
GRANT UPDATE (status, decided_at, decided_by, decision_token) ON panasa.reviews
    TO panasa_decider;
GRANT UPDATE (resolution, resolved_by, resolved_at) ON panasa.reconciliation_items
    TO panasa_decider;
GRANT UPDATE (state, failure_class, last_failure) ON panasa.tool_attempts
    TO panasa_decider;  -- the D-3 fence of a resolution
GRANT UPDATE (state, settled_at) ON panasa.business_operations TO panasa_decider;
GRANT INSERT, DELETE ON panasa.operator_assertion_nonces TO panasa_decider;
GRANT INSERT (tenant_id, agent_id, issuer, nonce, action, resource, subject, decision, key_id,
              assertion)
    ON panasa.operator_decision_evidence TO panasa_decider;
GRANT SELECT (tenant_id, user_id, agent_id, version) ON panasa.review_grants
    TO panasa_decider;

-- 4. Tenant isolation: the same FORCE'd policies, extended to the decider.
ALTER POLICY tenant_isolation ON panasa.reviews
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.reconciliation_items
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.tool_attempts
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.business_operations
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.operator_decision_evidence
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.operator_assertion_nonces
    TO panasa_runtime, panasa_decider;
CREATE POLICY prune_only_long_expired_decider ON panasa.operator_assertion_nonces
    AS RESTRICTIVE FOR DELETE TO panasa_decider
    USING (expires_at < clock_timestamp() - interval '1 hour');
CREATE POLICY decider_read ON panasa.review_grants FOR SELECT TO panasa_decider
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
