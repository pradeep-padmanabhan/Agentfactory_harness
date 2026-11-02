-- 0017 the Decision Authority reads approved agent versions (D16-C D-B, Phase 2; additive).
--
-- 1. A resolution's assertion carries an agent version (claim ``v``) that a reconciliation
--    item does not record. The Decision Authority binds it to a version the FACTORY has
--    approved for the agent (``approved_agents``, written only by the Factory), never to
--    the caller's word. Read-only, tenant-isolated like every other decider read.
GRANT SELECT ON panasa.approved_agents TO panasa_decider;
ALTER POLICY tenant_isolation ON panasa.approved_agents
    TO panasa_factory, panasa_runtime, panasa_decider;

-- 2. The global contract migration is 0018 (not 0017 as first planned), so the downgrade
--    rule of set_decision_enforcement keys on the contract migration's NAME, not a version
--    number. Otherwise identical to 0016.
CREATE OR REPLACE FUNCTION panasa.set_decision_enforcement(p_tenant text, p_target text, p_reason text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    current_state text;
BEGIN
    IF p_reason IS NULL OR length(p_reason) NOT BETWEEN 10 AND 500 THEN
        RAISE EXCEPTION 'a state change needs a reason (10-500 characters)'
            USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM panasa.tenant_roles t WHERE t.tenant_id = p_tenant) THEN
        RAISE EXCEPTION 'unknown tenant' USING ERRCODE = 'no_data_found';
    END IF;
    -- EXCLUSIVE: waits for in-flight decisions of this tenant; later ones see the new state
    PERFORM pg_catalog.pg_advisory_xact_lock(72001, pg_catalog.hashtext(p_tenant));
    SELECT e.state INTO current_state FROM panasa.decision_enforcement e
        WHERE e.tenant_id = p_tenant;
    current_state := coalesce(current_state, 'runtime_recorded');
    IF current_state = 'runtime_recorded' AND p_target = 'authority_enabled' THEN
        IF NOT EXISTS (SELECT 1 FROM panasa.tenant_roles t
                       WHERE t.tenant_id = p_tenant AND t.kind = 'decider') THEN
            RAISE EXCEPTION 'the tenant has no decision-authority login'
                USING ERRCODE = 'check_violation';
        END IF;
        PERFORM pg_catalog.set_config('panasa.snapshot_tenant', p_tenant, true);
        INSERT INTO panasa.legacy_unevidenced_decisions (tenant_id, agent_id, action, resource)
            SELECT r.tenant_id, r.agent_id, 'hitl.decide', r.review_id FROM panasa.reviews r
            WHERE r.tenant_id = p_tenant
              AND (r.decision_token IS NOT NULL OR r.status IN ('approved', 'rejected'))
              AND NOT EXISTS (SELECT 1 FROM panasa.operator_decision_evidence e
                              WHERE e.tenant_id = r.tenant_id AND e.agent_id = r.agent_id
                                AND e.action = 'hitl.decide' AND e.resource = r.review_id)
            ON CONFLICT DO NOTHING;
        INSERT INTO panasa.legacy_unevidenced_decisions (tenant_id, agent_id, action, resource)
            SELECT i.tenant_id, i.agent_id, 'reconciliation.resolve', i.item_id
            FROM panasa.reconciliation_items i
            WHERE i.tenant_id = p_tenant AND i.resolution IS NOT NULL
              AND NOT EXISTS (SELECT 1 FROM panasa.operator_decision_evidence e
                              WHERE e.tenant_id = i.tenant_id AND e.agent_id = i.agent_id
                                AND e.action = 'reconciliation.resolve'
                                AND e.resource = i.item_id)
            ON CONFLICT DO NOTHING;
        PERFORM pg_catalog.set_config('panasa.snapshot_tenant', '', true);
    ELSIF current_state = 'authority_enabled' AND p_target = 'authority_enforced' THEN
        NULL;
    ELSIF current_state = 'authority_enabled' AND p_target = 'runtime_recorded' THEN
        IF EXISTS (SELECT 1 FROM panasa.schema_migrations m
                   WHERE m.name = 'decision_authority_contract') THEN
            RAISE EXCEPTION 'a downgrade is refused once the decision-authority contract migration is applied'
                USING ERRCODE = 'check_violation';
        END IF;
        RAISE WARNING 'SECURITY: decision enforcement of tenant % DOWNGRADED to runtime_recorded',
            p_tenant;
    ELSE
        RAISE EXCEPTION 'enforcement transition % -> % refused', current_state, p_target
            USING ERRCODE = 'check_violation';
    END IF;
    INSERT INTO panasa.decision_enforcement_history
        (tenant_id, from_state, to_state, changed_by, reason)
        VALUES (p_tenant, current_state, p_target, session_user, p_reason);
    INSERT INTO panasa.decision_enforcement (tenant_id, state, changed_by, reason)
        VALUES (p_tenant, p_target, session_user, p_reason)
        ON CONFLICT (tenant_id) DO UPDATE SET state = excluded.state,
            changed_at = clock_timestamp(), changed_by = excluded.changed_by,
            reason = excluded.reason;
END
$$;
REVOKE ALL ON FUNCTION panasa.set_decision_enforcement(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.set_decision_enforcement(text, text, text) TO panasa_secadmin;
