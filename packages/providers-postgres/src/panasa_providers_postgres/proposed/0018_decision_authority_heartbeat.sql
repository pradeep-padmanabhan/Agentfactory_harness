-- 0018 Decision Authority liveness, written ONLY by the tenant's own decider login
-- (D16-C D-B; additive). The global contract migration (0019) refuses to apply unless every
-- tenant has a recent heartbeat: proof, held by the database, that a process holding that
-- tenant's DECIDER credential is running against this database. A runtime or Factory login
-- cannot write it, and nobody can choose its time: panasa.decision_authority_heartbeat()
-- records clock_timestamp() for the caller's own tenant.

CREATE TABLE panasa.decision_authority_heartbeats (
    tenant_id text PRIMARY KEY CHECK (tenant_id <> ''),
    seen_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    login name NOT NULL
);
ALTER TABLE panasa.decision_authority_heartbeats ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.decision_authority_heartbeats FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_read ON panasa.decision_authority_heartbeats FOR SELECT TO panasa_factory
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY secadmin_read ON panasa.decision_authority_heartbeats FOR SELECT TO panasa_secadmin
    USING (true);
CREATE POLICY owner_read ON panasa.decision_authority_heartbeats FOR SELECT TO panasa_migrator
    USING (true);
-- the owner writes only inside the heartbeat function, called by a decider login
CREATE POLICY decider_beat_insert ON panasa.decision_authority_heartbeats
    FOR INSERT TO panasa_migrator
    WITH CHECK (tenant_id = panasa.session_tenant() AND panasa.session_workload() = 'decider');
CREATE POLICY decider_beat_update ON panasa.decision_authority_heartbeats
    FOR UPDATE TO panasa_migrator
    USING (tenant_id = panasa.session_tenant() AND panasa.session_workload() = 'decider')
    WITH CHECK (tenant_id = panasa.session_tenant() AND panasa.session_workload() = 'decider');
GRANT SELECT ON panasa.decision_authority_heartbeats TO panasa_factory, panasa_secadmin;

CREATE FUNCTION panasa.decision_authority_heartbeat() RETURNS timestamptz
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
    seen timestamptz := clock_timestamp();
BEGIN
    IF tenant IS NULL OR panasa.session_workload() IS DISTINCT FROM 'decider' THEN
        RAISE EXCEPTION 'only a tenant''s decision-authority login records its heartbeat'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    INSERT INTO panasa.decision_authority_heartbeats (tenant_id, seen_at, login)
        VALUES (tenant, seen, session_user)
        ON CONFLICT (tenant_id) DO UPDATE SET seen_at = excluded.seen_at, login = excluded.login;
    RETURN seen;
END
$$;
REVOKE ALL ON FUNCTION panasa.decision_authority_heartbeat() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.decision_authority_heartbeat() TO panasa_decider;
