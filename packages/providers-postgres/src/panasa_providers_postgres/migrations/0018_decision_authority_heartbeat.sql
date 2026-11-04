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

-- Readiness, per tenant, from database facts only (one source of truth: the global contract's
-- precondition and `panasa-db readiness` both use it). A tenant is READY when its enforcement
-- is authority_enforced, its decider login exists, can log in and inherits panasa_decider, and
-- a heartbeat recorded BY that login (not by any earlier or other login) is younger than
-- p_window, measured in database time. Fail closed: no row, no login, no heartbeat, or a
-- heartbeat from a login that is no longer usable is NOT ready.
CREATE FUNCTION panasa.decision_authority_readiness(p_window interval DEFAULT interval '5 minutes')
    RETURNS TABLE (tenant_id text, enforcement text, decider_login_usable boolean,
                   heartbeat_age interval, ready boolean, reason text)
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
    WITH tenants AS (SELECT DISTINCT t.tenant_id FROM panasa.tenant_roles t),
    usable AS (  -- decider logins that exist, can log in and inherit panasa_decider
        SELECT d.tenant_id, d.role_name FROM panasa.tenant_roles d
        JOIN pg_catalog.pg_roles l ON l.rolname = d.role_name
        WHERE d.kind = 'decider' AND l.rolcanlogin
          AND pg_catalog.pg_has_role(d.role_name, 'panasa_decider', 'USAGE')
    ),
    facts AS (
        SELECT r.tenant_id,
               coalesce(e.state, 'runtime_recorded') AS enforcement,
               EXISTS (SELECT 1 FROM usable u WHERE u.tenant_id = r.tenant_id)
                   AS decider_login_usable,
               -- only a beat from THIS tenant's own, still-usable decider login counts
               CASE WHEN EXISTS (SELECT 1 FROM usable u
                                 WHERE u.tenant_id = r.tenant_id AND u.role_name = h.login)
                    THEN clock_timestamp() - h.seen_at END AS heartbeat_age
        FROM tenants r
        LEFT JOIN panasa.decision_enforcement e ON e.tenant_id = r.tenant_id
        LEFT JOIN panasa.decision_authority_heartbeats h ON h.tenant_id = r.tenant_id
    )
    SELECT f.tenant_id, f.enforcement, f.decider_login_usable, f.heartbeat_age,
           x.reason IS NULL, x.reason
    FROM facts f,
    LATERAL (SELECT CASE
        WHEN f.enforcement <> 'authority_enforced' THEN 'enforcement is ' || f.enforcement
        WHEN NOT f.decider_login_usable THEN 'no usable decision-authority login'
        WHEN f.heartbeat_age IS NULL OR f.heartbeat_age >= p_window
            THEN 'no decision-authority heartbeat in the last '
                 || pg_catalog.floor(pg_catalog.date_part('epoch', p_window))::bigint || ' seconds'
    END AS reason) x
    ORDER BY f.tenant_id
$$;
REVOKE ALL ON FUNCTION panasa.decision_authority_readiness(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.decision_authority_readiness(interval) TO panasa_secadmin;
