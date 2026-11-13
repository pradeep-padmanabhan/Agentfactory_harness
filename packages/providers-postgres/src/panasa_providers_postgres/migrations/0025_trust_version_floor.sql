-- 0025 trust version floor (D16-C K2-F1, approved 2026-11-12 for LOCAL design and testing;
-- revised 2026-11-13 BEFORE any persistent activation: privilege separation and a controlled
-- emergency reset). GATED: applied only by `panasa-db migrate --activate trust_version_floor`,
-- on disposable databases. Additive. Independent of 0024. Trust v2 stays disconnected.
--
-- The CUSTOMER-CONTROLLED, DURABLE, MONOTONIC floor under the operator-assertion trust
-- document version, per tenant and environment, in the customer's own database.
--
-- Principals:
-- * Workloads (runtime and Decision Authority logins) can only READ the floor state and the
--   revoked trust-root key ids of their own tenant. They can never raise, lower or reset it.
-- * A TRUST-UPDATE principal is a plain login that security administration registers for
--   exactly ONE tenant and environment (register_trust_updater). It is the only principal that
--   can raise the floor, only for that scope, only upwards, and never with a revoked root. It
--   verifies the signed document itself before raising (the database cannot verify
--   signatures). It has no other privilege: no table, no signing key, no bootstrap trust.
-- * Security administration resets the floor only through a TWO-PERSON procedure: one
--   security administrator requests (reason, category, compromised root key ids), a DIFFERENT
--   one approves within 24 hours. Approval revokes the compromised roots (irreversibly), may not
--   go below any version raised by a root that stays trusted (no silent reactivation of older
--   trust), and leaves the floor AWAITING A NEW DOCUMENT: workloads accept nothing until the
--   trust-update principal raises a new verified document above the reset value (fail closed
--   on incomplete recovery).
-- * History, root revocations and requests are append-only evidence (triggers refuse UPDATE
--   and DELETE of history and revocations for everyone, including the owner).

CREATE TABLE panasa.trust_version_floors (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    environment text NOT NULL CHECK (environment IN ('production', 'development', 'test')),
    floor_version bigint NOT NULL CHECK (floor_version >= 0),
    document_digest text CHECK (document_digest IS NULL OR document_digest ~ '^[0-9a-f]{64}$'),
    state text NOT NULL DEFAULT 'normal' CHECK (state IN ('normal', 'awaiting_new_document')),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, environment)
);
CREATE TABLE panasa.trust_version_floor_history (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL,
    environment text NOT NULL,
    action text NOT NULL CHECK (action IN ('raised', 'reset_requested', 'reset_approved',
                                           'root_revoked', 'updater_registered')),
    from_version bigint,
    to_version bigint,
    document_digest text,
    root_key_id text,
    request_id text,
    actor text NOT NULL,
    reason text,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE panasa.trust_updaters (
    role_name name PRIMARY KEY,
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    environment text NOT NULL CHECK (environment IN ('production', 'development', 'test')),
    registered_by text NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
CREATE TABLE panasa.trust_root_revocations (
    tenant_id text NOT NULL,
    environment text NOT NULL,
    key_id text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    request_id text NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, environment, key_id)
);
CREATE TABLE panasa.trust_floor_reset_requests (
    request_id text PRIMARY KEY,
    tenant_id text NOT NULL,
    environment text NOT NULL,
    target_version bigint NOT NULL CHECK (target_version >= 0),
    category text NOT NULL CHECK (category IN ('root_compromise', 'operational')),
    compromised_key_ids text[] NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500),
    requested_by text NOT NULL,
    requested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    approved_by text,
    approved_at timestamptz,
    CHECK ((category = 'root_compromise') = (cardinality(compromised_key_ids) > 0))
);

DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['trust_version_floors', 'trust_version_floor_history',
                             'trust_updaters', 'trust_root_revocations',
                             'trust_floor_reset_requests'] LOOP
        EXECUTE format('ALTER TABLE panasa.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE panasa.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY owner_all ON panasa.%I FOR ALL TO panasa_migrator '
                       'USING (true) WITH CHECK (true)', t);
        EXECUTE format('CREATE POLICY secadmin_read ON panasa.%I FOR SELECT TO panasa_secadmin '
                       'USING (true)', t);
        EXECUTE format('REVOKE ALL ON panasa.%I FROM PUBLIC', t);
        EXECUTE format('GRANT SELECT ON panasa.%I TO panasa_secadmin', t);
    END LOOP;
END
$rls$;

CREATE FUNCTION panasa._append_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    RAISE EXCEPTION 'append-only evidence: % refused', TG_OP;
END
$$;
REVOKE ALL ON FUNCTION panasa._append_only() FROM PUBLIC;
CREATE TRIGGER history_append_only BEFORE UPDATE OR DELETE ON panasa.trust_version_floor_history
    FOR EACH ROW EXECUTE FUNCTION panasa._append_only();
CREATE TRIGGER revocations_append_only BEFORE UPDATE OR DELETE ON panasa.trust_root_revocations
    FOR EACH ROW EXECUTE FUNCTION panasa._append_only();

CREATE FUNCTION panasa._is_secadmin() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$ SELECT pg_catalog.pg_has_role(session_user, 'panasa_secadmin', 'MEMBER') $$;
REVOKE ALL ON FUNCTION panasa._is_secadmin() FROM PUBLIC;

-- --- workloads: read only, own tenant ------------------------------------------------------

CREATE FUNCTION panasa.trust_floor_state(p_environment text)
    RETURNS TABLE (floor_version bigint, document_digest text, state text, revoked_roots text[])
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
BEGIN
    IF tenant IS NULL OR tenant IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'tenant binding failed';
    END IF;
    RETURN QUERY SELECT coalesce(f.floor_version, 0), f.document_digest,
                        coalesce(f.state, 'normal'),
                        ARRAY(SELECT r.key_id FROM panasa.trust_root_revocations r
                              WHERE r.tenant_id = tenant AND r.environment = p_environment
                              ORDER BY r.key_id)
        FROM (SELECT 1) AS one
        LEFT JOIN panasa.trust_version_floors f
          ON f.tenant_id = tenant AND f.environment = p_environment;
END
$$;

-- --- the trust-update principal ------------------------------------------------------------

CREATE FUNCTION panasa._updater_scope(OUT tenant text, OUT environment text)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
BEGIN
    SELECT u.tenant_id, u.environment INTO tenant, environment
        FROM panasa.trust_updaters u WHERE u.role_name = session_user;
    IF tenant IS NULL THEN
        RAISE EXCEPTION 'not a registered trust-update principal';
    END IF;
END
$$;
REVOKE ALL ON FUNCTION panasa._updater_scope() FROM PUBLIC;

-- The updater's own view: its scope's floor state and revoked roots (to refuse before raising).
CREATE FUNCTION panasa.trust_updater_view()
    RETURNS TABLE (tenant_id text, environment text, floor_version bigint, document_digest text,
                   state text, revoked_roots text[])
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    scope record;
BEGIN
    SELECT * INTO scope FROM panasa._updater_scope();
    RETURN QUERY SELECT scope.tenant, scope.environment, coalesce(f.floor_version, 0),
                        f.document_digest, coalesce(f.state, 'normal'),
                        ARRAY(SELECT r.key_id FROM panasa.trust_root_revocations r
                              WHERE r.tenant_id = scope.tenant
                                AND r.environment = scope.environment ORDER BY r.key_id)
        FROM (SELECT 1) AS one
        LEFT JOIN panasa.trust_version_floors f
          ON f.tenant_id = scope.tenant AND f.environment = scope.environment;
END
$$;

-- Raise to a document the updater VERIFIED. 'raised' | 'unchanged' | 'below_floor' |
-- 'conflict' | 'root_revoked' | 'not_above_reset'. Only for the updater's own scope.
CREATE FUNCTION panasa.raise_trust_floor(p_tenant text, p_environment text, p_version bigint,
                                         p_digest text, p_root_key_id text)
    RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    scope record;
    current_row panasa.trust_version_floors%ROWTYPE;
BEGIN
    SELECT * INTO scope FROM panasa._updater_scope();
    IF (scope.tenant, scope.environment) IS DISTINCT FROM (p_tenant, p_environment) THEN
        RAISE EXCEPTION 'outside the trust-update principal''s scope';
    END IF;
    IF p_version IS NULL OR p_version < 1 OR p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$'
       OR p_root_key_id IS NULL THEN
        RAISE EXCEPTION 'invalid trust floor request';
    END IF;
    IF EXISTS (SELECT 1 FROM panasa.trust_root_revocations r WHERE r.tenant_id = p_tenant
               AND r.environment = p_environment AND r.key_id = p_root_key_id) THEN
        RETURN 'root_revoked';
    END IF;
    INSERT INTO panasa.trust_version_floors (tenant_id, environment, floor_version)
        VALUES (p_tenant, p_environment, 0) ON CONFLICT DO NOTHING;
    SELECT * INTO current_row FROM panasa.trust_version_floors
        WHERE tenant_id = p_tenant AND environment = p_environment FOR UPDATE;
    IF current_row.state = 'awaiting_new_document' AND p_version <= current_row.floor_version THEN
        RETURN 'not_above_reset';
    END IF;
    IF p_version < current_row.floor_version THEN
        RETURN 'below_floor';
    END IF;
    IF p_version = current_row.floor_version THEN
        RETURN CASE WHEN current_row.document_digest = p_digest THEN 'unchanged'
                    ELSE 'conflict' END;
    END IF;
    UPDATE panasa.trust_version_floors
        SET floor_version = p_version, document_digest = p_digest, state = 'normal',
            changed_at = clock_timestamp()
        WHERE tenant_id = p_tenant AND environment = p_environment;
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action,
        from_version, to_version, document_digest, root_key_id, actor)
        VALUES (p_tenant, p_environment, 'raised', current_row.floor_version, p_version,
                p_digest, p_root_key_id, session_user);
    RETURN 'raised';
END
$$;

-- --- security administration ---------------------------------------------------------------

-- Register a plain login as the trust-update principal for ONE tenant and environment.
CREATE FUNCTION panasa.register_trust_updater(p_role name, p_tenant text, p_environment text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    r pg_catalog.pg_roles%ROWTYPE;
    g text;
BEGIN
    IF NOT panasa._is_secadmin() THEN
        RAISE EXCEPTION 'security administration only';
    END IF;
    SELECT * INTO r FROM pg_catalog.pg_roles WHERE rolname = p_role;
    IF NOT FOUND OR NOT r.rolcanlogin OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
       OR r.rolcreatedb OR r.rolreplication THEN
        RAISE EXCEPTION 'role is not a plain login role';
    END IF;
    FOREACH g IN ARRAY ARRAY['panasa_runtime', 'panasa_factory', 'panasa_decider',
                             'panasa_record_relay', 'panasa_secadmin', 'panasa_migrator',
                             'panasa_provisioner', 'panasa_ops'] LOOP
        IF pg_catalog.pg_has_role(p_role, g, 'MEMBER') THEN
            RAISE EXCEPTION 'a trust-update principal must hold no other workload role';
        END IF;
    END LOOP;
    IF EXISTS (SELECT 1 FROM panasa.tenant_roles t WHERE t.role_name = p_role) THEN
        RAISE EXCEPTION 'a trust-update principal must not be a tenant workload login';
    END IF;
    INSERT INTO panasa.trust_updaters (role_name, tenant_id, environment, registered_by)
        VALUES (p_role, p_tenant, p_environment, session_user);
    -- USAGE on the schema is name lookup only (no data); the two functions are its whole
    -- capability. CONNECT on the database is granted by provisioning, never here.
    EXECUTE format('GRANT USAGE ON SCHEMA panasa TO %I', p_role);
    EXECUTE format('GRANT EXECUTE ON FUNCTION panasa.raise_trust_floor(text, text, bigint, '
                   'text, text) TO %I', p_role);
    EXECUTE format('GRANT EXECUTE ON FUNCTION panasa.trust_updater_view() TO %I', p_role);
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action, actor,
        reason) VALUES (p_tenant, p_environment, 'updater_registered', session_user, p_role);
END
$$;

-- Step 1 of 2: request a reset. Returns the request id.
CREATE FUNCTION panasa.request_trust_floor_reset(p_tenant text, p_environment text,
    p_target_version bigint, p_category text, p_compromised_key_ids text[], p_reason text)
    RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    request text := 'tfr-' || md5(random()::text || clock_timestamp()::text);
BEGIN
    IF NOT panasa._is_secadmin() THEN
        RAISE EXCEPTION 'security administration only';
    END IF;
    INSERT INTO panasa.trust_floor_reset_requests (request_id, tenant_id, environment,
        target_version, category, compromised_key_ids, reason, requested_by)
        VALUES (request, p_tenant, p_environment, p_target_version, p_category,
                coalesce(p_compromised_key_ids, '{}'), p_reason, session_user);
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action, to_version,
        request_id, actor, reason)
        VALUES (p_tenant, p_environment, 'reset_requested', p_target_version, request,
                session_user, p_reason);
    RETURN request;
END
$$;

-- Step 2 of 2: a DIFFERENT security administrator approves within 24 hours.
CREATE FUNCTION panasa.approve_trust_floor_reset(p_request_id text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    q panasa.trust_floor_reset_requests%ROWTYPE;
    k text;
    previous bigint;
    still_trusted bigint;
BEGIN
    IF NOT panasa._is_secadmin() THEN
        RAISE EXCEPTION 'security administration only';
    END IF;
    SELECT * INTO q FROM panasa.trust_floor_reset_requests
        WHERE request_id = p_request_id FOR UPDATE;
    IF NOT FOUND OR q.approved_at IS NOT NULL THEN
        RAISE EXCEPTION 'no pending reset request';
    END IF;
    IF q.requested_by = session_user THEN
        RAISE EXCEPTION 'independent approval required: the requester cannot approve';
    END IF;
    IF clock_timestamp() > q.requested_at + interval '24 hours' THEN
        RAISE EXCEPTION 'reset request expired';
    END IF;
    FOREACH k IN ARRAY q.compromised_key_ids LOOP
        INSERT INTO panasa.trust_root_revocations (tenant_id, environment, key_id, request_id)
            VALUES (q.tenant_id, q.environment, k, q.request_id) ON CONFLICT DO NOTHING;
        INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action,
            root_key_id, request_id, actor, reason)
            VALUES (q.tenant_id, q.environment, 'root_revoked', k, q.request_id, session_user,
                    q.reason);
    END LOOP;
    -- no silent reactivation: never below a version raised by a root that stays trusted
    SELECT max(h.to_version) INTO still_trusted FROM panasa.trust_version_floor_history h
        WHERE h.tenant_id = q.tenant_id AND h.environment = q.environment AND h.action = 'raised'
          AND NOT EXISTS (SELECT 1 FROM panasa.trust_root_revocations r
                          WHERE r.tenant_id = h.tenant_id AND r.environment = h.environment
                            AND r.key_id = h.root_key_id);
    IF q.target_version < coalesce(still_trusted, 0) THEN
        RAISE EXCEPTION 'reset target below a version still trusted (would reactivate older trust)';
    END IF;
    SELECT floor_version INTO previous FROM panasa.trust_version_floors
        WHERE tenant_id = q.tenant_id AND environment = q.environment FOR UPDATE;
    INSERT INTO panasa.trust_version_floors (tenant_id, environment, floor_version, state)
        VALUES (q.tenant_id, q.environment, q.target_version, 'awaiting_new_document')
        ON CONFLICT (tenant_id, environment)
        DO UPDATE SET floor_version = EXCLUDED.floor_version, document_digest = NULL,
                      state = 'awaiting_new_document', changed_at = clock_timestamp();
    UPDATE panasa.trust_floor_reset_requests SET approved_by = session_user,
        approved_at = clock_timestamp() WHERE request_id = q.request_id;
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action,
        from_version, to_version, request_id, actor, reason)
        VALUES (q.tenant_id, q.environment, 'reset_approved', previous, q.target_version,
                q.request_id, session_user, q.reason);
END
$$;

REVOKE ALL ON FUNCTION panasa.trust_floor_state(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.trust_updater_view() FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.raise_trust_floor(text, text, bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.register_trust_updater(name, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.request_trust_floor_reset(text, text, bigint, text, text[], text)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.approve_trust_floor_reset(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.trust_floor_state(text) TO panasa_runtime, panasa_decider;
GRANT EXECUTE ON FUNCTION panasa.register_trust_updater(name, text, text) TO panasa_secadmin;
GRANT EXECUTE ON FUNCTION panasa.request_trust_floor_reset(text, text, bigint, text, text[],
    text) TO panasa_secadmin;
GRANT EXECUTE ON FUNCTION panasa.approve_trust_floor_reset(text) TO panasa_secadmin;
