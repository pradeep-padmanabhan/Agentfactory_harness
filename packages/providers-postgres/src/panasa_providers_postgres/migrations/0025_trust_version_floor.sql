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
--   and DELETE of history and revocations for everyone; NOT superuser-proof: a superuser can
--   disable triggers, hence the external audit export below).
--
-- Revised 2026-11-13 (K2-E2 closure, still before any persistent activation):
-- * F1 a pending reset can be CANCELLED (reason, actor, time) by an in-scope security
--   administrator; an approved reset is never reversed. Cancel and approve lock the same row.
-- * F2 at most ONE active (pending) reset per tenant and environment: a partial unique index;
--   stale pending requests are marked expired inside the requesting transaction.
-- * F3 every history row is chained (sha256 over the previous digest and the row) into a
--   durable OUTBOX that a separately registered exporter delivers to a customer-owned
--   immutable store and acknowledges. Failure policy: a reset cannot be APPROVED until its
--   request is acknowledged, and the floor cannot leave the post-reset state until the
--   approval and revocations are acknowledged.
-- * F4 reset operations need an INDIVIDUAL administrator: a login registered by customer
--   identity provisioning (panasa_provisioner, never security administration itself) to
--   exactly one person, with IdP subject, MFA method and tenant/environment scope. Shared
--   bootstrap logins are never registrable; requester and approver must be different PEOPLE.
--   Every history row records the person, client address and server process id.
-- * N1 (2026-11-13) the reset functions are granted to each registered INDIVIDUAL login, never
--   to the panasa_secadmin group (whose shared bootstrap login inherits nothing).
-- * F4a (2026-11-13) registration needs a reference to a SIGNED customer IdP assertion verified
--   by provisioning (security_admin_identity): its id and sha256, a fresh authentication time
--   (at most 15 minutes old) and an MFA method mapped from the assertion. Each assertion is
--   used once (replay refused); one IdP subject is one person with at most one active login.
--   The database still cannot verify the signature itself: the evidence is the retained
--   assertion and the IdP's sign-in log, correlated by assertion id.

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
                                           'root_revoked', 'updater_registered',
                                           'reset_cancelled', 'reset_expired',
                                           'admin_registered', 'admin_deregistered',
                                           'exporter_registered')),
    from_version bigint,
    to_version bigint,
    document_digest text,
    root_key_id text,
    request_id text,
    actor text NOT NULL,
    reason text,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    actor_person text,
    client_addr inet,
    backend_pid integer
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
    status text NOT NULL DEFAULT 'pending'
        CHECK (status IN ('pending', 'approved', 'cancelled', 'expired')),
    requested_by_person text NOT NULL,
    approved_by_person text,
    cancelled_by text,
    cancelled_by_person text,
    cancelled_at timestamptz,
    cancel_reason text CHECK (cancel_reason IS NULL OR length(cancel_reason) BETWEEN 10 AND 500),
    expired_at timestamptz,
    CHECK ((category = 'root_compromise') = (cardinality(compromised_key_ids) > 0)),
    CHECK ((status = 'approved') = (approved_at IS NOT NULL)),
    CHECK ((status = 'cancelled') = (cancelled_at IS NOT NULL))
);
-- F2: at most one ACTIVE reset per tenant and environment, enforced by the database.
CREATE UNIQUE INDEX trust_floor_one_active_reset ON panasa.trust_floor_reset_requests
    (tenant_id, environment) WHERE status = 'pending';

-- F4: individual security administrators (customer identity governance).
CREATE TABLE panasa.trust_security_admins (
    login name PRIMARY KEY,
    person_id text NOT NULL CHECK (person_id ~ '^[A-Za-z0-9][A-Za-z0-9._@-]{2,127}$'),
    idp_issuer text NOT NULL CHECK (length(idp_issuer) BETWEEN 3 AND 256),
    idp_subject text NOT NULL CHECK (length(idp_subject) BETWEEN 1 AND 256),
    mfa_method text NOT NULL CHECK (mfa_method IN ('webauthn', 'totp', 'smartcard', 'push')),
    mfa_verified_at timestamptz NOT NULL,
    registered_by text NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    deregistered_at timestamptz
);
-- one ACTIVE login per person: one person can never hold two approving identities
CREATE UNIQUE INDEX trust_security_admin_one_login ON panasa.trust_security_admins (person_id)
    WHERE deregistered_at IS NULL;
-- F4a: one ACTIVE login per IdP identity (a subject is never two "people")
CREATE UNIQUE INDEX trust_security_admin_one_subject
    ON panasa.trust_security_admins (idp_issuer, idp_subject) WHERE deregistered_at IS NULL;
-- F4a: every registration call cites one signed IdP assertion, used once (append-only).
CREATE TABLE panasa.trust_identity_assertions (
    idp_issuer text NOT NULL,
    assertion_id text NOT NULL CHECK (length(assertion_id) BETWEEN 8 AND 256),
    assertion_sha256 text NOT NULL CHECK (assertion_sha256 ~ '^[0-9a-f]{64}$'),
    idp_subject text NOT NULL,
    login name NOT NULL,
    tenant_id text NOT NULL,
    environment text NOT NULL,
    auth_time timestamptz NOT NULL,
    used_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    used_by text NOT NULL,
    PRIMARY KEY (idp_issuer, assertion_id)
);
CREATE TABLE panasa.trust_security_admin_scopes (
    login name NOT NULL REFERENCES panasa.trust_security_admins (login),
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    environment text NOT NULL CHECK (environment IN ('production', 'development', 'test')),
    PRIMARY KEY (login, tenant_id, environment)
);

-- F3: the durable, chained outbox of every history row, and its exporter principals.
CREATE TABLE panasa.trust_audit_outbox (
    seq bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tenant_id text NOT NULL,
    environment text NOT NULL,
    history_id bigint NOT NULL UNIQUE,
    action text NOT NULL,
    request_id text,
    body text NOT NULL,
    prev_digest text CHECK (prev_digest IS NULL OR prev_digest ~ '^[0-9a-f]{64}$'),
    digest text NOT NULL CHECK (digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    acknowledged_at timestamptz,
    receipt text CHECK (receipt IS NULL OR length(receipt) BETWEEN 1 AND 512),
    acknowledged_by text,
    CHECK ((acknowledged_at IS NULL) = (receipt IS NULL))
);
CREATE INDEX trust_audit_outbox_pending ON panasa.trust_audit_outbox (seq)
    WHERE acknowledged_at IS NULL;
CREATE TABLE panasa.trust_audit_exporters (
    role_name name PRIMARY KEY,
    registered_by text NOT NULL,
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp()
);

DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['trust_version_floors', 'trust_version_floor_history',
                             'trust_updaters', 'trust_root_revocations',
                             'trust_floor_reset_requests', 'trust_security_admins',
                             'trust_security_admin_scopes', 'trust_audit_outbox',
                             'trust_audit_exporters', 'trust_identity_assertions'] LOOP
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
CREATE TRIGGER assertions_append_only BEFORE UPDATE OR DELETE ON panasa.trust_identity_assertions
    FOR EACH ROW EXECUTE FUNCTION panasa._append_only();

-- A finished reset request is immutable; a pending one changes only by one transition.
CREATE FUNCTION panasa._reset_request_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'append-only evidence: DELETE refused';
    END IF;
    IF OLD.status <> 'pending' THEN
        RAISE EXCEPTION 'a finished reset request can never change (it was %)', OLD.status;
    END IF;
    IF (NEW.request_id, NEW.tenant_id, NEW.environment, NEW.target_version, NEW.category,
        NEW.compromised_key_ids, NEW.reason, NEW.requested_by, NEW.requested_at,
        NEW.requested_by_person)
       IS DISTINCT FROM
       (OLD.request_id, OLD.tenant_id, OLD.environment, OLD.target_version, OLD.category,
        OLD.compromised_key_ids, OLD.reason, OLD.requested_by, OLD.requested_at,
        OLD.requested_by_person) THEN
        RAISE EXCEPTION 'reset request fields are immutable';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION panasa._reset_request_guard() FROM PUBLIC;
CREATE TRIGGER reset_requests_guard BEFORE UPDATE OR DELETE ON panasa.trust_floor_reset_requests
    FOR EACH ROW EXECUTE FUNCTION panasa._reset_request_guard();

-- Authentication evidence on every history row (who, as which person, from where, since when).
CREATE FUNCTION panasa._history_identity() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
BEGIN
    SELECT a.person_id INTO NEW.actor_person FROM panasa.trust_security_admins a
        WHERE a.login = session_user AND a.deregistered_at IS NULL;
    NEW.client_addr := pg_catalog.inet_client_addr();
    -- the server process id links this row to the server's own connection/authentication log
    -- (log_connections, a customer control); the session's start time is not visible here
    NEW.backend_pid := pg_catalog.pg_backend_pid();
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION panasa._history_identity() FROM PUBLIC;
CREATE TRIGGER history_identity BEFORE INSERT ON panasa.trust_version_floor_history
    FOR EACH ROW EXECUTE FUNCTION panasa._history_identity();

-- F3: chain every history row into the outbox in the SAME transaction (durable by commit).
CREATE FUNCTION panasa._history_outbox() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    prev text;
    payload text := pg_catalog.to_jsonb(NEW)::text;
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtext('panasa.trust_audit:' || NEW.tenant_id || '/' || NEW.environment));
    SELECT o.digest INTO prev FROM panasa.trust_audit_outbox o
        WHERE o.tenant_id = NEW.tenant_id AND o.environment = NEW.environment
        ORDER BY o.seq DESC LIMIT 1;
    INSERT INTO panasa.trust_audit_outbox (tenant_id, environment, history_id, action,
        request_id, body, prev_digest, digest)
        VALUES (NEW.tenant_id, NEW.environment, NEW.id, NEW.action, NEW.request_id, payload,
                prev, pg_catalog.encode(pg_catalog.sha256(
                    pg_catalog.convert_to(coalesce(prev, '') || payload, 'UTF8')), 'hex'));
    RETURN NULL;
END
$$;
REVOKE ALL ON FUNCTION panasa._history_outbox() FROM PUBLIC;
CREATE TRIGGER history_outbox AFTER INSERT ON panasa.trust_version_floor_history
    FOR EACH ROW EXECUTE FUNCTION panasa._history_outbox();

-- The outbox is append-only except ONE acknowledgement per row (never undone or changed).
CREATE FUNCTION panasa._outbox_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF TG_OP = 'DELETE' THEN
        RAISE EXCEPTION 'append-only evidence: DELETE refused';
    END IF;
    IF OLD.acknowledged_at IS NOT NULL
       OR (NEW.seq, NEW.tenant_id, NEW.environment, NEW.history_id, NEW.action, NEW.request_id,
           NEW.body, NEW.prev_digest, NEW.digest, NEW.created_at)
          IS DISTINCT FROM
          (OLD.seq, OLD.tenant_id, OLD.environment, OLD.history_id, OLD.action, OLD.request_id,
           OLD.body, OLD.prev_digest, OLD.digest, OLD.created_at) THEN
        RAISE EXCEPTION 'outbox rows are immutable once written; acknowledged once only';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION panasa._outbox_guard() FROM PUBLIC;
CREATE TRIGGER outbox_guard BEFORE UPDATE OR DELETE ON panasa.trust_audit_outbox
    FOR EACH ROW EXECUTE FUNCTION panasa._outbox_guard();

CREATE FUNCTION panasa._is_secadmin() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$ SELECT pg_catalog.pg_has_role(session_user, 'panasa_secadmin', 'MEMBER') $$;
REVOKE ALL ON FUNCTION panasa._is_secadmin() FROM PUBLIC;

-- F4: the INDIVIDUAL administrator behind this session, for this scope; refuses otherwise.
CREATE FUNCTION panasa._secadmin_person(p_tenant text, p_environment text) RETURNS text
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    person text;
BEGIN
    IF NOT panasa._is_secadmin() THEN
        RAISE EXCEPTION 'security administration only';
    END IF;
    SELECT a.person_id INTO person FROM panasa.trust_security_admins a
        WHERE a.login = session_user AND a.deregistered_at IS NULL;
    IF person IS NULL THEN
        RAISE EXCEPTION 'not an individually registered security administrator';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM panasa.trust_security_admin_scopes c
                   WHERE c.login = session_user AND c.tenant_id = p_tenant
                     AND c.environment = p_environment) THEN
        RAISE EXCEPTION 'outside the security administrator''s tenant and environment';
    END IF;
    RETURN person;
END
$$;
REVOKE ALL ON FUNCTION panasa._secadmin_person(text, text) FROM PUBLIC;

CREATE FUNCTION panasa._is_provisioner() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$ SELECT session_user = 'panasa_provisioner' $$;
REVOKE ALL ON FUNCTION panasa._is_provisioner() FROM PUBLIC;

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
    -- F3 failure policy: recovery from a reset completes only once the reset's evidence
    -- (approval and revocations) has been acknowledged by the external immutable store.
    IF current_row.state = 'awaiting_new_document' AND EXISTS (
        SELECT 1 FROM panasa.trust_audit_outbox o
        WHERE o.tenant_id = p_tenant AND o.environment = p_environment
          AND o.acknowledged_at IS NULL
          AND o.action IN ('reset_requested', 'reset_approved', 'root_revoked')) THEN
        RETURN 'evidence_not_exported';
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
    PERFORM panasa._secadmin_person(p_tenant, p_environment);  -- F4: an individual, in scope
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
    IF EXISTS (SELECT 1 FROM panasa.trust_audit_exporters e WHERE e.role_name = p_role) THEN
        RAISE EXCEPTION 'a trust-update principal cannot also export audit';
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

-- F4: customer identity provisioning registers ONE login for ONE person, with IdP evidence and
-- a tenant/environment scope (call again to add a scope). Never security administration itself.
CREATE FUNCTION panasa.register_security_administrator(p_login name, p_person text,
    p_idp_issuer text, p_idp_subject text, p_mfa_method text, p_mfa_verified_at timestamptz,
    p_tenant text, p_environment text, p_assertion_id text, p_assertion_sha256 text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    r pg_catalog.pg_roles%ROWTYPE;
    existing panasa.trust_security_admins%ROWTYPE;
    g text;
BEGIN
    IF NOT panasa._is_provisioner() THEN
        RAISE EXCEPTION 'identity provisioning only';
    END IF;
    IF p_login IN ('panasa_secadmin_login') THEN
        RAISE EXCEPTION 'a shared bootstrap login can never be an individual administrator';
    END IF;
    SELECT * INTO r FROM pg_catalog.pg_roles WHERE rolname = p_login;
    IF NOT FOUND OR NOT r.rolcanlogin OR r.rolsuper OR r.rolbypassrls OR r.rolcreaterole
       OR r.rolcreatedb OR r.rolreplication THEN
        RAISE EXCEPTION 'role is not a plain login role';
    END IF;
    IF NOT pg_catalog.pg_has_role(p_login, 'panasa_secadmin', 'MEMBER') THEN
        RAISE EXCEPTION 'the login is not a member of security administration';
    END IF;
    FOREACH g IN ARRAY ARRAY['panasa_runtime', 'panasa_factory', 'panasa_decider',
                             'panasa_record_relay', 'panasa_migrator', 'panasa_provisioner',
                             'panasa_ops'] LOOP
        IF pg_catalog.pg_has_role(p_login, g, 'MEMBER') THEN
            RAISE EXCEPTION 'a security administrator must hold no workload or operations role';
        END IF;
    END LOOP;
    IF EXISTS (SELECT 1 FROM panasa.trust_updaters u WHERE u.role_name = p_login)
       OR EXISTS (SELECT 1 FROM panasa.trust_audit_exporters e WHERE e.role_name = p_login) THEN
        RAISE EXCEPTION 'a security administrator cannot also update trust or export audit';
    END IF;
    IF p_mfa_verified_at IS NULL OR p_mfa_verified_at > clock_timestamp() THEN
        RAISE EXCEPTION 'MFA verification evidence required';
    END IF;
    IF p_mfa_verified_at < clock_timestamp() - interval '15 minutes' THEN
        RAISE EXCEPTION 'the IdP authentication is not fresh (at most 15 minutes)';
    END IF;
    IF p_assertion_id IS NULL OR p_assertion_sha256 IS NULL
       OR p_assertion_sha256 !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'a verified IdP assertion reference is required';
    END IF;
    IF EXISTS (SELECT 1 FROM panasa.trust_security_admins a
               WHERE a.idp_issuer = p_idp_issuer AND a.idp_subject = p_idp_subject
                 AND a.deregistered_at IS NULL
                 AND (a.login <> p_login OR a.person_id <> p_person)) THEN
        RAISE EXCEPTION 'ambiguous identity: the IdP subject belongs to another login or person';
    END IF;
    SELECT * INTO existing FROM panasa.trust_security_admins a WHERE a.login = p_login FOR UPDATE;
    IF FOUND THEN
        IF existing.deregistered_at IS NOT NULL THEN
            RAISE EXCEPTION 'a deregistered login is never reused';
        END IF;
        IF existing.person_id <> p_person THEN
            RAISE EXCEPTION 'shared login refused: the login belongs to another person';
        END IF;
        IF existing.idp_issuer <> p_idp_issuer OR existing.idp_subject <> p_idp_subject THEN
            RAISE EXCEPTION 'ambiguous identity: the login is bound to another IdP subject';
        END IF;
    ELSE
        IF EXISTS (SELECT 1 FROM panasa.trust_security_admins a
                   WHERE a.person_id = p_person AND a.deregistered_at IS NULL) THEN
            RAISE EXCEPTION 'the person already holds a security-administration login';
        END IF;
        INSERT INTO panasa.trust_security_admins (login, person_id, idp_issuer, idp_subject,
            mfa_method, mfa_verified_at, registered_by)
            VALUES (p_login, p_person, p_idp_issuer, p_idp_subject, p_mfa_method,
                    p_mfa_verified_at, session_user);
    END IF;
    BEGIN
        INSERT INTO panasa.trust_identity_assertions (idp_issuer, assertion_id,
            assertion_sha256, idp_subject, login, tenant_id, environment, auth_time, used_by)
            VALUES (p_idp_issuer, p_assertion_id, p_assertion_sha256, p_idp_subject, p_login,
                    p_tenant, p_environment, p_mfa_verified_at, session_user);
    EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'the IdP assertion was already used (replay refused)';
    END;
    INSERT INTO panasa.trust_security_admin_scopes (login, tenant_id, environment)
        VALUES (p_login, p_tenant, p_environment) ON CONFLICT DO NOTHING;
    -- K2E2-N1: the reset capability is granted to the INDIVIDUAL login only, never to the
    -- panasa_secadmin group, so the shared bootstrap login (a group member) inherits nothing.
    EXECUTE format('GRANT EXECUTE ON FUNCTION panasa.request_trust_floor_reset(text, text, bigint, text, text[], text) TO %I', p_login);
    EXECUTE format('GRANT EXECUTE ON FUNCTION panasa.approve_trust_floor_reset(text) TO %I', p_login);
    EXECUTE format('GRANT EXECUTE ON FUNCTION panasa.cancel_trust_floor_reset(text, text) TO %I', p_login);
    EXECUTE format('GRANT EXECUTE ON FUNCTION panasa.register_trust_updater(name, text, text) TO %I', p_login);
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action, actor,
        reason) VALUES (p_tenant, p_environment, 'admin_registered', session_user,
                        p_login || ' as ' || p_person || ' assertion ' || p_assertion_id);
END
$$;

CREATE FUNCTION panasa.deregister_security_administrator(p_login name)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    c record;
BEGIN
    IF NOT panasa._is_provisioner() THEN
        RAISE EXCEPTION 'identity provisioning only';
    END IF;
    UPDATE panasa.trust_security_admins SET deregistered_at = clock_timestamp()
        WHERE login = p_login AND deregistered_at IS NULL;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no active security administrator with that login';
    END IF;
    -- K2E2-N1: the capability ends with the registration (the row check refuses it anyway).
    EXECUTE format('REVOKE EXECUTE ON FUNCTION panasa.request_trust_floor_reset(text, text, bigint, text, text[], text) FROM %I', p_login);
    EXECUTE format('REVOKE EXECUTE ON FUNCTION panasa.approve_trust_floor_reset(text) FROM %I', p_login);
    EXECUTE format('REVOKE EXECUTE ON FUNCTION panasa.cancel_trust_floor_reset(text, text) FROM %I', p_login);
    EXECUTE format('REVOKE EXECUTE ON FUNCTION panasa.register_trust_updater(name, text, text) FROM %I', p_login);
    FOR c IN SELECT * FROM panasa.trust_security_admin_scopes WHERE login = p_login LOOP
        INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action, actor,
            reason) VALUES (c.tenant_id, c.environment, 'admin_deregistered', session_user,
                            p_login);
    END LOOP;
END
$$;

-- Step 1 of 2: request a reset (F2: at most one active per tenant and environment).
CREATE FUNCTION panasa.request_trust_floor_reset(p_tenant text, p_environment text,
    p_target_version bigint, p_category text, p_compromised_key_ids text[], p_reason text)
    RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    request text := 'tfr-' || md5(random()::text || clock_timestamp()::text);
    person text := panasa._secadmin_person(p_tenant, p_environment);
    stale record;
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(
        pg_catalog.hashtext('panasa.trust_reset:' || p_tenant || '/' || p_environment));
    FOR stale IN SELECT * FROM panasa.trust_floor_reset_requests q
                 WHERE q.tenant_id = p_tenant AND q.environment = p_environment
                   AND q.status = 'pending'
                   AND q.requested_at + interval '24 hours' < clock_timestamp()
                 FOR UPDATE LOOP
        UPDATE panasa.trust_floor_reset_requests SET status = 'expired',
            expired_at = clock_timestamp() WHERE request_id = stale.request_id;
        INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action,
            request_id, actor, reason)
            VALUES (p_tenant, p_environment, 'reset_expired', stale.request_id, session_user,
                    'not approved within 24 hours');
    END LOOP;
    BEGIN
        INSERT INTO panasa.trust_floor_reset_requests (request_id, tenant_id, environment,
            target_version, category, compromised_key_ids, reason, requested_by,
            requested_by_person)
            VALUES (request, p_tenant, p_environment, p_target_version, p_category,
                    coalesce(p_compromised_key_ids, '{}'), p_reason, session_user, person);
    EXCEPTION WHEN unique_violation THEN
        RAISE EXCEPTION 'an active reset already exists for this tenant and environment';
    END;
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action, to_version,
        request_id, actor, reason)
        VALUES (p_tenant, p_environment, 'reset_requested', p_target_version, request,
                session_user, p_reason);
    RETURN request;
END
$$;

-- Cancel a PENDING reset (F1). Never an approved one: an executed reset is never reversed.
CREATE FUNCTION panasa.cancel_trust_floor_reset(p_request_id text, p_reason text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    q panasa.trust_floor_reset_requests%ROWTYPE;
    person text;
BEGIN
    IF NOT panasa._is_secadmin() THEN
        RAISE EXCEPTION 'security administration only';
    END IF;
    SELECT * INTO q FROM panasa.trust_floor_reset_requests
        WHERE request_id = p_request_id FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'no pending reset request';
    END IF;
    person := panasa._secadmin_person(q.tenant_id, q.environment);
    IF q.status = 'approved' THEN
        RAISE EXCEPTION 'an executed reset can never be cancelled or reversed';
    END IF;
    IF q.status <> 'pending' THEN
        RAISE EXCEPTION 'no pending reset request';
    END IF;
    IF p_reason IS NULL OR length(p_reason) NOT BETWEEN 10 AND 500 THEN
        RAISE EXCEPTION 'a cancellation reason (10 to 500 characters) is required';
    END IF;
    UPDATE panasa.trust_floor_reset_requests SET status = 'cancelled',
        cancelled_by = session_user, cancelled_by_person = person,
        cancelled_at = clock_timestamp(), cancel_reason = p_reason
        WHERE request_id = q.request_id;
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action,
        to_version, request_id, actor, reason)
        VALUES (q.tenant_id, q.environment, 'reset_cancelled', q.target_version, q.request_id,
                session_user, p_reason);
END
$$;

-- Step 2 of 2: a DIFFERENT PERSON approves within 24 hours, after the request's evidence was
-- acknowledged by the external immutable store (F3 failure policy).
CREATE FUNCTION panasa.approve_trust_floor_reset(p_request_id text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    q panasa.trust_floor_reset_requests%ROWTYPE;
    person text;
    k text;
    previous bigint;
    still_trusted bigint;
BEGIN
    IF NOT panasa._is_secadmin() THEN
        RAISE EXCEPTION 'security administration only';
    END IF;
    SELECT * INTO q FROM panasa.trust_floor_reset_requests
        WHERE request_id = p_request_id FOR UPDATE;
    IF NOT FOUND OR q.status <> 'pending' THEN
        RAISE EXCEPTION 'no pending reset request';
    END IF;
    person := panasa._secadmin_person(q.tenant_id, q.environment);
    IF q.requested_by = session_user OR q.requested_by_person = person THEN
        RAISE EXCEPTION 'independent approval required: the requester cannot approve';
    END IF;
    IF clock_timestamp() > q.requested_at + interval '24 hours' THEN
        RAISE EXCEPTION 'reset request expired';
    END IF;
    IF EXISTS (SELECT 1 FROM panasa.trust_audit_outbox o
               WHERE o.request_id = q.request_id AND o.action = 'reset_requested'
                 AND o.acknowledged_at IS NULL)
       OR NOT EXISTS (SELECT 1 FROM panasa.trust_audit_outbox o
                      WHERE o.request_id = q.request_id AND o.action = 'reset_requested') THEN
        RAISE EXCEPTION 'evidence_not_exported: the reset request is not yet acknowledged by '
                        'the external audit store';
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
    UPDATE panasa.trust_floor_reset_requests SET status = 'approved',
        approved_by = session_user, approved_by_person = person,
        approved_at = clock_timestamp() WHERE request_id = q.request_id;
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, action,
        from_version, to_version, request_id, actor, reason)
        VALUES (q.tenant_id, q.environment, 'reset_approved', previous, q.target_version,
                q.request_id, session_user, q.reason);
END
$$;

-- --- F3: the audit exporter -----------------------------------------------------------------

-- Customer provisioning registers a plain login as an exporter: it can only read pending outbox
-- rows and acknowledge their delivery (it owns no destination credential in the database).
CREATE FUNCTION panasa.register_trust_audit_exporter(p_role name)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    r pg_catalog.pg_roles%ROWTYPE;
    g text;
BEGIN
    IF NOT panasa._is_provisioner() THEN
        RAISE EXCEPTION 'identity provisioning only';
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
            RAISE EXCEPTION 'an exporter must hold no other role';
        END IF;
    END LOOP;
    IF EXISTS (SELECT 1 FROM panasa.trust_updaters u WHERE u.role_name = p_role) THEN
        RAISE EXCEPTION 'an exporter cannot also update trust';
    END IF;
    INSERT INTO panasa.trust_audit_exporters (role_name, registered_by)
        VALUES (p_role, session_user);
    EXECUTE format('GRANT USAGE ON SCHEMA panasa TO %I', p_role);
    EXECUTE format('GRANT EXECUTE ON FUNCTION panasa.trust_audit_pending(integer) TO %I', p_role);
    EXECUTE format('GRANT EXECUTE ON FUNCTION panasa.acknowledge_trust_audit(bigint, text, '
                   'text) TO %I', p_role);
END
$$;

CREATE FUNCTION panasa._is_exporter() RETURNS boolean
    LANGUAGE sql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$ SELECT EXISTS (SELECT 1 FROM panasa.trust_audit_exporters e
                         WHERE e.role_name = session_user) $$;
REVOKE ALL ON FUNCTION panasa._is_exporter() FROM PUBLIC;

-- Pending rows in delivery order (oldest first).
CREATE FUNCTION panasa.trust_audit_pending(p_limit integer)
    RETURNS TABLE (seq bigint, tenant_id text, environment text, action text, request_id text,
                   body text, prev_digest text, digest text, created_at timestamptz)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF NOT panasa._is_exporter() THEN
        RAISE EXCEPTION 'not a registered audit exporter';
    END IF;
    RETURN QUERY SELECT o.seq, o.tenant_id, o.environment, o.action, o.request_id, o.body,
                        o.prev_digest, o.digest, o.created_at
        FROM panasa.trust_audit_outbox o WHERE o.acknowledged_at IS NULL
        ORDER BY o.seq LIMIT least(greatest(p_limit, 1), 1000);
END
$$;

-- Acknowledge ONE delivered row, only with its exact digest. True: acknowledged now. False:
-- already acknowledged (an idempotent retry). Raises on a digest mismatch.
CREATE FUNCTION panasa.acknowledge_trust_audit(p_seq bigint, p_digest text, p_receipt text)
    RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    o panasa.trust_audit_outbox%ROWTYPE;
BEGIN
    IF NOT panasa._is_exporter() THEN
        RAISE EXCEPTION 'not a registered audit exporter';
    END IF;
    SELECT * INTO o FROM panasa.trust_audit_outbox WHERE seq = p_seq FOR UPDATE;
    IF NOT FOUND OR o.digest <> p_digest THEN
        RAISE EXCEPTION 'outbox digest mismatch';
    END IF;
    IF o.acknowledged_at IS NOT NULL THEN
        RETURN false;
    END IF;
    UPDATE panasa.trust_audit_outbox SET acknowledged_at = clock_timestamp(),
        receipt = p_receipt, acknowledged_by = session_user WHERE seq = p_seq;
    RETURN true;
END
$$;

REVOKE ALL ON FUNCTION panasa.trust_floor_state(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.trust_updater_view() FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.raise_trust_floor(text, text, bigint, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.register_trust_updater(name, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.request_trust_floor_reset(text, text, bigint, text, text[], text)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.approve_trust_floor_reset(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.cancel_trust_floor_reset(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.register_security_administrator(name, text, text, text, text,
    timestamptz, text, text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.deregister_security_administrator(name) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.register_trust_audit_exporter(name) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.trust_audit_pending(integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.acknowledge_trust_audit(bigint, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.trust_floor_state(text) TO panasa_runtime, panasa_decider;
-- K2E2-N1 (2026-11-13): request, approve, cancel and register_trust_updater are NOT granted to
-- panasa_secadmin (whose shared bootstrap login is a member). register_security_administrator
-- grants them to each registered individual login; deregistration revokes them.
GRANT EXECUTE ON FUNCTION panasa.register_security_administrator(name, text, text, text, text,
    timestamptz, text, text, text, text) TO panasa_provisioner;
GRANT EXECUTE ON FUNCTION panasa.deregister_security_administrator(name) TO panasa_provisioner;
GRANT EXECUTE ON FUNCTION panasa.register_trust_audit_exporter(name) TO panasa_provisioner;
