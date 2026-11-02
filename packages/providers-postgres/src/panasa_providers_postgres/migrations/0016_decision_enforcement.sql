-- 0016 per-tenant decision enforcement, signing-key status (K-2a), legacy snapshot
-- (D16-C D-B / K-2a, FR-2/FR-4; additive).
--
-- * decision_enforcement: per tenant, runtime_recorded (default: the runtime records
--   decisions, detection only) -> authority_enabled -> authority_enforced. From
--   authority_enabled the DATABASE refuses a runtime login's decision, resolution or
--   release of an unknown outcome, and requires evidence for every decision.
-- * operator_signing_keys: the AUTHORITATIVE status of each operator-assertion signing key.
--   A decision whose key is unknown or revoked is refused, whatever a cached trust document
--   says. The trust document supplies key material only.
-- * Writes to both go ONLY through SECURITY DEFINER functions executable by panasa_secadmin
--   (a separate security-administration identity). No application role can write them.
-- * Serialisation: readers (every decision) take a SHARED transaction advisory lock, writers
--   an EXCLUSIVE one, per tenant (namespace 72001) or per key (72002). A decision that
--   commits after a revocation or an enforcement change commits has therefore read it.
--   Advisory locks need no table privilege (a FOR SHARE row lock would need UPDATE) and
--   also cover a tenant that has no row yet.
-- * legacy_unevidenced_decisions: decisions without evidence at a tenant's cut-over,
--   snapshotted in the same transaction as the state change (not inferred from decided_at,
--   which a direct writer chooses).

-- 1. Tables ------------------------------------------------------------------------------
CREATE TABLE panasa.decision_enforcement (
    tenant_id text PRIMARY KEY CHECK (tenant_id <> ''),
    state text NOT NULL CHECK (state IN ('runtime_recorded', 'authority_enabled',
                                         'authority_enforced')),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    changed_by text NOT NULL,
    reason text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500)
);
CREATE TABLE panasa.decision_enforcement_history (
    tenant_id text NOT NULL,
    from_state text NOT NULL,
    to_state text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    changed_by text NOT NULL,
    reason text NOT NULL
);
CREATE TABLE panasa.operator_signing_keys (
    issuer text NOT NULL CHECK (issuer <> '' AND length(issuer) <= 128),
    key_id text NOT NULL CHECK (key_id ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'),
    status text NOT NULL CHECK (status IN ('active', 'revoked')),
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    registered_by text NOT NULL,
    revoked_at timestamptz,
    revoked_by text,
    revoked_reason text,
    PRIMARY KEY (issuer, key_id),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE TABLE panasa.legacy_unevidenced_decisions (
    tenant_id text NOT NULL,
    agent_id text NOT NULL,
    action text NOT NULL CHECK (action IN ('hitl.decide', 'reconciliation.resolve')),
    resource text NOT NULL,
    snapshot_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, action, resource)
);

-- Row-level security, ENABLED and FORCED like every tenant table:
-- * the Factory reads its own tenant's rows, bound to the authenticated login AND the
--   transaction's tenant (routing, the detective verifier);
-- * security administration reads every row;
-- * the owner (only ever acting through the SECURITY DEFINER functions below) reads every
--   row and WRITES only within a security-administration session;
-- * runtime and decider logins have no privilege on these tables: they read their own
--   tenant's state only through decision_enforcement_state (which also takes the lock).
-- operator_signing_keys holds no tenant data: a declared global table (Factory and
-- security administration read; no application writes).
DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['decision_enforcement', 'decision_enforcement_history',
                             'legacy_unevidenced_decisions'] LOOP
        EXECUTE format('ALTER TABLE panasa.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE panasa.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_read ON panasa.%I FOR SELECT TO panasa_factory '
            'USING (tenant_id = (SELECT panasa.session_tenant()) '
            '       AND tenant_id = current_setting(''app.tenant_id'', true))', t);
        EXECUTE format(
            'CREATE POLICY secadmin_read ON panasa.%I FOR SELECT TO panasa_secadmin '
            'USING (true)', t);
        EXECUTE format(
            'CREATE POLICY owner_read ON panasa.%I FOR SELECT TO panasa_migrator '
            'USING (true)', t);
        EXECUTE format(
            'CREATE POLICY secadmin_write ON panasa.%I FOR INSERT TO panasa_migrator '
            'WITH CHECK (pg_catalog.pg_has_role(session_user, ''panasa_secadmin'', '
            '''MEMBER''))', t);
        EXECUTE format('GRANT SELECT ON panasa.%I TO panasa_factory, panasa_secadmin', t);
    END LOOP;
END
$rls$;
CREATE POLICY secadmin_update ON panasa.decision_enforcement FOR UPDATE TO panasa_migrator
    USING (pg_catalog.pg_has_role(session_user, 'panasa_secadmin', 'MEMBER'))
    WITH CHECK (pg_catalog.pg_has_role(session_user, 'panasa_secadmin', 'MEMBER'));
GRANT SELECT ON panasa.operator_signing_keys TO panasa_factory, panasa_secadmin;

-- The legacy snapshot reads tenant rows as the owner, only inside a security-
-- administration session and only for the ONE tenant set_decision_enforcement names.
CREATE POLICY enforcement_snapshot ON panasa.reviews FOR SELECT TO panasa_migrator
    USING (tenant_id = current_setting('panasa.snapshot_tenant', true)
           AND pg_catalog.pg_has_role(session_user, 'panasa_secadmin', 'MEMBER'));
CREATE POLICY enforcement_snapshot ON panasa.reconciliation_items FOR SELECT TO panasa_migrator
    USING (tenant_id = current_setting('panasa.snapshot_tenant', true)
           AND pg_catalog.pg_has_role(session_user, 'panasa_secadmin', 'MEMBER'));
CREATE POLICY enforcement_snapshot ON panasa.operator_decision_evidence
    FOR SELECT TO panasa_migrator
    USING (tenant_id = current_setting('panasa.snapshot_tenant', true)
           AND pg_catalog.pg_has_role(session_user, 'panasa_secadmin', 'MEMBER'));

-- 2. Readers (every decision path) ------------------------------------------------------
CREATE FUNCTION panasa.session_workload() RETURNS text
    LANGUAGE sql STABLE SECURITY DEFINER PARALLEL SAFE
    SET search_path = pg_catalog
    AS $$ SELECT kind FROM panasa.tenant_roles WHERE role_name = session_user $$;

CREATE FUNCTION panasa.decision_enforcement_state(p_tenant text) RETURNS text
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    found text;
BEGIN
    -- a TENANT login reads only its own tenant's state; administrative sessions (security
    -- administration, the owner) have no session tenant and may read any
    IF panasa.session_tenant() IS NOT NULL
       AND p_tenant IS DISTINCT FROM panasa.session_tenant() THEN
        RAISE EXCEPTION 'enforcement state of another tenant'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(72001, pg_catalog.hashtext(p_tenant));
    SELECT e.state INTO found FROM panasa.decision_enforcement e WHERE e.tenant_id = p_tenant;
    RETURN coalesce(found, 'runtime_recorded');
END
$$;

CREATE FUNCTION panasa.signing_key_status(p_issuer text, p_key_id text) RETURNS text
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    found text;
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock_shared(
        72002, pg_catalog.hashtext(p_issuer || chr(31) || p_key_id));
    SELECT k.status INTO found FROM panasa.operator_signing_keys k
        WHERE k.issuer = p_issuer AND k.key_id = p_key_id;
    RETURN coalesce(found, 'unknown');
END
$$;

REVOKE ALL ON FUNCTION panasa.session_workload(), panasa.decision_enforcement_state(text),
    panasa.signing_key_status(text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.session_workload(), panasa.decision_enforcement_state(text),
    panasa.signing_key_status(text, text)
    TO panasa_runtime, panasa_decider, panasa_factory, panasa_secadmin;

-- 3. Security administration (panasa_secadmin only) ---------------------------------------
CREATE FUNCTION panasa.register_signing_key(p_issuer text, p_key_id text) RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
BEGIN
    PERFORM pg_catalog.pg_advisory_xact_lock(
        72002, pg_catalog.hashtext(p_issuer || chr(31) || p_key_id));
    IF EXISTS (SELECT 1 FROM panasa.operator_signing_keys k WHERE k.issuer = p_issuer
               AND k.key_id = p_key_id AND k.status = 'revoked') THEN
        RAISE EXCEPTION 'a revoked signing key is never re-activated'
            USING ERRCODE = 'check_violation';
    END IF;
    INSERT INTO panasa.operator_signing_keys (issuer, key_id, status, registered_by)
        VALUES (p_issuer, p_key_id, 'active', session_user)
        ON CONFLICT (issuer, key_id) DO NOTHING;
END
$$;

CREATE FUNCTION panasa.revoke_signing_key(p_issuer text, p_key_id text, p_reason text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF p_reason IS NULL OR length(p_reason) NOT BETWEEN 10 AND 500 THEN
        RAISE EXCEPTION 'a revocation needs a reason (10-500 characters)'
            USING ERRCODE = 'check_violation';
    END IF;
    -- EXCLUSIVE: waits for in-flight decisions with this key; later ones read 'revoked'
    PERFORM pg_catalog.pg_advisory_xact_lock(
        72002, pg_catalog.hashtext(p_issuer || chr(31) || p_key_id));
    IF NOT EXISTS (SELECT 1 FROM panasa.operator_signing_keys k
                   WHERE k.issuer = p_issuer AND k.key_id = p_key_id) THEN
        RAISE EXCEPTION 'unknown signing key' USING ERRCODE = 'no_data_found';
    END IF;
    UPDATE panasa.operator_signing_keys k SET status = 'revoked',
        revoked_at = clock_timestamp(), revoked_by = session_user, revoked_reason = p_reason
        WHERE k.issuer = p_issuer AND k.key_id = p_key_id AND k.status = 'active';
    RAISE WARNING 'SECURITY: operator signing key %/% revoked', p_issuer, p_key_id;
END
$$;

CREATE FUNCTION panasa.set_decision_enforcement(p_tenant text, p_target text, p_reason text)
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
        IF EXISTS (SELECT 1 FROM panasa.schema_migrations m WHERE m.version >= 17) THEN
            RAISE EXCEPTION 'a downgrade is refused once migration 0017 is applied'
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

REVOKE ALL ON FUNCTION panasa.register_signing_key(text, text),
    panasa.revoke_signing_key(text, text, text),
    panasa.set_decision_enforcement(text, text, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.register_signing_key(text, text),
    panasa.revoke_signing_key(text, text, text),
    panasa.set_decision_enforcement(text, text, text) TO panasa_secadmin;

-- 4. Guards: the 0014 rules, plus per-tenant enforcement (custom SQLSTATEs: PD001
--    decision_authority_required, PD002 tenant_not_enabled, PD003 evidence_required).
CREATE OR REPLACE FUNCTION panasa.reviews_decision_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
DECLARE
    enforcement text;
    workload text;
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NOT (
            (OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected')
             AND OLD.decision_token IS NULL AND NEW.decision_token IS NOT NULL)
            OR (OLD.status IN ('pending', 'approved') AND NEW.status = 'timed_out'
                AND NOT OLD.claimed
                AND NEW.decision_token IS NOT DISTINCT FROM OLD.decision_token
                AND NEW.decided_by IS NOT DISTINCT FROM OLD.decided_by)
        ) THEN
            RAISE EXCEPTION 'review status % -> % refused', OLD.status, NEW.status
                USING ERRCODE = 'check_violation';
        END IF;
        IF NEW.status IN ('approved', 'rejected') THEN  -- a decision is being recorded
            enforcement := panasa.decision_enforcement_state(NEW.tenant_id);
            workload := panasa.session_workload();
            IF enforcement <> 'runtime_recorded' THEN
                IF workload = 'runtime' THEN
                    RAISE EXCEPTION 'decision_authority_required' USING ERRCODE = 'PD001';
                END IF;
                IF NOT EXISTS (SELECT 1 FROM panasa.operator_decision_evidence e
                               WHERE e.tenant_id = NEW.tenant_id AND e.agent_id = NEW.agent_id
                                 AND e.action = 'hitl.decide' AND e.resource = NEW.review_id
                                 AND e.subject = NEW.decided_by AND e.decision = NEW.status) THEN
                    RAISE EXCEPTION 'evidence_required' USING ERRCODE = 'PD003';
                END IF;
            ELSIF workload = 'decider' THEN
                RAISE EXCEPTION 'tenant_not_enabled' USING ERRCODE = 'PD002';
            END IF;
        END IF;
    ELSIF NEW.decision_token IS DISTINCT FROM OLD.decision_token
          OR NEW.decided_by IS DISTINCT FROM OLD.decided_by
          OR NEW.decided_at IS DISTINCT FROM OLD.decided_at THEN
        RAISE EXCEPTION 'a review decision is final' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.claimed AND (NOT NEW.claimed
                        OR NEW.claim_token IS DISTINCT FROM OLD.claim_token
                        OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at) THEN
        RAISE EXCEPTION 'a review claim is final' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE OR REPLACE FUNCTION panasa.reconciliation_resolution_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
DECLARE
    enforcement text;
    workload text;
BEGIN
    IF OLD.resolution IS NOT NULL AND (
        NEW.resolution IS DISTINCT FROM OLD.resolution
        OR NEW.resolved_by IS DISTINCT FROM OLD.resolved_by
        OR NEW.resolved_at IS DISTINCT FROM OLD.resolved_at
    ) THEN
        RAISE EXCEPTION 'a reconciliation resolution is final' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.resolution IS NULL AND NEW.resolution IS NOT NULL THEN
        IF NEW.resolved_by IS NULL THEN
            RAISE EXCEPTION 'a resolution names who resolved it'
                USING ERRCODE = 'check_violation';
        END IF;
        enforcement := panasa.decision_enforcement_state(NEW.tenant_id);
        workload := panasa.session_workload();
        IF enforcement <> 'runtime_recorded' THEN
            IF workload = 'runtime' THEN
                RAISE EXCEPTION 'decision_authority_required' USING ERRCODE = 'PD001';
            END IF;
            IF NOT EXISTS (SELECT 1 FROM panasa.operator_decision_evidence e
                           WHERE e.tenant_id = NEW.tenant_id AND e.agent_id = NEW.agent_id
                             AND e.action = 'reconciliation.resolve'
                             AND e.resource = NEW.item_id
                             AND e.subject = NEW.resolved_by
                             AND e.decision = NEW.resolution) THEN
                RAISE EXCEPTION 'evidence_required' USING ERRCODE = 'PD003';
            END IF;
        ELSIF workload = 'decider' THEN
            RAISE EXCEPTION 'tenant_not_enabled' USING ERRCODE = 'PD002';
        END IF;
    END IF;
    RETURN NEW;
END
$guard$;

CREATE OR REPLACE FUNCTION panasa.business_unknown_release_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF OLD.state = 'unknown' AND NEW.state IS DISTINCT FROM 'unknown' THEN
        IF NOT EXISTS (
            SELECT 1 FROM panasa.reconciliation_items i
            WHERE i.tenant_id = OLD.tenant_id AND i.agent_id = OLD.agent_id
              AND i.run_id = OLD.run_id AND i.call_id = OLD.call_id
              AND i.resolution IS NOT NULL
        ) THEN
            RAISE EXCEPTION 'an unknown business outcome is released only by its resolution'
                USING ERRCODE = 'check_violation';
        END IF;
        IF panasa.session_workload() = 'runtime'
           AND panasa.decision_enforcement_state(OLD.tenant_id) <> 'runtime_recorded' THEN
            RAISE EXCEPTION 'decision_authority_required' USING ERRCODE = 'PD001';
        END IF;
    END IF;
    RETURN NEW;
END
$guard$;

-- A duplicate approval only ever copies an approved, claimed review's recorded decision
-- (and, from authority_enabled, an evidenced one): it can never widen or invent one.
CREATE FUNCTION panasa.duplicate_approvals_insert_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
DECLARE
    r record;
BEGIN
    SELECT v.status, v.claimed, v.decided_by, v.decided_at, v.expires_at INTO r
        FROM panasa.reviews v
        WHERE v.tenant_id = NEW.tenant_id AND v.agent_id = NEW.agent_id
          AND v.review_id = NEW.review_id;
    IF NOT FOUND OR r.status <> 'approved' OR NOT r.claimed OR r.decided_by IS NULL
       OR NEW.approved_by IS DISTINCT FROM r.decided_by
       OR NEW.approved_at IS DISTINCT FROM r.decided_at
       OR NEW.expires_at IS DISTINCT FROM r.expires_at
       OR NEW.approval_id IS DISTINCT FROM NEW.review_id THEN
        RAISE EXCEPTION 'a duplicate approval copies an approved, claimed review'
            USING ERRCODE = 'check_violation';
    END IF;
    IF panasa.decision_enforcement_state(NEW.tenant_id) <> 'runtime_recorded'
       AND NOT EXISTS (SELECT 1 FROM panasa.operator_decision_evidence e
                       WHERE e.tenant_id = NEW.tenant_id AND e.agent_id = NEW.agent_id
                         AND e.action = 'hitl.decide' AND e.resource = NEW.review_id) THEN
        RAISE EXCEPTION 'evidence_required' USING ERRCODE = 'PD003';
    END IF;
    RETURN NEW;
END
$guard$;
REVOKE ALL ON FUNCTION panasa.duplicate_approvals_insert_guard() FROM PUBLIC;
CREATE TRIGGER duplicate_approvals_insert_guard BEFORE INSERT ON panasa.duplicate_approvals
    FOR EACH ROW EXECUTE FUNCTION panasa.duplicate_approvals_insert_guard();
