-- 0025 trust version floor (D16-C K2-F1, approved 2026-11-12 for LOCAL design and testing).
-- GATED: applied only by `panasa-db migrate --activate trust_version_floor`, on disposable
-- databases. Additive. Independent of 0024. Trust v2 stays disconnected from production.
--
-- The CUSTOMER-CONTROLLED, DURABLE, MONOTONIC floor under the operator-assertion trust
-- document version, per tenant and environment, in the customer's own database. A workload
-- that has verified a customer-signed document RAISES the floor to its version before
-- accepting it; every workload (re)start reads the floor and refuses anything below it. An
-- SSM writer restoring an old, genuine document, or a redeploy with an older pinned floor,
-- can therefore never roll trust back: neither can LOWER this floor.
--
-- * Raise only: a lower version is refused; the same version with another document digest is
--   refused (a conflict); the same version and digest is idempotent.
-- * Lowering is a separate, audited SECURITY-ADMINISTRATION act (reset_trust_floor, executable
--   only by panasa_secadmin), with a reason; every change is kept in the history table.
-- * The database cannot verify signatures: workloads raise only after verifying the document.
--   A workload credential could raise the floor too high (availability, never authorisation:
--   every later document is refused, fail closed); security administration resets it.
-- * Versions are bounded by bigint; a document above it can never be accepted (fail closed).

CREATE TABLE panasa.trust_version_floors (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    environment text NOT NULL CHECK (environment IN ('production', 'development', 'test')),
    floor_version bigint NOT NULL CHECK (floor_version >= 0),
    document_digest text CHECK (document_digest IS NULL OR document_digest ~ '^[0-9a-f]{64}$'),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, environment)
);
CREATE TABLE panasa.trust_version_floor_history (
    tenant_id text NOT NULL,
    environment text NOT NULL,
    from_version bigint,
    to_version bigint NOT NULL,
    document_digest text,
    action text NOT NULL CHECK (action IN ('raised', 'reset')),
    changed_by text NOT NULL,
    reason text,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['trust_version_floors', 'trust_version_floor_history'] LOOP
        EXECUTE format('ALTER TABLE panasa.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE panasa.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format('CREATE POLICY owner_only ON panasa.%I FOR ALL TO panasa_migrator '
                       'USING (true) WITH CHECK (true)', t);
        EXECUTE format('CREATE POLICY secadmin_read ON panasa.%I FOR SELECT TO panasa_secadmin '
                       'USING (true)', t);
        EXECUTE format('REVOKE ALL ON panasa.%I FROM PUBLIC', t);
    END LOOP;
END
$rls$;
GRANT SELECT ON panasa.trust_version_floors, panasa.trust_version_floor_history TO panasa_secadmin;

CREATE FUNCTION panasa._trust_floor_tenant() RETURNS text
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
BEGIN
    IF tenant IS NULL OR tenant IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'tenant binding failed';
    END IF;
    RETURN tenant;
END
$$;
REVOKE ALL ON FUNCTION panasa._trust_floor_tenant() FROM PUBLIC;

-- The floor for the caller's tenant and an environment (0 when none recorded yet).
CREATE FUNCTION panasa.trust_floor(p_environment text) RETURNS bigint
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa._trust_floor_tenant();
    found_version bigint;
BEGIN
    SELECT floor_version INTO found_version FROM panasa.trust_version_floors
        WHERE tenant_id = tenant AND environment = p_environment;
    RETURN coalesce(found_version, 0);
END
$$;

-- Raise to a VERIFIED document's version. Returns 'raised', 'unchanged' (same version and
-- digest), 'below_floor' or 'conflict'. Serialised per (tenant, environment) by the row lock.
CREATE FUNCTION panasa.raise_trust_floor(p_environment text, p_version bigint, p_digest text)
    RETURNS text
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa._trust_floor_tenant();
    current_row panasa.trust_version_floors%ROWTYPE;
BEGIN
    IF p_version IS NULL OR p_version < 1 OR p_digest IS NULL OR p_digest !~ '^[0-9a-f]{64}$' THEN
        RAISE EXCEPTION 'invalid trust floor request';
    END IF;
    INSERT INTO panasa.trust_version_floors (tenant_id, environment, floor_version)
        VALUES (tenant, p_environment, 0) ON CONFLICT DO NOTHING;
    SELECT * INTO current_row FROM panasa.trust_version_floors
        WHERE tenant_id = tenant AND environment = p_environment FOR UPDATE;
    IF p_version < current_row.floor_version THEN
        RETURN 'below_floor';
    END IF;
    IF p_version = current_row.floor_version THEN
        RETURN CASE WHEN current_row.document_digest = p_digest THEN 'unchanged'
                    ELSE 'conflict' END;
    END IF;
    UPDATE panasa.trust_version_floors
        SET floor_version = p_version, document_digest = p_digest, changed_at = clock_timestamp()
        WHERE tenant_id = tenant AND environment = p_environment;
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, from_version,
        to_version, document_digest, action, changed_by)
        VALUES (tenant, p_environment, current_row.floor_version, p_version, p_digest, 'raised',
                session_user);
    RETURN 'raised';
END
$$;

-- Security administration only: set the floor to any value (e.g. after an artificially high
-- version was raised with a compromised trust root), with a recorded reason.
CREATE FUNCTION panasa.reset_trust_floor(p_tenant text, p_environment text, p_version bigint,
                                         p_reason text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    previous bigint;
BEGIN
    IF NOT pg_catalog.pg_has_role(session_user, 'panasa_secadmin', 'MEMBER') THEN
        RAISE EXCEPTION 'security administration only';
    END IF;
    IF p_version IS NULL OR p_version < 0 OR p_reason IS NULL
       OR length(p_reason) NOT BETWEEN 10 AND 500 THEN
        RAISE EXCEPTION 'invalid trust floor reset';
    END IF;
    SELECT floor_version INTO previous FROM panasa.trust_version_floors
        WHERE tenant_id = p_tenant AND environment = p_environment FOR UPDATE;
    INSERT INTO panasa.trust_version_floors (tenant_id, environment, floor_version)
        VALUES (p_tenant, p_environment, p_version)
        ON CONFLICT (tenant_id, environment)
        DO UPDATE SET floor_version = EXCLUDED.floor_version, document_digest = NULL,
                      changed_at = clock_timestamp();
    INSERT INTO panasa.trust_version_floor_history (tenant_id, environment, from_version,
        to_version, action, changed_by, reason)
        VALUES (p_tenant, p_environment, previous, p_version, 'reset', session_user, p_reason);
END
$$;

REVOKE ALL ON FUNCTION panasa.trust_floor(text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.raise_trust_floor(text, bigint, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.reset_trust_floor(text, text, bigint, text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.trust_floor(text) TO panasa_runtime, panasa_decider;
GRANT EXECUTE ON FUNCTION panasa.raise_trust_floor(text, bigint, text)
    TO panasa_runtime, panasa_decider;
GRANT EXECUTE ON FUNCTION panasa.reset_trust_floor(text, text, bigint, text) TO panasa_secadmin;
