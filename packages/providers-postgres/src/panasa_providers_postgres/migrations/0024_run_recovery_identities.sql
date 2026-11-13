-- 0024 run recovery identities (D16-C F3T-D2, approved 2026-11-12 for LOCAL implementation).
-- GATED: applied only by `panasa-db migrate --activate run_recovery_identities`, on disposable
-- databases. Additive. No later migration depends on it.
--
-- A short-lived record of WHO started a standard run, so that the runtime's least-privilege
-- recovery principal can continue a crashed run as exactly that initiator (F-3T cases A/C).
-- A standard checkpoint deliberately holds no initiator identity; this table keeps that
-- property: identity lives here, apart from the checkpoint, and only while the run can still
-- be recovered.
--
-- * Identifiers only: principal type/id, subject id/source, the derived delegable risk and the
--   SHA-256 of the verified scopes. NEVER a token, credential or secret (no column can hold one:
--   every value is length- or pattern-checked).
-- * Bound to tenant, agent, run, agent version and definition hash.
-- * No application role has ANY table privilege. The runtime writes, reads and retires only
--   through the SECURITY DEFINER functions below, for its own login's tenant. There is no
--   update path: a record is written once (a conflicting second write is refused and audited
--   by the caller), so an ordinary runtime role can never modify an identity.
-- * Expiry is enforced at READ time (clock_timestamp()); expired rows are never returned and
--   are pruned by the runtime's own sweep.

CREATE TABLE panasa.run_recovery_identities (
    tenant_id text NOT NULL CHECK (tenant_id <> '' AND length(tenant_id) <= 128),
    agent_id text NOT NULL CHECK (agent_id <> '' AND length(agent_id) <= 128),
    run_id text NOT NULL CHECK (run_id ~ '^run-[0-9a-f]{32}$'),
    agent_version integer NOT NULL CHECK (agent_version >= 1),
    definition_hash text NOT NULL CHECK (definition_hash ~ '^sha256:[0-9a-f]{64}$'),
    principal_type text NOT NULL CHECK (principal_type IN ('api_key', 'jwt', 'service')),
    principal_id text NOT NULL CHECK (principal_id <> '' AND length(principal_id) <= 128),
    subject_id text CHECK (subject_id IS NULL OR (subject_id <> '' AND length(subject_id) <= 128)),
    subject_source text NOT NULL CHECK (subject_source IN ('authenticated', 'delegated', 'none')),
    max_risk text NOT NULL CHECK (max_risk IN ('LOW', 'MEDIUM', 'HIGH')),
    scope_digest text NOT NULL CHECK (scope_digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    CHECK ((subject_source = 'none') = (subject_id IS NULL)),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '1 day'),
    PRIMARY KEY (tenant_id, agent_id, run_id)
);
ALTER TABLE panasa.run_recovery_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.run_recovery_identities FORCE ROW LEVEL SECURITY;
-- Only the owner (acting solely inside the functions below) touches rows; each function binds
-- every statement to the calling login's tenant.
CREATE POLICY owner_only ON panasa.run_recovery_identities
    FOR ALL TO panasa_migrator USING (true) WITH CHECK (true);
REVOKE ALL ON panasa.run_recovery_identities FROM PUBLIC;

-- Write once. TRUE: recorded now, or an identical record already exists (an ambiguous-commit
-- retry). FALSE: a DIFFERENT record already exists for this run (never overwritten).
CREATE FUNCTION panasa.record_recovery_identity(
    p_agent text, p_run text, p_version integer, p_definition_hash text,
    p_principal_type text, p_principal_id text, p_subject_id text, p_subject_source text,
    p_max_risk text, p_scope_digest text, p_ttl_seconds integer)
    RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
    existing panasa.run_recovery_identities%ROWTYPE;
BEGIN
    IF tenant IS NULL OR tenant IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'tenant binding failed';
    END IF;
    IF p_ttl_seconds IS NULL OR p_ttl_seconds < 60 OR p_ttl_seconds > 86400 THEN
        RAISE EXCEPTION 'recovery identity lifetime out of range';
    END IF;
    INSERT INTO panasa.run_recovery_identities (tenant_id, agent_id, run_id, agent_version,
        definition_hash, principal_type, principal_id, subject_id, subject_source, max_risk,
        scope_digest, expires_at)
    VALUES (tenant, p_agent, p_run, p_version, p_definition_hash, p_principal_type,
        p_principal_id, p_subject_id, p_subject_source, p_max_risk, p_scope_digest,
        clock_timestamp() + make_interval(secs => p_ttl_seconds))
    ON CONFLICT (tenant_id, agent_id, run_id) DO NOTHING;
    IF FOUND THEN
        RETURN true;
    END IF;
    SELECT * INTO existing FROM panasa.run_recovery_identities
        WHERE tenant_id = tenant AND agent_id = p_agent AND run_id = p_run;
    RETURN existing.agent_version = p_version
        AND existing.definition_hash = p_definition_hash
        AND existing.principal_type = p_principal_type
        AND existing.principal_id = p_principal_id
        AND existing.subject_id IS NOT DISTINCT FROM p_subject_id
        AND existing.subject_source = p_subject_source
        AND existing.max_risk = p_max_risk
        AND existing.scope_digest = p_scope_digest;
END
$$;

-- Read: the caller's own tenant only, and only an UNEXPIRED record (expiry at read time).
CREATE FUNCTION panasa.recovery_identity(p_agent text, p_run text)
    RETURNS TABLE (agent_version integer, definition_hash text, principal_type text,
                   principal_id text, subject_id text, subject_source text, max_risk text,
                   scope_digest text, expires_at timestamptz)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
BEGIN
    IF tenant IS NULL OR tenant IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'tenant binding failed';
    END IF;
    RETURN QUERY SELECT r.agent_version, r.definition_hash, r.principal_type, r.principal_id,
                        r.subject_id, r.subject_source, r.max_risk, r.scope_digest, r.expires_at
        FROM panasa.run_recovery_identities r
        WHERE r.tenant_id = tenant AND r.agent_id = p_agent AND r.run_id = p_run
          AND r.expires_at > clock_timestamp();
END
$$;

-- Retire when the run terminates (idempotent), and prune expired rows of the caller's tenant.
CREATE FUNCTION panasa.retire_recovery_identity(p_agent text, p_run text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
BEGIN
    IF tenant IS NULL OR tenant IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'tenant binding failed';
    END IF;
    DELETE FROM panasa.run_recovery_identities
        WHERE tenant_id = tenant AND agent_id = p_agent AND run_id = p_run;
END
$$;

CREATE FUNCTION panasa.prune_recovery_identities()
    RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
    removed integer;
BEGIN
    IF tenant IS NULL OR tenant IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'tenant binding failed';
    END IF;
    DELETE FROM panasa.run_recovery_identities
        WHERE tenant_id = tenant AND expires_at <= clock_timestamp();
    GET DIAGNOSTICS removed = ROW_COUNT;
    RETURN removed;
END
$$;

REVOKE ALL ON FUNCTION panasa.record_recovery_identity(text, text, integer, text, text, text,
    text, text, text, text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.recovery_identity(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.retire_recovery_identity(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.prune_recovery_identities() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.record_recovery_identity(text, text, integer, text, text,
    text, text, text, text, text, integer) TO panasa_runtime;
GRANT EXECUTE ON FUNCTION panasa.recovery_identity(text, text) TO panasa_runtime;
GRANT EXECUTE ON FUNCTION panasa.retire_recovery_identity(text, text) TO panasa_runtime;
GRANT EXECUTE ON FUNCTION panasa.prune_recovery_identities() TO panasa_runtime;
