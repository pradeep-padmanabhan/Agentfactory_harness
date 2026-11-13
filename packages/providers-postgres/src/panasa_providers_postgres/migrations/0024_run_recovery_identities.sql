-- 0024 run recovery identities (D16-C F3T-D2, approved 2026-11-12 for LOCAL implementation;
-- revised 2026-11-13 BEFORE any persistent activation: original scopes for the authorisation
-- intersection, audited retirement, batched crash-safe cleanup).
-- GATED: applied only by `panasa-db migrate --activate run_recovery_identities`, on disposable
-- databases. Additive. No later migration depends on it.
--
-- A short-lived record of WHO started a standard run, so that the runtime's least-privilege
-- recovery principal can continue a crashed run as exactly that initiator (F-3T cases A/C).
-- A standard checkpoint deliberately holds no initiator identity; identity lives here, apart
-- from the checkpoint, and only while the run can still be recovered.
--
-- * Identifiers only: principal type/id, subject id/source, the ORIGINAL verified scopes
--   (authorisation identifiers, never credentials), their SHA-256 (checked here at write
--   time), and the delegable risk derived from them. No column can hold a token.
-- * Bound to tenant, agent, run, agent version and definition hash.
-- * No application role has ANY table privilege. The runtime writes, reads, retires and prunes
--   only through the SECURITY DEFINER functions below, for its own login's tenant. There is no
--   update path: a record is written once (a different second write changes nothing).
-- * Expiry is enforced at READ time (clock_timestamp()).
-- * Retirement (the run terminated) and pruning (expired) each append an event to the tenant's
--   audit chain IN THE SAME TRANSACTION as the delete: the evidence of who started the run
--   outlives the record. Pruning deletes only expired rows, in bounded batches that skip rows
--   another worker holds; an interrupted worker loses nothing (each batch commits with its
--   events) and a rerun continues.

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
    original_scopes text[] NOT NULL CHECK (cardinality(original_scopes) <= 64),
    scope_digest text NOT NULL CHECK (scope_digest ~ '^[0-9a-f]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    CHECK ((subject_source = 'none') = (subject_id IS NULL)),
    CHECK (expires_at > created_at AND expires_at <= created_at + interval '1 day'),
    PRIMARY KEY (tenant_id, agent_id, run_id)
);
-- Retired runs (terminated): a tombstone so that NO recovery identity can ever be recorded for
-- them again, by any runtime credential. Kept for 2 days (beyond the longest identity
-- lifetime), then pruned with the identities.
CREATE TABLE panasa.run_recovery_tombstones (
    tenant_id text NOT NULL,
    agent_id text NOT NULL,
    run_id text NOT NULL,
    retired_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, run_id)
);
ALTER TABLE panasa.run_recovery_tombstones ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.run_recovery_tombstones FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_only ON panasa.run_recovery_tombstones
    FOR ALL TO panasa_migrator USING (true) WITH CHECK (true);
REVOKE ALL ON panasa.run_recovery_tombstones FROM PUBLIC;

CREATE INDEX run_recovery_identities_expiry ON panasa.run_recovery_identities (tenant_id, expires_at);
ALTER TABLE panasa.run_recovery_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.run_recovery_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY owner_only ON panasa.run_recovery_identities
    FOR ALL TO panasa_migrator USING (true) WITH CHECK (true);
REVOKE ALL ON panasa.run_recovery_identities FROM PUBLIC;

CREATE FUNCTION panasa._recovery_tenant() RETURNS text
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
REVOKE ALL ON FUNCTION panasa._recovery_tenant() FROM PUBLIC;

-- The scope digest the Harness computes: SHA-256 of the scopes sorted by code point, joined by
-- a newline. Scopes are restricted to printable ASCII identifiers, so "C" order is code point.
CREATE FUNCTION panasa._scope_digest(p_scopes text[]) RETURNS text
    LANGUAGE sql IMMUTABLE
    SET search_path = pg_catalog
    AS $$
    SELECT encode(sha256(convert_to(coalesce(string_agg(s, E'\n' ORDER BY s COLLATE "C"), ''),
                                    'UTF8')), 'hex')
    FROM unnest(p_scopes) AS s
$$;
REVOKE ALL ON FUNCTION panasa._scope_digest(text[]) FROM PUBLIC;

-- Write once. TRUE: recorded now, or an identical record already exists (an ambiguous-commit
-- retry). FALSE: a DIFFERENT record already exists for this run (never overwritten).
CREATE FUNCTION panasa.record_recovery_identity(
    p_agent text, p_run text, p_version integer, p_definition_hash text,
    p_principal_type text, p_principal_id text, p_subject_id text, p_subject_source text,
    p_max_risk text, p_scopes text[], p_scope_digest text, p_ttl_seconds integer)
    RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa._recovery_tenant();
    existing panasa.run_recovery_identities%ROWTYPE;
    s text;
BEGIN
    IF p_ttl_seconds IS NULL OR p_ttl_seconds < 60 OR p_ttl_seconds > 86400 THEN
        RAISE EXCEPTION 'recovery identity lifetime out of range';
    END IF;
    IF p_scopes IS NULL THEN
        RAISE EXCEPTION 'original scopes are required';
    END IF;
    FOREACH s IN ARRAY p_scopes LOOP
        IF s IS NULL OR s !~ '^[A-Za-z0-9][A-Za-z0-9:._/-]{0,127}$' THEN
            RAISE EXCEPTION 'a scope is not an authorisation identifier';
        END IF;
    END LOOP;
    IF panasa._scope_digest(p_scopes) IS DISTINCT FROM p_scope_digest THEN
        RAISE EXCEPTION 'scope digest does not match the scopes';
    END IF;
    IF EXISTS (SELECT 1 FROM panasa.run_recovery_tombstones t WHERE t.tenant_id = tenant
               AND t.agent_id = p_agent AND t.run_id = p_run) THEN
        RETURN false;  -- a terminated run is never recoverable again
    END IF;
    INSERT INTO panasa.run_recovery_identities (tenant_id, agent_id, run_id, agent_version,
        definition_hash, principal_type, principal_id, subject_id, subject_source, max_risk,
        original_scopes, scope_digest, expires_at)
    VALUES (tenant, p_agent, p_run, p_version, p_definition_hash, p_principal_type,
        p_principal_id, p_subject_id, p_subject_source, p_max_risk,
        ARRAY(SELECT d.x FROM (SELECT DISTINCT u AS x FROM unnest(p_scopes) AS u) AS d
              ORDER BY d.x COLLATE "C"),
        p_scope_digest, clock_timestamp() + make_interval(secs => p_ttl_seconds))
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
                   original_scopes text[], scope_digest text, expires_at timestamptz)
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa._recovery_tenant();
BEGIN
    RETURN QUERY SELECT r.agent_version, r.definition_hash, r.principal_type, r.principal_id,
                        r.subject_id, r.subject_source, r.max_risk, r.original_scopes,
                        r.scope_digest, r.expires_at
        FROM panasa.run_recovery_identities r
        WHERE r.tenant_id = tenant AND r.agent_id = p_agent AND r.run_id = p_run
          AND r.expires_at > clock_timestamp();
END
$$;

-- Evidence appended to the tenant's audit chain with every delete (same transaction): ids,
-- version and expiry only; never the subject or the scopes.
CREATE FUNCTION panasa._recovery_identity_event(r panasa.run_recovery_identities, p_reason text)
    RETURNS void
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
BEGIN
    PERFORM panasa.append_audit_event(json_build_object(
        'source', 'runtime',
        'event_id', 'recovery-identity-' || p_reason || '-' || r.run_id,
        'event_type', 'run.recovery_identity.' || p_reason,
        'tenant_id', r.tenant_id,
        'agent_id', r.agent_id,
        'run_id', r.run_id,
        'agent_version', r.agent_version,
        'principal_type', r.principal_type,
        'created_at', r.created_at,
        'expires_at', r.expires_at,
        'deleted_at', clock_timestamp())::text);
END
$$;
REVOKE ALL ON FUNCTION panasa._recovery_identity_event(panasa.run_recovery_identities, text)
    FROM PUBLIC;

-- Retire when the run terminates (idempotent; audited when a row existed).
CREATE FUNCTION panasa.retire_recovery_identity(p_agent text, p_run text)
    RETURNS boolean
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa._recovery_tenant();
    removed panasa.run_recovery_identities%ROWTYPE;
BEGIN
    INSERT INTO panasa.run_recovery_tombstones (tenant_id, agent_id, run_id)
        VALUES (tenant, p_agent, p_run) ON CONFLICT DO NOTHING;
    DELETE FROM panasa.run_recovery_identities
        WHERE tenant_id = tenant AND agent_id = p_agent AND run_id = p_run
        RETURNING * INTO removed;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    PERFORM panasa._recovery_identity_event(removed, 'retired');
    RETURN true;
END
$$;

-- Prune at most p_limit EXPIRED rows of the caller's tenant (never an unexpired one), skipping
-- rows another worker holds. Each pruned row is audited in this transaction. Returns how many.
CREATE FUNCTION panasa.prune_recovery_identities(p_limit integer DEFAULT 500)
    RETURNS integer
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa._recovery_tenant();
    r panasa.run_recovery_identities%ROWTYPE;
    removed integer := 0;
BEGIN
    IF p_limit IS NULL OR p_limit < 1 OR p_limit > 5000 THEN
        RAISE EXCEPTION 'prune batch out of range';
    END IF;
    FOR r IN
        DELETE FROM panasa.run_recovery_identities d
        WHERE (d.tenant_id, d.agent_id, d.run_id) IN (
            SELECT c.tenant_id, c.agent_id, c.run_id FROM panasa.run_recovery_identities c
            WHERE c.tenant_id = tenant AND c.expires_at <= clock_timestamp()
            ORDER BY c.expires_at
            LIMIT p_limit
            FOR UPDATE SKIP LOCKED)
          AND d.expires_at <= clock_timestamp()
        RETURNING d.*
    LOOP
        PERFORM panasa._recovery_identity_event(r, 'expired');
        removed := removed + 1;
    END LOOP;
    DELETE FROM panasa.run_recovery_tombstones
        WHERE tenant_id = tenant AND retired_at < clock_timestamp() - interval '2 days';
    RETURN removed;
END
$$;

REVOKE ALL ON FUNCTION panasa.record_recovery_identity(text, text, integer, text, text, text,
    text, text, text, text[], text, integer) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.recovery_identity(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.retire_recovery_identity(text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION panasa.prune_recovery_identities(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.record_recovery_identity(text, text, integer, text, text,
    text, text, text, text, text[], text, integer) TO panasa_runtime;
GRANT EXECUTE ON FUNCTION panasa.recovery_identity(text, text) TO panasa_runtime;
GRANT EXECUTE ON FUNCTION panasa.retire_recovery_identity(text, text) TO panasa_runtime;
GRANT EXECUTE ON FUNCTION panasa.prune_recovery_identities(integer) TO panasa_runtime;
