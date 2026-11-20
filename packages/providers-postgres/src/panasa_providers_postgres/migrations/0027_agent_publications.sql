-- 0027 Agent publications (D16F-F2-R3, D-R3-5, AR-1120-1; approved 2026-11-20 for LOCAL
-- implementation). GATED: applied only by `panasa-db migrate --activate agent_publications`, on
-- disposable databases. Never applied to a persistent database without separate approval.
-- Additive. Independent of 0019 and 0024-0026.
--
-- The AUTHORITATIVE desired state of which agent versions a tenant's shared runtime should
-- serve. Object-store listings are never the source of truth. A row states INTENT only: it
-- authorises nothing. A tenant runtime activates a desired version only after the published
-- bytes verify against the row's exact pin and the Harness verifies the customer-signed
-- activation (production); revocation withdraws an activation regardless of this table.
--
-- * agent_publications: one row per (tenant, agent, version), written by the Factory only.
--   The pin (definition and catalog hashes, role) and who published it are immutable. Every
--   change bumps `generation` by exactly one (optimistic concurrency: the store updates only
--   WHERE generation = the generation the caller read, so a stale update changes nothing).
--   No DELETE: retiring a version is `desired = 'inactive'`.
-- * agent_publication_events: append-only history of every publication and change.
-- * agent_publication_status: what each tenant runtime observed (serving, refused, ...),
--   written by the runtime with its own login, read by the Factory. Never authoritative.

CREATE TABLE panasa.agent_publications (
    tenant_id text NOT NULL CHECK (tenant_id <> '' AND length(tenant_id) <= 128),
    agent_id text NOT NULL CHECK (agent_id ~ '^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$'),
    version integer NOT NULL CHECK (version BETWEEN 1 AND 9999999),
    definition_hash text NOT NULL CHECK (definition_hash ~ '^sha256:[0-9a-f]{64}$'),
    catalog_hash text CHECK (catalog_hash IS NULL OR catalog_hash ~ '^sha256:[0-9a-f]{64}$'),
    role text NOT NULL CHECK (role IN ('standard', 'orchestrator')),
    approved_orchestrators text[] NOT NULL DEFAULT '{}'
        CHECK (cardinality(approved_orchestrators) <= 64),
    desired text NOT NULL CHECK (desired IN ('active', 'inactive')),
    generation bigint NOT NULL DEFAULT 1 CHECK (generation >= 1),
    published_by text NOT NULL CHECK (published_by <> '' AND length(published_by) <= 256),
    published_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    changed_by text NOT NULL CHECK (changed_by <> '' AND length(changed_by) <= 256),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, version)
);

CREATE FUNCTION panasa.agent_publications_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
        OR NEW.agent_id IS DISTINCT FROM OLD.agent_id
        OR NEW.version IS DISTINCT FROM OLD.version
        OR NEW.definition_hash IS DISTINCT FROM OLD.definition_hash
        OR NEW.catalog_hash IS DISTINCT FROM OLD.catalog_hash
        OR NEW.role IS DISTINCT FROM OLD.role
        OR NEW.published_by IS DISTINCT FROM OLD.published_by
        OR NEW.published_at IS DISTINCT FROM OLD.published_at THEN
        RAISE EXCEPTION 'a published agent version is immutable';
    END IF;
    IF NEW.generation IS DISTINCT FROM OLD.generation + 1 THEN
        RAISE EXCEPTION 'every publication change advances the generation by one';
    END IF;
    NEW.changed_at := clock_timestamp();
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION panasa.agent_publications_guard() FROM PUBLIC;
CREATE TRIGGER agent_publications_guard BEFORE UPDATE ON panasa.agent_publications
    FOR EACH ROW EXECUTE FUNCTION panasa.agent_publications_guard();

CREATE TABLE panasa.agent_publication_events (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    event_id bigint GENERATED ALWAYS AS IDENTITY,
    agent_id text NOT NULL,
    version integer NOT NULL,
    generation bigint NOT NULL,
    change text NOT NULL CHECK (change IN ('published', 'desired', 'approved_orchestrators')),
    old_value text,
    new_value text NOT NULL,
    actor text NOT NULL CHECK (actor <> '' AND length(actor) <= 256),
    reason text NOT NULL CHECK (reason <> '' AND length(reason) <= 512),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, agent_id, version)
        REFERENCES panasa.agent_publications (tenant_id, agent_id, version)
);

CREATE FUNCTION panasa.agent_publication_events_append_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    RAISE EXCEPTION 'agent publication events are append-only';
END
$$;
REVOKE ALL ON FUNCTION panasa.agent_publication_events_append_only() FROM PUBLIC;
CREATE TRIGGER agent_publication_events_append_only BEFORE UPDATE OR DELETE
    ON panasa.agent_publication_events
    FOR EACH ROW EXECUTE FUNCTION panasa.agent_publication_events_append_only();

CREATE TABLE panasa.agent_publication_status (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL,
    generation bigint NOT NULL CHECK (generation >= 1),
    state text NOT NULL CHECK (state IN ('serving', 'refused', 'inactive')),
    reason text CHECK (reason IS NULL OR length(reason) <= 256),
    instance_id text CHECK (instance_id IS NULL OR length(instance_id) <= 64),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, version),
    FOREIGN KEY (tenant_id, agent_id, version)
        REFERENCES panasa.agent_publications (tenant_id, agent_id, version)
);

DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['agent_publications', 'agent_publication_events',
                             'agent_publication_status'] LOOP
        EXECUTE format('REVOKE ALL ON panasa.%I FROM PUBLIC', t);
        EXECUTE format('ALTER TABLE panasa.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE panasa.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON panasa.%I TO panasa_factory, panasa_runtime '
            'USING (tenant_id = (SELECT panasa.session_tenant()) '
            '       AND tenant_id = current_setting(''app.tenant_id'', true)) '
            'WITH CHECK (tenant_id = (SELECT panasa.session_tenant()) '
            '            AND tenant_id = current_setting(''app.tenant_id'', true))',
            t
        );
    END LOOP;
END
$rls$;

-- The Factory publishes and changes intent; it can never rewrite a pin (trigger) or history.
GRANT SELECT, INSERT, UPDATE (desired, approved_orchestrators, generation, changed_by)
    ON panasa.agent_publications TO panasa_factory;
GRANT SELECT, INSERT ON panasa.agent_publication_events TO panasa_factory;
GRANT SELECT ON panasa.agent_publication_status TO panasa_factory;
-- A tenant runtime reads its tenant's intent and reports what it observed; it can never
-- publish, change intent or read the history.
GRANT SELECT ON panasa.agent_publications TO panasa_runtime;
GRANT SELECT, INSERT, UPDATE (generation, state, reason, instance_id, observed_at)
    ON panasa.agent_publication_status TO panasa_runtime;
