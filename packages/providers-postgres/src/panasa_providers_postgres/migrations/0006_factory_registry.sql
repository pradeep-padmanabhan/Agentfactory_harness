-- 0006 Factory registry (D16-C C1d): agents, immutable versions, specialist pins, tenant
-- connector operations, deployments, runtimes, human decisions, KB metadata, parent waits
-- and playground runs. Column ORDER matches the Factory's previous local schema (its
-- positional inserts are unchanged); every primary key now includes tenant_id (no
-- cross-tenant existence oracle) and every table has FORCED RLS bound to the authenticated
-- Factory login (0003). The GLOBAL connector catalogue is a separate, tenant-free table that
-- Factory roles can only read (Panasa-reviewed synthetic executors; seeded here).

CREATE TABLE panasa.agents (
    agent_id text NOT NULL,
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    name text NOT NULL,
    description text NOT NULL,
    business_purpose text NOT NULL,
    role text NOT NULL,
    status text NOT NULL,
    current_version integer NOT NULL,
    live_version integer,
    tags text NOT NULL,
    created_by text NOT NULL,
    created_at text NOT NULL,
    updated_by text NOT NULL,
    updated_at text NOT NULL,
    PRIMARY KEY (tenant_id, agent_id)
);
CREATE INDEX agents_by_tenant ON panasa.agents (tenant_id, created_at);

CREATE TABLE panasa.agent_versions (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL,
    identity text NOT NULL,
    configuration text NOT NULL,
    artifact text NOT NULL,
    definition_hash text NOT NULL,
    config_hash text NOT NULL,
    change_description text NOT NULL,
    changed_by text NOT NULL,
    created_at text NOT NULL,
    version_status text NOT NULL,
    validation text,
    validated_hash text,
    deployment_result text,
    rolled_back_from_version integer,
    PRIMARY KEY (tenant_id, agent_id, version)
);

CREATE TABLE panasa.specialist_pins (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    orchestrator_id text NOT NULL,
    orchestrator_version integer NOT NULL,
    specialist_id text NOT NULL,
    specialist_version integer NOT NULL,
    definition_hash text NOT NULL,
    position integer NOT NULL,
    PRIMARY KEY (tenant_id, orchestrator_id, orchestrator_version, specialist_id)
);

-- Tenant-scoped connector operations (scope = the tenant id).
CREATE TABLE panasa.connector_operations (
    scope text NOT NULL CHECK (scope <> ''),
    connector_id text NOT NULL,
    operation text NOT NULL,
    name text NOT NULL,
    description text NOT NULL,
    executor_type text NOT NULL,
    executor_ref text NOT NULL,
    input_schema text NOT NULL,
    risk text NOT NULL,
    status text NOT NULL,
    reviewed_by text NOT NULL,
    reviewed_at text NOT NULL,
    PRIMARY KEY (scope, connector_id, operation)
);

-- The global catalogue: no tenant data, read-only to Factory roles.
CREATE TABLE panasa.connector_catalog_global (
    connector_id text NOT NULL,
    operation text NOT NULL,
    name text NOT NULL,
    description text NOT NULL,
    executor_type text NOT NULL,
    executor_ref text NOT NULL,
    input_schema text NOT NULL,
    risk text NOT NULL,
    status text NOT NULL,
    reviewed_by text NOT NULL,
    reviewed_at text NOT NULL,
    PRIMARY KEY (connector_id, operation)
);
INSERT INTO panasa.connector_catalog_global VALUES
    ('lookup', 'invoke', 'Synthetic lookup', 'Synthetic lookup', 'http', 'local-lookup',
     '{"additionalProperties": false, "properties": {"q": {"maxLength": 200, "type": "string"}}, "required": ["q"], "type": "object"}',
     'LOW', 'APPROVED', 'local-factory-seed', '2026-10-19T00:00:00+00:00'),
    ('wire_transfer', 'invoke', 'Synthetic transfer', 'Synthetic transfer', 'http',
     'local-wire-transfer',
     '{"additionalProperties": false, "properties": {"amount": {"maximum": 1000, "minimum": 1, "type": "integer"}}, "required": ["amount"], "type": "object"}',
     'HIGH', 'APPROVED', 'local-factory-seed', '2026-10-19T00:00:00+00:00');

CREATE TABLE panasa.deployments (
    deployment_id text NOT NULL,
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL,
    status text NOT NULL,
    record text NOT NULL,
    triggered_at text NOT NULL,
    PRIMARY KEY (tenant_id, deployment_id)
);
CREATE INDEX deployments_by_agent ON panasa.deployments (tenant_id, agent_id);

CREATE TABLE panasa.runtimes (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL,
    port integer NOT NULL,
    data_dir text NOT NULL,
    status text NOT NULL,
    pid integer,
    PRIMARY KEY (tenant_id, agent_id, version)
);

CREATE TABLE panasa.hitl_decisions (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    review_id text NOT NULL,
    agent_id text NOT NULL,
    version integer NOT NULL,
    decided_by text NOT NULL,
    status text NOT NULL,
    reason text,
    decided_at text NOT NULL,
    PRIMARY KEY (tenant_id, review_id)
);

CREATE TABLE panasa.knowledge_base_meta (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    kb_id text NOT NULL,
    description text NOT NULL,
    created_by text NOT NULL,
    created_at text NOT NULL,
    updated_at text NOT NULL,
    PRIMARY KEY (tenant_id, kb_id)
);

CREATE TABLE panasa.parent_waits (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL,
    wait_id text NOT NULL,
    run_id text,
    status text NOT NULL,
    PRIMARY KEY (tenant_id, wait_id)
);

CREATE TABLE panasa.playground_runs (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL,
    run_id text NOT NULL,
    user_id text NOT NULL,
    PRIMARY KEY (tenant_id, run_id)
);

DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'agents', 'agent_versions', 'specialist_pins', 'deployments', 'runtimes',
        'hitl_decisions', 'knowledge_base_meta', 'parent_waits', 'playground_runs'
    ] LOOP
        EXECUTE format('ALTER TABLE panasa.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE panasa.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON panasa.%I TO panasa_factory '
            'USING (tenant_id = (SELECT panasa.session_tenant()) '
            '       AND tenant_id = current_setting(''app.tenant_id'', true)) '
            'WITH CHECK (tenant_id = (SELECT panasa.session_tenant()) '
            '            AND tenant_id = current_setting(''app.tenant_id'', true))',
            t
        );
    END LOOP;
END
$rls$;

-- connector_operations is keyed by "scope" (the tenant id for tenant rows).
ALTER TABLE panasa.connector_operations ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.connector_operations FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON panasa.connector_operations TO panasa_factory
    USING (scope = (SELECT panasa.session_tenant())
           AND scope = current_setting('app.tenant_id', true))
    WITH CHECK (scope = (SELECT panasa.session_tenant())
                AND scope = current_setting('app.tenant_id', true));

GRANT SELECT, INSERT, UPDATE, DELETE ON
    panasa.agents, panasa.agent_versions, panasa.specialist_pins, panasa.connector_operations,
    panasa.deployments, panasa.runtimes, panasa.hitl_decisions, panasa.knowledge_base_meta,
    panasa.parent_waits, panasa.playground_runs
    TO panasa_factory;
GRANT SELECT ON panasa.connector_catalog_global TO panasa_factory;
