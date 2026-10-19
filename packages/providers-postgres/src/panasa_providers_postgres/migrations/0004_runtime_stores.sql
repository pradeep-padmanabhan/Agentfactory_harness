-- 0004 durable runtime stores (D16-C C1): checkpoints, payloads, HITL reviews, quota,
-- memory, delegation nonces and ledger, approved agents, run-tree budgets, specialist
-- waits, round-robin cursors, deferred reconciliations, alerts and the tamper-evident audit
-- log. Same semantics as the local stores; every key includes tenant_id (no cross-tenant
-- existence oracle through unique constraints) and every table has FORCED tenant RLS bound
-- to the authenticated login (0003).

-- Checkpoints and payloads ------------------------------------------------------------
CREATE TABLE panasa.checkpoints (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    run_id text NOT NULL,
    sequence integer NOT NULL CHECK (sequence >= 0),
    created_at timestamptz NOT NULL,
    body jsonb NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, run_id)
);
CREATE INDEX checkpoints_recovery ON panasa.checkpoints (tenant_id, agent_id, created_at);

CREATE TABLE panasa.checkpoint_payloads (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    ref text NOT NULL,
    body bytea NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, ref)
);

-- Human review ------------------------------------------------------------------------
CREATE TABLE panasa.reviews (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    review_id text NOT NULL,
    run_id text NOT NULL,
    kind text NOT NULL,
    tool_name text,
    digest text,
    status text NOT NULL,
    requested_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    decided_at timestamptz,
    claimed boolean NOT NULL DEFAULT false,
    PRIMARY KEY (tenant_id, agent_id, review_id)
);

-- Quota -------------------------------------------------------------------------------
CREATE TABLE panasa.quota_reservations (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    reservation_id text NOT NULL,
    outcome text NOT NULL,
    reason_code text,
    reserved_usd numeric(20, 10),
    held boolean NOT NULL,
    reconciled jsonb,
    PRIMARY KEY (tenant_id, agent_id, reservation_id)
);
CREATE INDEX quota_reservations_held ON panasa.quota_reservations (tenant_id, agent_id)
    WHERE held;

CREATE TABLE panasa.quota_spend (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    spent_usd numeric(20, 10) NOT NULL DEFAULT 0,
    input_tokens bigint NOT NULL DEFAULT 0,
    output_tokens bigint NOT NULL DEFAULT 0,
    unpriced_calls bigint NOT NULL DEFAULT 0,
    overrun_usd numeric(20, 10) NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, agent_id)
);

CREATE TABLE panasa.quota_requests (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    time_window text NOT NULL,
    count bigint NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, time_window)
);

-- Memory ------------------------------------------------------------------------------
CREATE TABLE panasa.memory_items (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    subject_id text NOT NULL,
    memory_id text NOT NULL,
    kind text NOT NULL,
    session_id text NOT NULL,
    content text NOT NULL,
    created_at timestamptz NOT NULL,
    expires_at timestamptz,
    seq bigint GENERATED ALWAYS AS IDENTITY,
    PRIMARY KEY (tenant_id, memory_id)
);
CREATE INDEX memory_items_scope
    ON panasa.memory_items (tenant_id, agent_id, subject_id, kind, session_id, seq DESC);

-- Delegation --------------------------------------------------------------------------
CREATE TABLE panasa.delegation_nonces (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    nonce text NOT NULL,
    valid_until timestamptz NOT NULL,
    PRIMARY KEY (tenant_id, nonce)
);
CREATE INDEX delegation_nonces_expiry ON panasa.delegation_nonces (tenant_id, valid_until);

CREATE TABLE panasa.delegation_ledger (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL,
    definition_hash text NOT NULL,
    delegation_key text NOT NULL,
    request_digest text NOT NULL,
    origin text NOT NULL,
    began_at timestamptz NOT NULL,
    result jsonb,
    PRIMARY KEY (tenant_id, agent_id, version, definition_hash, delegation_key)
);

CREATE TABLE panasa.approved_agents (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL,
    definition_hash text NOT NULL,
    approved boolean NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, version)
);

-- Orchestration -----------------------------------------------------------------------
CREATE TABLE panasa.run_trees (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    root_run_id text NOT NULL,
    budget jsonb NOT NULL,
    remaining jsonb NOT NULL,
    PRIMARY KEY (tenant_id, root_run_id)
);

CREATE TABLE panasa.run_tree_slices (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    root_run_id text NOT NULL,
    delegation_key text NOT NULL,
    slice jsonb NOT NULL,
    reconciled jsonb,
    PRIMARY KEY (tenant_id, root_run_id, delegation_key),
    FOREIGN KEY (tenant_id, root_run_id) REFERENCES panasa.run_trees (tenant_id, root_run_id)
);

CREATE TABLE panasa.specialist_waits (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    wait_id text NOT NULL,
    run_id text NOT NULL,
    body jsonb NOT NULL,
    PRIMARY KEY (tenant_id, wait_id)
);
CREATE INDEX specialist_waits_run ON panasa.specialist_waits (tenant_id, agent_id, run_id);

CREATE TABLE panasa.round_robin_cursors (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    next_position bigint NOT NULL,
    PRIMARY KEY (tenant_id, agent_id)
);

CREATE TABLE panasa.round_robin_runs (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    run_id text NOT NULL,
    position bigint NOT NULL,
    PRIMARY KEY (tenant_id, agent_id, run_id)
);

-- Recovery and alerts -----------------------------------------------------------------
CREATE TABLE panasa.pending_reconciliations (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    entry_id bigint GENERATED ALWAYS AS IDENTITY,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    body jsonb NOT NULL,
    PRIMARY KEY (tenant_id, entry_id)
);

CREATE TABLE panasa.alerts (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    alert_id bigint GENERATED ALWAYS AS IDENTITY,
    raised_at timestamptz NOT NULL DEFAULT now(),
    code text NOT NULL,
    attributes jsonb NOT NULL,
    PRIMARY KEY (tenant_id, alert_id)
);

-- Tamper-evident audit log ------------------------------------------------------------
-- Append-only: no role has UPDATE or DELETE. Writers have NO direct privilege at all: they
-- call panasa.append_audit_event(), which locks the tenant's chain head, links the event to
-- the previous hash (sha256(previous_hash || canonical event)) and inserts it. The chain is
-- verifiable offline; an independent WORM export is still required against a privileged
-- database administrator (decision record, C1).
CREATE TABLE panasa.audit_chain_heads (
    tenant_id text PRIMARY KEY CHECK (tenant_id <> ''),
    sequence bigint NOT NULL,
    head_hash text NOT NULL
);

CREATE TABLE panasa.audit_events (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    sequence bigint NOT NULL,
    recorded_at timestamptz NOT NULL DEFAULT now(),
    event text NOT NULL,
    previous_hash text NOT NULL,
    event_hash text NOT NULL,
    PRIMARY KEY (tenant_id, sequence)
);

CREATE FUNCTION panasa.append_audit_event(event text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
    previous text;
    next_sequence bigint;
    digest text;
BEGIN
    IF tenant IS NULL OR tenant <> current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'audit write outside the session tenant';
    END IF;
    INSERT INTO panasa.audit_chain_heads (tenant_id, sequence, head_hash)
        VALUES (tenant, 0, repeat('0', 64))
        ON CONFLICT (tenant_id) DO NOTHING;
    SELECT sequence + 1, head_hash INTO next_sequence, previous
        FROM panasa.audit_chain_heads WHERE tenant_id = tenant FOR UPDATE;
    digest := encode(sha256(convert_to(previous || event, 'UTF8')), 'hex');
    INSERT INTO panasa.audit_events (tenant_id, sequence, event, previous_hash, event_hash)
        VALUES (tenant, next_sequence, event, previous, digest);
    UPDATE panasa.audit_chain_heads SET sequence = next_sequence, head_hash = digest
        WHERE tenant_id = tenant;
    RETURN next_sequence;
END
$$;
REVOKE ALL ON FUNCTION panasa.append_audit_event(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.append_audit_event(text) TO panasa_runtime, panasa_factory;

-- Row-level security ------------------------------------------------------------------
DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY[
        'checkpoints', 'checkpoint_payloads', 'reviews', 'quota_reservations', 'quota_spend',
        'quota_requests', 'memory_items', 'delegation_nonces', 'delegation_ledger',
        'approved_agents', 'run_trees', 'run_tree_slices', 'specialist_waits',
        'round_robin_cursors', 'round_robin_runs', 'pending_reconciliations', 'alerts',
        'audit_chain_heads', 'audit_events'
    ] LOOP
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

-- The audit function runs as the owner: it may touch ONLY the session tenant's chain.
CREATE POLICY audit_append ON panasa.audit_chain_heads TO panasa_migrator
    USING (tenant_id = (SELECT panasa.session_tenant()))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant()));
CREATE POLICY audit_append ON panasa.audit_events FOR INSERT TO panasa_migrator
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant()));

-- Privileges --------------------------------------------------------------------------
GRANT SELECT, INSERT, UPDATE, DELETE ON
    panasa.checkpoints, panasa.checkpoint_payloads, panasa.reviews,
    panasa.quota_reservations, panasa.quota_spend, panasa.quota_requests,
    panasa.memory_items, panasa.delegation_nonces, panasa.delegation_ledger,
    panasa.run_trees, panasa.run_tree_slices, panasa.specialist_waits,
    panasa.round_robin_cursors, panasa.round_robin_runs
    TO panasa_runtime;
GRANT SELECT, INSERT ON panasa.pending_reconciliations, panasa.alerts TO panasa_runtime;
GRANT SELECT ON panasa.approved_agents TO panasa_runtime;
GRANT SELECT, INSERT, UPDATE ON panasa.approved_agents TO panasa_factory;
GRANT SELECT ON panasa.reviews, panasa.alerts, panasa.pending_reconciliations TO panasa_factory;
GRANT SELECT ON panasa.audit_events TO panasa_runtime, panasa_factory;
-- No role receives UPDATE or DELETE on audit_events or any privilege on audit_chain_heads.
