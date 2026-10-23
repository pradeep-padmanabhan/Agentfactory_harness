-- 0009 ambiguous commit outcomes (D16-C recovery review).
--
-- A commit can succeed on the server while the client loses the acknowledgement. Every
-- mutating store operation must then be safe to repeat. Keyed operations (checkpoints by
-- sequence, quota by reservation id, reviews by run/operation) re-read their own committed
-- effect. Single-use operations (a resume claim, a reviewer decision, a delegation nonce)
-- record the OPERATION TOKEN of the call that won, so that call's own retry recognises its
-- committed success while every other caller is still refused.

-- The token of the save that wrote the current checkpoint (compare-and-set retries).
ALTER TABLE panasa.checkpoints ADD COLUMN write_token text;

ALTER TABLE panasa.reviews
    ADD COLUMN claim_token text,
    ADD COLUMN decision_token text;

ALTER TABLE panasa.delegation_nonces
    ADD COLUMN claim_token text;

-- Audit: a retried append of the SAME event (same event_id) returns the committed
-- sequence instead of adding a second link to the chain.
CREATE INDEX audit_events_by_event_id
    ON panasa.audit_events (tenant_id, ((event::jsonb ->> 'event_id')));

-- The append function runs as the owner, which FORCED row-level security still binds. It
-- may now READ the caller's own chain (to find a retried event): the owner logging in
-- directly maps to no tenant and still sees nothing.
CREATE POLICY audit_dedupe ON panasa.audit_events FOR SELECT TO panasa_migrator
    USING (tenant_id = (SELECT panasa.session_tenant()));

CREATE OR REPLACE FUNCTION panasa.append_audit_event(event text) RETURNS bigint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
    new_event_id text;
    existing bigint;
    previous text;
    next_sequence bigint;
    digest text;
BEGIN
    IF tenant IS NULL OR tenant <> current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'audit write outside the session tenant';
    END IF;
    new_event_id := append_audit_event.event::jsonb ->> 'event_id';
    IF new_event_id IS NOT NULL THEN
        SELECT e.sequence INTO existing FROM panasa.audit_events e
            WHERE e.tenant_id = tenant AND (e.event::jsonb ->> 'event_id') = new_event_id;
        IF existing IS NOT NULL THEN
            RETURN existing;  -- the same event was already appended (a retried append)
        END IF;
    END IF;
    INSERT INTO panasa.audit_chain_heads (tenant_id, sequence, head_hash)
        VALUES (tenant, 0, repeat('0', 64))
        ON CONFLICT (tenant_id) DO NOTHING;
    SELECT h.sequence + 1, h.head_hash INTO next_sequence, previous
        FROM panasa.audit_chain_heads h WHERE h.tenant_id = tenant FOR UPDATE;
    -- re-check under the chain lock: a concurrent retry of the same event
    IF new_event_id IS NOT NULL THEN
        SELECT e.sequence INTO existing FROM panasa.audit_events e
            WHERE e.tenant_id = tenant AND (e.event::jsonb ->> 'event_id') = new_event_id;
        IF existing IS NOT NULL THEN
            RETURN existing;
        END IF;
    END IF;
    digest := encode(sha256(convert_to(previous || append_audit_event.event, 'UTF8')), 'hex');
    INSERT INTO panasa.audit_events (tenant_id, sequence, event, previous_hash, event_hash)
        VALUES (tenant, next_sequence, append_audit_event.event, previous, digest);
    UPDATE panasa.audit_chain_heads SET sequence = next_sequence, head_hash = digest
        WHERE tenant_id = tenant;
    RETURN next_sequence;
END
$$;
REVOKE ALL ON FUNCTION panasa.append_audit_event(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.append_audit_event(text) TO panasa_runtime, panasa_factory;

-- Tool execution journal and reconciliation (D16-C recovery review) ---------------------
--
-- An attempt is written BEFORE a tool executes and finished after. A started attempt that
-- never finished (the runtime died in between) has an UNKNOWN external outcome: it is never
-- executed again; it becomes a reconciliation item for a human. Exactly-once execution of
-- an external tool is NOT claimed.

ALTER TABLE panasa.reviews ADD COLUMN claimed_at timestamptz;

CREATE TABLE panasa.tool_attempts (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    run_id text NOT NULL,
    call_id text NOT NULL,
    tool_name text NOT NULL,
    call_digest text NOT NULL,
    claim_token text NOT NULL,
    state text NOT NULL CHECK (state IN ('started', 'finished')),
    outcome text,
    started_at timestamptz NOT NULL,
    finished_at timestamptz,
    PRIMARY KEY (tenant_id, agent_id, run_id, call_id)
);
CREATE INDEX tool_attempts_open ON panasa.tool_attempts (tenant_id, agent_id, started_at)
    WHERE state = 'started';

CREATE TABLE panasa.reconciliation_items (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    item_id text NOT NULL,
    kind text NOT NULL CHECK (kind IN ('tool_outcome_unknown', 'approved_resume_interrupted')),
    run_id text NOT NULL,
    call_id text,
    review_id text,
    tool_name text,
    detected_at timestamptz NOT NULL,
    resolution text CHECK (resolution IN ('executed', 'not_executed', 'dismissed')),
    resolved_by text,
    resolved_at timestamptz,
    PRIMARY KEY (tenant_id, agent_id, item_id)
);

DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['tool_attempts', 'reconciliation_items'] LOOP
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

GRANT SELECT, INSERT, UPDATE ON panasa.tool_attempts, panasa.reconciliation_items
    TO panasa_runtime;
GRANT SELECT ON panasa.tool_attempts, panasa.reconciliation_items TO panasa_factory;
