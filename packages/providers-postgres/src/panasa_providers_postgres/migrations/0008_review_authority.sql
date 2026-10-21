-- 0008 explicit human-review approval authority (D16-C review, decision 3).
--
-- Seeing a tenant's reviews (administrative visibility) does not authorise deciding them.
-- A decision requires an explicit grant to that reviewer for that agent and either one
-- version or every version (version = 0), issued by ANOTHER tenant admin. Every recorded
-- decision is bound to the run, agent version, operation (tool) and requester it decided.
CREATE TABLE panasa.review_grants (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    user_id text NOT NULL,
    agent_id text NOT NULL,
    version integer NOT NULL CHECK (version >= 0),
    granted_by text NOT NULL CHECK (granted_by <> user_id),
    granted_at text NOT NULL,
    PRIMARY KEY (tenant_id, user_id, agent_id, version)
);

ALTER TABLE panasa.review_grants ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.review_grants FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON panasa.review_grants TO panasa_factory
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT, DELETE ON panasa.review_grants TO panasa_factory;

ALTER TABLE panasa.hitl_decisions
    ADD COLUMN run_id text,
    ADD COLUMN tool_name text,
    ADD COLUMN requested_by text,
    ADD COLUMN reviewer_id text;
