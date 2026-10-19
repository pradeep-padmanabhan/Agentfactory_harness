-- 0005 Model Gateway run-tree spend ledger (G-O1) for production (D16-C C1).
-- One USD cap per delegation tree (root run reference); every model attempt holds its
-- worst case BEFORE the call. The tree row is locked for every hold, so concurrent parent
-- and specialist calls (separate runtime processes of the SAME tenant) never commit more
-- than the cap. Tenant RLS bound to the authenticated login, as everywhere.

CREATE TABLE panasa.model_trees (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    tree_ref text NOT NULL,
    cap_usd numeric(20, 10) CHECK (cap_usd IS NULL OR cap_usd > 0),
    opened_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, tree_ref)
);

CREATE TABLE panasa.model_tree_attempts (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    attempt_id text NOT NULL,
    tree_ref text NOT NULL,
    run_ref text NOT NULL,
    model_id text NOT NULL,
    worst_usd numeric(20, 10) NOT NULL CHECK (worst_usd >= 0),
    actual_usd numeric(20, 10) CHECK (actual_usd IS NULL OR actual_usd >= 0),
    state text NOT NULL CHECK (state IN ('held', 'settled', 'released', 'uncertain')),
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, attempt_id),
    FOREIGN KEY (tenant_id, tree_ref) REFERENCES panasa.model_trees (tenant_id, tree_ref)
);
CREATE INDEX model_tree_attempts_tree ON panasa.model_tree_attempts (tenant_id, tree_ref);

ALTER TABLE panasa.model_trees ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.model_trees FORCE ROW LEVEL SECURITY;
ALTER TABLE panasa.model_tree_attempts ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.model_tree_attempts FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON panasa.model_trees TO panasa_runtime
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON panasa.model_tree_attempts TO panasa_runtime
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));

GRANT SELECT, INSERT, UPDATE ON panasa.model_trees, panasa.model_tree_attempts
    TO panasa_runtime;
