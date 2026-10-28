-- 0010 tool idempotency (D16-C tool idempotency plan revision 3, §5.2).
--
-- Additive only. Existing rows keep their meaning: an attempt without an operation id is a
-- NONE operation journalled exactly as in 0009.
--
-- tool_attempts: the operation identity, the durable attempt count, the owner's lease (in
-- DATABASE time) and the failure class. A new state 'unknown' records an uncertain
-- outcome; it is written in the SAME transaction as its reconciliation item.
-- business_operations: generic business-level duplicate prevention (§6).
-- duplicate_approvals: durable, bound, single-use approvals of a business duplicate (§6.1).
-- reviews.decided_by: the operator principal that decided a review (a durable duplicate
-- approval names its approver; NULL for reviews decided before this migration).
-- Every new table carries the same forced tenant_isolation policy as 0009. No application
-- role may DELETE from any of them.

ALTER TABLE panasa.reviews ADD COLUMN decided_by text;

ALTER TABLE panasa.tool_attempts
    ADD COLUMN operation_id text,
    ADD COLUMN idempotency text CHECK (idempotency IN ('none', 'keyed', 'natural')),
    ADD COLUMN capability_id text,
    ADD COLUMN capability_version integer,
    ADD COLUMN attempts integer NOT NULL DEFAULT 1 CHECK (attempts >= 1),
    ADD COLUMN failure_class text CHECK (failure_class IN ('not_executed', 'failed', 'unknown')),
    ADD COLUMN last_failure text,
    ADD COLUMN lease_until timestamptz,
    ADD COLUMN first_attempt_at timestamptz,
    ADD COLUMN last_attempt_at timestamptz;
ALTER TABLE panasa.tool_attempts DROP CONSTRAINT tool_attempts_state_check;
ALTER TABLE panasa.tool_attempts
    ADD CONSTRAINT tool_attempts_state_check CHECK (state IN ('started', 'finished', 'unknown'));
CREATE UNIQUE INDEX tool_attempts_operation ON panasa.tool_attempts (tenant_id, operation_id)
    WHERE operation_id IS NOT NULL;

ALTER TABLE panasa.reconciliation_items
    ADD COLUMN operation_id text,
    ADD COLUMN idempotency_key text,
    ADD COLUMN lookup_status text CHECK (lookup_status IN ('executed', 'not_executed', 'unknown')),
    ADD COLUMN lookup_evidence text,
    ADD COLUMN lookup_at timestamptz;
ALTER TABLE panasa.reconciliation_items DROP CONSTRAINT reconciliation_items_kind_check;
ALTER TABLE panasa.reconciliation_items ADD CONSTRAINT reconciliation_items_kind_check
    CHECK (kind IN ('tool_outcome_unknown', 'tool_outcome_unknown_keyed',
                    'approved_resume_interrupted'));

CREATE TABLE panasa.business_operations (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    scope_agent text NOT NULL,          -- '' for tenant scope
    operation_class text NOT NULL,
    reference text NOT NULL CHECK (reference ~ '^br1-[0-9a-f]{64}$'),
    generation text NOT NULL,           -- '' first claim; the approval id of an approved duplicate
    agent_id text NOT NULL,
    run_id text NOT NULL,
    call_id text NOT NULL,
    state text NOT NULL CHECK (state IN ('claimed', 'executed', 'not_executed', 'unknown')),
    claimed_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    settled_at timestamptz,
    PRIMARY KEY (tenant_id, scope_agent, operation_class, reference, generation)
);
CREATE UNIQUE INDEX business_operations_call
    ON panasa.business_operations (tenant_id, agent_id, run_id, call_id);

CREATE TABLE panasa.duplicate_approvals (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    approval_id text NOT NULL,
    review_id text NOT NULL,
    provider text NOT NULL,
    tool_name text NOT NULL,
    operation text NOT NULL,
    business_reference text NOT NULL CHECK (business_reference ~ '^br1-[0-9a-f]{64}$'),
    arguments_digest text NOT NULL CHECK (arguments_digest ~ '^sha256:[0-9a-f]{64}$'),
    approved_by text NOT NULL,
    approved_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_run_id text,
    consumed_call_id text,
    consumed_at timestamptz,
    PRIMARY KEY (tenant_id, agent_id, approval_id),
    CHECK ((consumed_run_id IS NULL) = (consumed_call_id IS NULL)),
    CHECK ((consumed_run_id IS NULL) = (consumed_at IS NULL))
);

DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['business_operations', 'duplicate_approvals'] LOOP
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

GRANT SELECT, INSERT, UPDATE ON panasa.business_operations, panasa.duplicate_approvals
    TO panasa_runtime;
GRANT SELECT ON panasa.business_operations, panasa.duplicate_approvals TO panasa_factory;
