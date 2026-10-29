-- 0012 verified human operator identity (D16-C D-1, Core draft.17).
--
-- A runtime records a review decision or a reconciliation resolution only for a VERIFIED
-- human (a signed, single-use operator assertion), only while that human holds a CURRENT
-- review grant for the agent, and never for the run's own initiator. All three checks,
-- the single use of the assertion nonce, the decision and its audit event commit in ONE
-- runtime transaction.
--
-- 1. Who started the work, recorded at write time from the authenticated security
--    context (never from a request body): the principal that raised a review, and the
--    principal whose run began a tool attempt. Earlier rows stay NULL; a decision on such
--    a row cannot prove separation of duties and is refused.
ALTER TABLE panasa.reviews ADD COLUMN requested_by text;
ALTER TABLE panasa.tool_attempts ADD COLUMN initiated_by text;

-- 2. Single-use assertion nonces. One row per (tenant, issuer, nonce), inserted in the
--    decision's transaction: a rolled-back decision leaves no row (the same assertion
--    may be retried before it expires); a committed one can never be used again. The
--    request token lets ONE request recognise its own commit after a lost
--    acknowledgement. The runtime may only read and insert.
CREATE TABLE panasa.operator_assertion_nonces (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    issuer text NOT NULL CHECK (issuer <> ''),
    nonce text NOT NULL CHECK (nonce ~ '^[A-Za-z0-9_-]{16,64}$'),
    agent_id text NOT NULL,
    subject text NOT NULL CHECK (subject <> ''),
    action text NOT NULL CHECK (action IN ('hitl.decide', 'reconciliation.resolve')),
    resource text NOT NULL,
    expires_at timestamptz NOT NULL,
    consumed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    request_token text NOT NULL CHECK (request_token ~ '^[0-9a-f]{32}$'),
    PRIMARY KEY (tenant_id, issuer, nonce)
);

ALTER TABLE panasa.operator_assertion_nonces ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.operator_assertion_nonces FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON panasa.operator_assertion_nonces TO panasa_runtime
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT ON panasa.operator_assertion_nonces TO panasa_runtime;

-- 3. Least-privilege, READ-ONLY runtime access to review grants: the columns needed to
--    decide whether a user currently holds a grant, and nothing else (not who granted it
--    or when). Tenant isolation is the same FORCE'd row-level security as the Factory's;
--    the runtime can neither add nor remove a grant.
CREATE POLICY runtime_read ON panasa.review_grants FOR SELECT TO panasa_runtime
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT (tenant_id, user_id, agent_id, version) ON panasa.review_grants TO panasa_runtime;
