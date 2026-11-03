-- 0019 DRAFT, NOT BUNDLED: the D16-C D-B global contract (M2). Awaiting separate approval.
-- It lives outside migrations/ so no migration run can apply it; the tests apply it only to
-- throwaway databases. Once approved it moves to migrations/ unchanged, named
-- 0019_decision_authority_contract.sql (set_decision_enforcement refuses every downgrade
-- once a migration of that name is recorded).
--
-- Effect: the general runtime role loses every remaining privilege that could record a
-- decision or a resolution, for EVERY tenant. Only a tenant's Decision Authority (its decider
-- login) can then record one, with evidence. Nothing is deleted or rewritten.

-- 1. Precondition: every tenant has a VALID Decision Authority path, proven by the database.
--    For every tenant known to the database (any login in tenant_roles):
--      * its enforcement state is authority_enforced (security administration moved it there,
--        through authority_enabled, which required a decider login);
--      * its decider login exists, can log in, and inherits panasa_decider;
--      * that login recorded a heartbeat in the last 5 minutes (migration 0018): a process
--        holding the tenant's decider credential is running against this database;
--    and at least one operator signing key is ACTIVE (K-2a).
--    Otherwise the migration refuses, naming every tenant that is not ready and why.
DO $precondition$
DECLARE
    not_ready text;
BEGIN
    SELECT string_agg(t.tenant_id || ' (' || t.reason || ')', '; ' ORDER BY t.tenant_id)
        INTO not_ready
        FROM (
            SELECT r.tenant_id,
                CASE
                    WHEN coalesce(e.state, 'runtime_recorded') <> 'authority_enforced'
                        THEN 'enforcement is ' || coalesce(e.state, 'runtime_recorded')
                    WHEN NOT EXISTS (
                        SELECT 1 FROM panasa.tenant_roles d
                        JOIN pg_catalog.pg_roles l ON l.rolname = d.role_name
                        WHERE d.tenant_id = r.tenant_id AND d.kind = 'decider'
                          AND l.rolcanlogin
                          AND pg_catalog.pg_has_role(d.role_name, 'panasa_decider', 'USAGE'))
                        THEN 'no usable decision-authority login'
                    WHEN NOT EXISTS (
                        SELECT 1 FROM panasa.decision_authority_heartbeats h
                        WHERE h.tenant_id = r.tenant_id
                          AND h.seen_at > clock_timestamp() - interval '5 minutes')
                        THEN 'no decision-authority heartbeat in the last 5 minutes'
                END AS reason
            FROM (SELECT DISTINCT tenant_id FROM panasa.tenant_roles) r
            LEFT JOIN panasa.decision_enforcement e ON e.tenant_id = r.tenant_id
        ) t
        WHERE t.reason IS NOT NULL;
    IF not_ready IS NOT NULL THEN
        RAISE EXCEPTION 'decision-authority contract refused; tenants without a valid '
            'decision-authority path: %', not_ready USING ERRCODE = 'check_violation';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM panasa.operator_signing_keys k WHERE k.status = 'active') THEN
        RAISE EXCEPTION 'decision-authority contract refused: no active operator signing key'
            USING ERRCODE = 'check_violation';
    END IF;
END
$precondition$;

-- 2. The runtime role keeps only what it needs to run: create reviews, latch an expiry, claim
--    a decided review, open items and record lookups. Revoking a table privilege also revokes
--    its column privileges, so each REVOKE below is followed by the exact remaining set.
REVOKE UPDATE ON panasa.reviews FROM panasa_runtime;
GRANT UPDATE (status, decided_at, claimed, claim_token, claimed_at)
    ON panasa.reviews TO panasa_runtime;           -- no decided_by, no decision_token
REVOKE UPDATE ON panasa.reconciliation_items FROM panasa_runtime;
GRANT UPDATE (lookup_status, lookup_evidence, lookup_at)
    ON panasa.reconciliation_items TO panasa_runtime;   -- no resolution columns
REVOKE INSERT ON panasa.operator_decision_evidence FROM panasa_runtime;
REVOKE INSERT, DELETE ON panasa.operator_assertion_nonces FROM panasa_runtime;
DROP POLICY prune_only_long_expired ON panasa.operator_assertion_nonces;  -- the decider prunes
REVOKE SELECT (tenant_id, user_id, agent_id, version) ON panasa.review_grants FROM panasa_runtime;
DROP POLICY runtime_read ON panasa.review_grants;

-- 3. A decided review always names its decider and token. Rows that predate D-1 are never
--    rewritten to satisfy it: if any exist the constraint stays NOT VALID, which still binds
--    every new and updated row.
ALTER TABLE panasa.reviews ADD CONSTRAINT reviews_decision_complete CHECK (
    status NOT IN ('approved', 'rejected')
    OR (decision_token IS NOT NULL AND decided_by IS NOT NULL)) NOT VALID;
-- (Validation scans every row regardless of row-level security; a violating legacy row
-- keeps the constraint NOT VALID instead of failing the migration.)
DO $validate$
BEGIN
    BEGIN
        ALTER TABLE panasa.reviews VALIDATE CONSTRAINT reviews_decision_complete;
    EXCEPTION WHEN check_violation THEN
        RAISE NOTICE 'reviews_decision_complete stays NOT VALID: legacy rows predate D-1';
    END;
END
$validate$;
