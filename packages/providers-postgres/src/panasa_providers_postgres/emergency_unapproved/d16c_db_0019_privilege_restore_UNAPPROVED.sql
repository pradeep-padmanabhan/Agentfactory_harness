-- EMERGENCY SCRIPT. NOT APPROVED. NOT A ROLLBACK PATH. (D16-C CT-2)
--
-- The ORDINARY rollback of the global contract (0019) is an APPLICATION rollback that keeps
-- every restrictive privilege: redeploy the previous compatible release (it names 0019 in
-- FORWARD_COMPATIBLE, so it starts against the contracted schema) and, for a Decision
-- Authority outage, follow the fail-closed service-recovery procedure
-- (docs/architecture/D16C_DB_PHASE2_REVIEW_AND_CONTRACT.md, CT-2). Neither touches this file.
--
-- This script instead RE-GRANTS the runtime role the decision-writing privileges 0019
-- revoked. It is kept, reviewed, only so that its effect is known in advance; using it
-- needs its own separate approval, which has NOT been given, and is a SECURITY EXCEPTION.
-- It refuses unless the same transaction first sets an approval reference:
--     BEGIN;
--     SET LOCAL panasa.emergency_privilege_restore = '<approval reference>';
--     \i d16c_db_0019_privilege_restore_UNAPPROVED.sql
--     COMMIT;
--
-- Even then it is FAIL-SAFE: it deletes or rewrites no row and leaves the contract's ledger
-- entry and every tenant's enforcement state alone, so every authority_enforced tenant is
-- still protected by the per-tenant guards (0016, PD001) and downgrades stay refused.

DO $guard$
BEGIN
    IF coalesce(current_setting('panasa.emergency_privilege_restore', true), '') = '' THEN
        RAISE EXCEPTION 'emergency privilege restore refused: no approval reference set '
            '(SET LOCAL panasa.emergency_privilege_restore)' USING ERRCODE = 'insufficient_privilege';
    END IF;
END
$guard$;

REVOKE UPDATE ON panasa.reviews FROM panasa_runtime;
GRANT UPDATE (status, decided_at, decided_by, decision_token, claimed, claim_token, claimed_at)
    ON panasa.reviews TO panasa_runtime;
REVOKE UPDATE ON panasa.reconciliation_items FROM panasa_runtime;
GRANT UPDATE (lookup_status, lookup_evidence, lookup_at, resolution, resolved_by, resolved_at)
    ON panasa.reconciliation_items TO panasa_runtime;
GRANT INSERT (tenant_id, agent_id, issuer, nonce, action, resource, subject, decision, key_id,
              assertion)
    ON panasa.operator_decision_evidence TO panasa_runtime;
GRANT INSERT, DELETE ON panasa.operator_assertion_nonces TO panasa_runtime;
CREATE POLICY prune_only_long_expired ON panasa.operator_assertion_nonces
    AS RESTRICTIVE FOR DELETE TO panasa_runtime
    USING (expires_at < clock_timestamp() - interval '1 hour');
GRANT SELECT (tenant_id, user_id, agent_id, version) ON panasa.review_grants TO panasa_runtime;
CREATE POLICY runtime_read ON panasa.review_grants FOR SELECT TO panasa_runtime
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
ALTER TABLE panasa.reviews DROP CONSTRAINT reviews_decision_complete;
