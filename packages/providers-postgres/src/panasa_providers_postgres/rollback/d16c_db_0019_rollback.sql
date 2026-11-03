-- REVIEWED ROLLBACK of the D16-C D-B global contract (0019). NOT a bundled migration:
-- applied by the MIGRATION role only with explicit approval, and logged as a SECURITY
-- EXCEPTION (D16C_DB_FINAL_REVIEW.md §8).
--
-- It restores the runtime role's privileges to their 0018 state and drops the
-- reviews_decision_complete constraint. It deletes or rewrites no row, and it deliberately
-- does NOT remove the contract's ledger entry or change any tenant's enforcement state.
-- Consequently it is FAIL-SAFE:
--   * every tenant remains authority_enforced, so the per-tenant guards (0016) still refuse
--     a runtime login's decision, resolution or release (PD001), whatever the privileges;
--   * downgrades stay refused while the ledger records the contract.
-- Returning a tenant to runtime-recorded decisions needs, in addition and separately
-- approved: removing the ledger entry, downgrading the tenant, then the M1 rollback.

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
