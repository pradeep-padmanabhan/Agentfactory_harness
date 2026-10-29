-- 0013 retention of single-use operator-assertion nonces (D16-C D-1 follow-up).
--
-- A nonce only matters while its assertion could still verify: an assertion lives at most
-- 60 s, and a runtime refuses it once expired (allowing 5 s of clock skew). A row whose
-- assertion expired more than ONE HOUR ago (database time) protects nothing and may be
-- deleted. The runtime role gets DELETE, but a RESTRICTIVE policy (AND-ed with the
-- existing tenant_isolation policy) confines it to exactly those rows: even a direct
-- DELETE can never remove the nonce of an assertion that might still verify, and never
-- another tenant's row.
CREATE POLICY prune_only_long_expired ON panasa.operator_assertion_nonces
    AS RESTRICTIVE FOR DELETE TO panasa_runtime
    USING (expires_at < clock_timestamp() - interval '1 hour');

GRANT DELETE ON panasa.operator_assertion_nonces TO panasa_runtime;

-- The batched sweep reads the oldest expired rows of one tenant and agent first.
CREATE INDEX operator_assertion_nonces_expiry
    ON panasa.operator_assertion_nonces (tenant_id, agent_id, expires_at);
