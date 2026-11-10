-- 0023 customer-signed revocation checkpoints (D16-C B-1, 2026-11-10; contract
-- D16C_B1_REVOCATION_CHECKPOINT_CONTRACT.md). Additive.
--
-- A checkpoint is the customer's signed statement of the COMPLETE set of revocations in force
-- for one tenant and environment, with a monotonic sequence and a freshness window. The
-- Decision Authority refuses every decision unless the highest verified checkpoint is fresh,
-- unambiguous and fully present. This table only TRANSPORTS checkpoints: trust comes from the
-- customer's signature, verified by the Decision Authority with its own trust anchors.
--
-- * Append-only for every application role (no UPDATE or DELETE anywhere).
-- * Only the tenant's relay inserts; only the tenant's decider reads; nobody else.
-- * checkpoint_digest is informational (SHA-256 of the normalised signed checkpoint, as the
--   relay computed it).

CREATE TABLE panasa.activation_revocation_checkpoints (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    environment text NOT NULL CHECK (environment IN ('production', 'development', 'test')),
    sequence bigint NOT NULL CHECK (sequence >= 1),
    checkpoint_digest text NOT NULL CHECK (checkpoint_digest ~ '^[0-9a-f]{64}$'),
    signed_checkpoint text NOT NULL CHECK (length(signed_checkpoint) <= 1048576),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, environment, sequence, checkpoint_digest)
);
ALTER TABLE panasa.activation_revocation_checkpoints ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.activation_revocation_checkpoints FORCE ROW LEVEL SECURITY;
CREATE POLICY relay_insert ON panasa.activation_revocation_checkpoints
    FOR INSERT TO panasa_record_relay
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY decider_read ON panasa.activation_revocation_checkpoints
    FOR SELECT TO panasa_decider
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
REVOKE ALL ON panasa.activation_revocation_checkpoints FROM PUBLIC;
GRANT INSERT ON panasa.activation_revocation_checkpoints TO panasa_record_relay;
GRANT SELECT ON panasa.activation_revocation_checkpoints TO panasa_decider;
