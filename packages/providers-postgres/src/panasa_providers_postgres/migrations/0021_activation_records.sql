-- 0021 customer-signed activation records for the Decision Authority (D16-C, design
-- D16C_DB_0019_DEV_ACTIVATION.md §4.2; additive). The Decision Authority records a decision or
-- a resolution only for an agent version the CUSTOMER authorised: a SignedActivationRecord
-- (panasa_runtime_core.config.activation) verified with trust anchors from the Decision
-- Authority's own read-only configuration. This table only TRANSPORTS such records: whoever
-- can write a row still cannot forge a signature, so trust never comes from here.
--
-- * Append-only for every application role (no UPDATE or DELETE privilege anywhere).
-- * The Factory relays records it receives from the customer's approval system (INSERT) and
--   reads them; the decider only reads them; the runtime has no access (it verifies its own
--   activation through its own source). Each role sees only its own tenant.
-- * record_digest is informational (SHA-256 of the canonical signed record, as the writer
--   computed it); the Decision Authority re-derives everything from signed_record itself.

CREATE TABLE panasa.activation_records (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    version integer NOT NULL CHECK (version >= 1),
    environment text NOT NULL CHECK (environment IN ('production', 'development', 'test')),
    record_digest text NOT NULL CHECK (record_digest ~ '^[0-9a-f]{64}$'),
    signed_record text NOT NULL CHECK (length(signed_record) <= 16384),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, version, record_digest)
);
ALTER TABLE panasa.activation_records ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.activation_records FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON panasa.activation_records TO panasa_factory
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY decider_read ON panasa.activation_records FOR SELECT TO panasa_decider
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT, INSERT ON panasa.activation_records TO panasa_factory;
GRANT SELECT ON panasa.activation_records TO panasa_decider;
