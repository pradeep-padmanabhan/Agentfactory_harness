-- Database-level provisioning for the audit evidence exporter (D16F F7.2, F72-D4), run by the
-- platform administrator once per database IN WHICH gated migration 0028 is activated
-- (disposable databases only until separately approved). Kept out of
-- initdb/20_provision_database.sql so databases on clusters without the exporter group are
-- provisioned exactly as before.
DO $exporter$
BEGIN
    EXECUTE format('GRANT CONNECT ON DATABASE %I TO panasa_audit_exporter', current_database());
END
$exporter$;
