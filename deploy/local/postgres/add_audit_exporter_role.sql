-- One-time, idempotent cluster bootstrap for an EXISTING local cluster (D16F F7.2, F72-D4): the
-- audit evidence exporter's privilege group that initdb/10_roles.sh creates on a fresh cluster.
-- Run by the bootstrap superuser (in a VPC: by infrastructure). Creates no login, no password,
-- and grants no table privilege (gated migration 0028 does, per DISPOSABLE database only).
DO $exporter$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panasa_audit_exporter') THEN
        CREATE ROLE panasa_audit_exporter NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$exporter$;
GRANT panasa_audit_exporter TO panasa_provisioner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
