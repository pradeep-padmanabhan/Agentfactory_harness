-- One-time, idempotent cluster bootstrap for an EXISTING local cluster (D16-C D3): the
-- relay privilege group that initdb/10_roles.sh creates on a fresh cluster. Run by the
-- bootstrap superuser (in a VPC: by infrastructure). Creates no login, no password, and
-- grants no table privilege (migration 0022 does, per database).
DO $relay$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'panasa_record_relay') THEN
        CREATE ROLE panasa_record_relay NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
END
$relay$;
GRANT panasa_record_relay TO panasa_provisioner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
