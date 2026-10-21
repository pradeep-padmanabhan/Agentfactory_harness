-- Existing local clusters (initdb only runs on an empty volume):
--   docker exec -u postgres panasa-local-postgres-1 psql -d panasa -f - < this file
-- Same grant as initdb/10_roles.sh (D16-C decision 1: rotation ends old sessions).
GRANT pg_signal_backend TO panasa_provisioner;
-- The tenant resource watchdog reads session state (enforce_limits).
GRANT pg_read_all_stats TO panasa_provisioner;
