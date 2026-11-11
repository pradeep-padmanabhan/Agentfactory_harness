-- E-1 (D16-C, approved 2026-11-11): cluster bootstrap hardening of the maintenance
-- databases, applied on every NEW cluster (runs once, after 10_roles.sh and
-- 20_provision_database.sql, as the bootstrap superuser). Existing clusters: apply
-- ../harden_maintenance_databases.sql (identical statements; idempotent).
--
-- PostgreSQL grants PUBLIC CONNECT and TEMPORARY on `postgres` and `template1`. No Panasa
-- role needs them: services connect only to their own provisioned database, and only the
-- bootstrap superuser (which bypasses these checks) administers the cluster. template1 stays
-- a valid template (CREATE DATABASE needs no CONNECT on it; a new database does not inherit
-- its ACL). Validated: deploy/local/e1_maintenance_hardening.py (disposable cluster) and
-- deploy/local/e1_persistent_apply.py (the persistent local cluster).
REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE template1 FROM PUBLIC;
