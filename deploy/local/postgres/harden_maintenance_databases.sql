-- E-1 (D16-C; approved and applied to the local persistent cluster 2026-11-11 by
-- deploy/local/e1_persistent_apply.py; validated on a disposable cluster by
-- deploy/local/e1_maintenance_hardening.py). For EXISTING clusters; new clusters get the same
-- statements from initdb/30_harden_maintenance_databases.sql. Idempotent; run by the bootstrap
-- superuser.
--
-- PostgreSQL grants PUBLIC CONNECT and TEMPORARY on the maintenance databases. Every role
-- of the cluster therefore inherits them: tenant logins (runtime, Factory, decider, relay),
-- the migrator, the provisioner, operations and security administration can all connect to
-- `postgres` and `template1` and create temporary objects there. None of them needs to:
-- Panasa services connect only to their own provisioned database (whose PUBLIC rights
-- 20_provision_database.sql already revokes), and only the bootstrap superuser (which
-- bypasses these checks) administers the cluster.
--
-- template1 stays a valid template: CREATE DATABASE needs no CONNECT on it, and a new
-- database does not inherit its ACL (20_provision_database.sql provisions each one).
REVOKE CONNECT, TEMPORARY ON DATABASE postgres FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE template1 FROM PUBLIC;
