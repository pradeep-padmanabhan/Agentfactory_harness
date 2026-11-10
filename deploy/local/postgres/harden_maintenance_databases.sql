-- E-1 (D16-C, 2026-11-10): PROPOSED cluster hardening, NOT applied to any persistent cluster
-- (separate approval needed; validated on a disposable cluster by
-- deploy/local/e1_maintenance_hardening.py). Run once by the bootstrap superuser.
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
