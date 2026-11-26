#!/bin/bash
# One-time cluster provisioning (runs only when the data volume is empty).
#
# In a Panasa or customer VPC the SAME roles and grants are created by infrastructure
# (IaC / the database administrator); services never create roles. Passwords are read from
# mounted secret files with psql's \set backtick substitution: never on a command line,
# never in an environment variable, never logged.
#
# Tenant isolation (D16-C decision 1): services NEVER log in as a shared role. Each tenant
# gets its own LOGIN roles (one per workload kind), created by panasa_provisioner and bound
# to exactly one tenant in the protected panasa.tenant_roles mapping. panasa_factory and
# panasa_runtime are NOLOGIN groups that only carry table privileges; tenant roles inherit
# those privileges but can never SET ROLE to them.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set migrator_pw `cat /run/secrets/pg_migrator`
\set provisioner_pw `cat /run/secrets/pg_provisioner`
\set ops_pw `cat /run/secrets/pg_ops`
\set secadmin_pw `cat /run/secrets/pg_secadmin`

-- Migration role: owns the panasa schema and its objects; used ONLY by the migration job.
CREATE ROLE panasa_migrator LOGIN PASSWORD :'migrator_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2;
-- Privilege groups (no login, no password).
CREATE ROLE panasa_factory NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE panasa_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
-- Tenant provisioning (an administrative workload, never a service): creates tenant login
-- roles and registers them. It can administer only the roles it creates (PostgreSQL 16+
-- CREATEROLE semantics) and cannot grant BYPASSRLS, SUPERUSER or REPLICATION.
CREATE ROLE panasa_provisioner LOGIN PASSWORD :'provisioner_pw'
    NOSUPERUSER NOCREATEDB CREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2;
GRANT panasa_factory TO panasa_provisioner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
GRANT panasa_runtime TO panasa_provisioner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
-- D16-C D-B (FR-1). The Decision Authority's privilege group: tenant decider logins inherit
-- it; it records operator decisions. Never granted to a runtime or Factory login.
CREATE ROLE panasa_decider NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
-- Security administration (FR-1, K-2a): signing-key status and per-tenant decision
-- enforcement, through functions only. A person's break-glass identity, never a service.
CREATE ROLE panasa_secadmin NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
CREATE ROLE panasa_secadmin_login LOGIN PASSWORD :'secadmin_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2
    IN ROLE panasa_secadmin;
GRANT panasa_decider TO panasa_provisioner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
-- D16-C D3 (2026-11-10). The customer approval relay's privilege group: each tenant's relay
-- login inherits it; it may only bring customer-SIGNED activation records and revocations into
-- the append-only tables (it verifies them; it cannot mint one). Never granted to a service
-- that decides or runs agents.
CREATE ROLE panasa_record_relay NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT panasa_record_relay TO panasa_provisioner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
-- D16F F7.2 (F72-D4). The audit evidence exporter's privilege group: each tenant's exporter login
-- inherits it; it may only READ its own tenant's audit chain (gated migration 0028).
CREATE ROLE panasa_audit_exporter NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
GRANT panasa_audit_exporter TO panasa_provisioner WITH ADMIN TRUE, INHERIT FALSE, SET FALSE;
-- Rotation and deprovisioning end a tenant role's sessions (pg_terminate_backend). The
-- built-in pg_signal_backend can never signal a superuser; the provisioner holds no
-- table privilege, so this grants termination, not data access.
GRANT pg_signal_backend TO panasa_provisioner;
-- The tenant resource watchdog (enforce_limits) needs session state and start times of
-- tenant sessions. pg_read_all_stats also shows other sessions' statement TEXT; Panasa
-- queries are parameterised (values never appear in the text).
GRANT pg_read_all_stats TO panasa_provisioner;
-- Administrative role: read-only backup and audit (pg_read_all_data + BYPASSRLS so a
-- logical backup is complete). It cannot write, create or own anything.
CREATE ROLE panasa_ops LOGIN PASSWORD :'ops_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS CONNECTION LIMIT 4;
GRANT pg_read_all_data TO panasa_ops;

\unset migrator_pw
\unset provisioner_pw
\unset ops_pw
\unset secadmin_pw

ALTER ROLE panasa_ops SET default_transaction_read_only = on;

-- Database-level privileges and extensions: 20_provision_database.sql (also used to
-- provision isolated test databases).
SQL
