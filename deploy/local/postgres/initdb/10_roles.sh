#!/bin/bash
# One-time cluster provisioning (runs only when the data volume is empty).
#
# In a Panasa or customer VPC the SAME roles and grants are created by infrastructure
# (IaC / the database administrator); services never create roles. Passwords are read from
# mounted secret files with psql's \set backtick substitution: never on a command line,
# never in an environment variable, never logged.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" <<'SQL'
\set migrator_pw `cat /run/secrets/pg_migrator`
\set factory_pw `cat /run/secrets/pg_factory`
\set runtime_pw `cat /run/secrets/pg_runtime`
\set ops_pw `cat /run/secrets/pg_ops`

-- Migration role: owns the panasa schema and its objects; used ONLY by the migration job.
CREATE ROLE panasa_migrator LOGIN PASSWORD :'migrator_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 2;
-- Application roles: no DDL, no ownership, subject to row-level security.
CREATE ROLE panasa_factory LOGIN PASSWORD :'factory_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 40;
CREATE ROLE panasa_runtime LOGIN PASSWORD :'runtime_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS CONNECTION LIMIT 80;
-- Administrative role: read-only backup and audit (pg_read_all_data + BYPASSRLS so a
-- logical backup is complete). It cannot write, create or own anything.
CREATE ROLE panasa_ops LOGIN PASSWORD :'ops_pw'
    NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION BYPASSRLS CONNECTION LIMIT 4;
GRANT pg_read_all_data TO panasa_ops;

\unset migrator_pw
\unset factory_pw
\unset runtime_pw
\unset ops_pw

-- Bounded sessions for the application roles.
ALTER ROLE panasa_factory SET statement_timeout = '60s';
ALTER ROLE panasa_factory SET idle_in_transaction_session_timeout = '30s';
ALTER ROLE panasa_runtime SET statement_timeout = '10s';
ALTER ROLE panasa_runtime SET idle_in_transaction_session_timeout = '15s';
ALTER ROLE panasa_ops SET default_transaction_read_only = on;

-- Database-level privileges and extensions: 20_provision_database.sql (also used to
-- provision isolated test databases).
SQL
