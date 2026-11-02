-- Existing local clusters (initdb only runs on an empty volume). D16-C D-B / K-2a (FR-1).
-- 1. python deploy/local/make_secrets.py          (creates secrets/pg_secadmin)
-- 2. docker compose -f deploy/local/compose.yaml up -d postgres   (mounts the new secret)
-- 3. docker exec -i -u postgres panasa-local-postgres-1 psql -v ON_ERROR_STOP=1 -d panasa \
--        -f - < deploy/local/postgres/upgrade/2026-11-02_decision_authority_roles.sql
-- 4. Existing databases: GRANT CONNECT to the new groups (new ones get it from
--    initdb/20_provision_database.sql), e.g. for the main database:
--        GRANT CONNECT ON DATABASE panasa TO panasa_decider, panasa_secadmin;
-- Same statements as initdb/10_roles.sh; the password is read from the mounted secret.
\set secadmin_pw `cat /run/secrets/pg_secadmin`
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
\unset secadmin_pw
GRANT CONNECT ON DATABASE panasa TO panasa_decider, panasa_secadmin;
