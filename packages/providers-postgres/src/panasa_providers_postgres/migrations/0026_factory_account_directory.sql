-- 0026 Factory account directory (D16F-C3/C4, AR-1118-10/11, approved 2026-11-18 for LOCAL
-- implementation). GATED: applied only by `panasa-db migrate --activate factory_account_directory`,
-- on disposable databases. Never applied to a persistent database without separate approval.
-- Additive. Independent of 0019, 0024 and 0025 (it neither depends on them nor is depended on).
--
-- The persistent, customer-controlled account directory for identity-provider (Cognito) mode.
-- A Cognito token AUTHENTICATES a user; it never authorises a tenant by itself. On EVERY
-- authenticated request the Factory reads the subject's row IN THE CLAIMED TENANT (the tenant's
-- own Factory login, so row-level security confines the lookup to that tenant): the row must
-- exist, be 'active', and carry the role the token presents. A missing, suspended or revoked
-- row is refused even while the token is unexpired; an unreachable directory is refused too.
--
-- * factory_accounts: one row per (tenant, IdP subject). 'revoked' is terminal. Only status,
--   role and runtime scopes ever change; tenant, subject and email are immutable. No DELETE.
-- * factory_account_events: append-only history of every status/role/scope change (who, why,
--   when). UPDATE and DELETE are refused for everyone (not superuser-proof: trigger-based).
-- * factory_token_revocations: server-side revocation that survives restarts and is shared by
--   every Factory process: by access-token id, by refresh-token lineage, or by subject
--   (tokens issued at or before a time). Complements, never replaces, the status check.

CREATE TABLE panasa.factory_accounts (
    tenant_id text NOT NULL CHECK (tenant_id <> '' AND length(tenant_id) <= 128),
    subject text NOT NULL CHECK (subject <> '' AND length(subject) <= 256),
    email text NOT NULL CHECK (email <> '' AND length(email) <= 254 AND email = lower(email)),
    role text NOT NULL CHECK (role IN ('admin', 'developer', 'analyst', 'auditor')),
    status text NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'suspended', 'revoked')),
    runtime_scopes text[] NOT NULL DEFAULT '{}',
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    status_changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, subject),
    UNIQUE (tenant_id, email)
);

CREATE FUNCTION panasa.factory_accounts_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
        OR NEW.subject IS DISTINCT FROM OLD.subject
        OR NEW.email IS DISTINCT FROM OLD.email
        OR NEW.created_at IS DISTINCT FROM OLD.created_at THEN
        RAISE EXCEPTION 'factory account identity is immutable';
    END IF;
    IF OLD.status = 'revoked' THEN
        RAISE EXCEPTION 'a revoked factory account is terminal';
    END IF;
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        NEW.status_changed_at := clock_timestamp();
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION panasa.factory_accounts_guard() FROM PUBLIC;
CREATE TRIGGER factory_accounts_guard BEFORE UPDATE ON panasa.factory_accounts
    FOR EACH ROW EXECUTE FUNCTION panasa.factory_accounts_guard();

CREATE TABLE panasa.factory_account_events (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    event_id bigint GENERATED ALWAYS AS IDENTITY,
    subject text NOT NULL,
    change text NOT NULL CHECK (change IN ('provisioned', 'status', 'role', 'runtime_scopes')),
    old_value text,
    new_value text NOT NULL,
    actor text NOT NULL CHECK (actor <> ''),
    reason text NOT NULL CHECK (reason <> '' AND length(reason) <= 512),
    at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, subject) REFERENCES panasa.factory_accounts (tenant_id, subject)
);

CREATE FUNCTION panasa.factory_account_events_append_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    RAISE EXCEPTION 'factory account events are append-only';
END
$$;
REVOKE ALL ON FUNCTION panasa.factory_account_events_append_only() FROM PUBLIC;
CREATE TRIGGER factory_account_events_append_only BEFORE UPDATE OR DELETE
    ON panasa.factory_account_events
    FOR EACH ROW EXECUTE FUNCTION panasa.factory_account_events_append_only();

CREATE TABLE panasa.factory_token_revocations (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    kind text NOT NULL CHECK (kind IN ('token', 'origin', 'subject')),
    value text NOT NULL CHECK (value <> '' AND length(value) <= 256),
    effective_at timestamptz NOT NULL,
    expires_at timestamptz,
    revoked_by text NOT NULL CHECK (revoked_by <> ''),
    PRIMARY KEY (tenant_id, kind, value),
    CHECK ((kind = 'subject') = (expires_at IS NULL))
);

DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['factory_accounts', 'factory_account_events',
                             'factory_token_revocations'] LOOP
        EXECUTE format('REVOKE ALL ON panasa.%I FROM PUBLIC', t);
        EXECUTE format('ALTER TABLE panasa.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE panasa.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON panasa.%I TO panasa_factory '
            'USING (tenant_id = (SELECT panasa.session_tenant()) '
            '       AND tenant_id = current_setting(''app.tenant_id'', true)) '
            'WITH CHECK (tenant_id = (SELECT panasa.session_tenant()) '
            '            AND tenant_id = current_setting(''app.tenant_id'', true))',
            t
        );
    END LOOP;
END
$rls$;

-- The Factory only. Runtimes, the Decision Authority and the relay get nothing here.
GRANT SELECT, INSERT, UPDATE (role, status, runtime_scopes) ON panasa.factory_accounts
    TO panasa_factory;
GRANT SELECT, INSERT ON panasa.factory_account_events TO panasa_factory;
GRANT SELECT, INSERT, UPDATE (effective_at, expires_at, revoked_by)
    ON panasa.factory_token_revocations TO panasa_factory;
