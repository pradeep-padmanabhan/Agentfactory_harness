-- 0011 reviewed tool idempotency capability records (D16-C tool idempotency plan
-- revision 3, §3.4, N6). Factory-side only: the runtime never reads these tables; an
-- APPROVED record reaches a runtime only embedded in a published, hash-covered definition.
--
-- tool_capabilities: a draft is authored, then approved by a DIFFERENT person who holds a
-- capability-approver grant; the approved record (canonical JSON) and its digest are then
-- immutable. The only later change is status 'approved' -> 'revoked' (append-only history:
-- a new version is a new row). Rows are never deleted by an application role.
-- capability_approvers: an approver grant, issued by ANOTHER tenant admin.

CREATE TABLE panasa.tool_capabilities (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    capability_id text NOT NULL,
    version integer NOT NULL CHECK (version >= 1),
    connector_id text NOT NULL,
    operation text NOT NULL,
    draft text NOT NULL,
    status text NOT NULL CHECK (status IN ('draft', 'approved', 'revoked')),
    record text,
    digest text CHECK (digest IS NULL OR digest ~ '^sha256:[0-9a-f]{64}$'),
    authored_by text NOT NULL,
    authored_at text NOT NULL,
    approved_by text,
    approved_at text,
    revoked_by text,
    revoked_at text,
    PRIMARY KEY (tenant_id, capability_id, version),
    CHECK (approved_by IS NULL OR approved_by <> authored_by),
    CHECK ((status = 'draft') = (record IS NULL)),
    CHECK ((record IS NULL) = (digest IS NULL)),
    CHECK ((status = 'revoked') = (revoked_by IS NOT NULL))
);

CREATE FUNCTION panasa.tool_capabilities_immutable() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF OLD.status <> 'draft' AND (
        NEW.record IS DISTINCT FROM OLD.record
        OR NEW.digest IS DISTINCT FROM OLD.digest
        OR NEW.draft IS DISTINCT FROM OLD.draft
        OR NEW.approved_by IS DISTINCT FROM OLD.approved_by
        OR NEW.approved_at IS DISTINCT FROM OLD.approved_at
        OR NEW.authored_by IS DISTINCT FROM OLD.authored_by
        OR NEW.connector_id IS DISTINCT FROM OLD.connector_id
        OR NEW.operation IS DISTINCT FROM OLD.operation
        OR (OLD.status = 'revoked')
        OR (NEW.status NOT IN ('approved', 'revoked'))
    ) THEN
        RAISE EXCEPTION 'an approved capability record is immutable';
    END IF;
    RETURN NEW;
END
$$;
REVOKE ALL ON FUNCTION panasa.tool_capabilities_immutable() FROM PUBLIC;
CREATE TRIGGER tool_capabilities_immutable BEFORE UPDATE ON panasa.tool_capabilities
    FOR EACH ROW EXECUTE FUNCTION panasa.tool_capabilities_immutable();

CREATE TABLE panasa.capability_approvers (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    user_id text NOT NULL,
    granted_by text NOT NULL CHECK (granted_by <> user_id),
    granted_at text NOT NULL,
    PRIMARY KEY (tenant_id, user_id)
);

DO $rls$
DECLARE
    t text;
BEGIN
    FOREACH t IN ARRAY ARRAY['tool_capabilities', 'capability_approvers'] LOOP
        EXECUTE format('ALTER TABLE panasa.%I ENABLE ROW LEVEL SECURITY', t);
        EXECUTE format('ALTER TABLE panasa.%I FORCE ROW LEVEL SECURITY', t);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON panasa.%I TO panasa_factory, panasa_runtime '
            'USING (tenant_id = (SELECT panasa.session_tenant()) '
            '       AND tenant_id = current_setting(''app.tenant_id'', true)) '
            'WITH CHECK (tenant_id = (SELECT panasa.session_tenant()) '
            '            AND tenant_id = current_setting(''app.tenant_id'', true))',
            t
        );
    END LOOP;
END
$rls$;

GRANT SELECT, INSERT, UPDATE ON panasa.tool_capabilities TO panasa_factory;
GRANT SELECT, INSERT, DELETE ON panasa.capability_approvers TO panasa_factory;
