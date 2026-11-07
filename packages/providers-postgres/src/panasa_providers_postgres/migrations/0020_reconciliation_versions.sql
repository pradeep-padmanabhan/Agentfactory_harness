-- 0020 ACT-1 (D16-C, 2026-11-07): the agent version a reconciliation binds to is the ORIGINAL
-- version the tool call ran under, persisted with the attempt and the item. Additive; it
-- changes no existing privilege (the runtime's INSERT on these tables is table-level, so the
-- new columns need no grant) and none of the 21 the global contract (0019) revokes.
--
-- * tool_attempts.agent_version: written once by the runtime, from its own verified
--   definition, when the attempt starts. NULL for attempts that predate this migration.
-- * reconciliation_items.agent_version: set by the DATABASE when the item is opened, from the
--   linked attempt (else the linked review). Whatever the inserting caller supplies is
--   discarded. When attempt and review disagree it is left NULL: unverifiable, fail closed.
-- * Both are immutable once written, for every role.
-- * The Decision Authority may read the Factory's stored definition artifact of its own
--   tenant's agent versions, to verify the persisted version against it.

ALTER TABLE panasa.tool_attempts ADD COLUMN agent_version integer CHECK (agent_version >= 1);
ALTER TABLE panasa.reconciliation_items
    ADD COLUMN agent_version integer CHECK (agent_version >= 1);

CREATE FUNCTION panasa.reconciliation_item_version() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = pg_catalog
    AS $$
DECLARE
    attempt_version integer;
    review_version integer;
BEGIN
    IF NEW.call_id IS NOT NULL THEN
        SELECT a.agent_version INTO attempt_version FROM panasa.tool_attempts a
         WHERE a.tenant_id = NEW.tenant_id AND a.agent_id = NEW.agent_id
           AND a.run_id = NEW.run_id AND a.call_id = NEW.call_id;
    END IF;
    IF NEW.review_id IS NOT NULL THEN
        SELECT r.agent_version INTO review_version FROM panasa.reviews r
         WHERE r.tenant_id = NEW.tenant_id AND r.agent_id = NEW.agent_id
           AND r.review_id = NEW.review_id;
    END IF;
    NEW.agent_version := CASE
        WHEN attempt_version IS NOT NULL AND review_version IS NOT NULL
             AND attempt_version <> review_version THEN NULL   -- inconsistent: unverifiable
        ELSE coalesce(attempt_version, review_version)
    END;
    RETURN NEW;
END
$$;
CREATE TRIGGER reconciliation_item_version BEFORE INSERT ON panasa.reconciliation_items
    FOR EACH ROW EXECUTE FUNCTION panasa.reconciliation_item_version();
-- trigger functions fire without the caller holding EXECUTE: no role may call them directly
REVOKE ALL ON FUNCTION panasa.reconciliation_item_version() FROM PUBLIC;

CREATE FUNCTION panasa.agent_version_immutable() RETURNS trigger
    LANGUAGE plpgsql SECURITY INVOKER
    SET search_path = pg_catalog
    AS $$
BEGIN
    IF NEW.agent_version IS DISTINCT FROM OLD.agent_version THEN
        RAISE EXCEPTION 'the recorded agent version is immutable'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$$;
CREATE TRIGGER tool_attempts_version_immutable BEFORE UPDATE ON panasa.tool_attempts
    FOR EACH ROW EXECUTE FUNCTION panasa.agent_version_immutable();
CREATE TRIGGER reconciliation_items_version_immutable
    BEFORE UPDATE ON panasa.reconciliation_items
    FOR EACH ROW EXECUTE FUNCTION panasa.agent_version_immutable();
REVOKE ALL ON FUNCTION panasa.agent_version_immutable() FROM PUBLIC;

-- the Decision Authority verifies a persisted version against the stored definition artifact
GRANT SELECT (tenant_id, agent_id, version, artifact, definition_hash)
    ON panasa.agent_versions TO panasa_decider;
CREATE POLICY decider_read ON panasa.agent_versions FOR SELECT TO panasa_decider
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
