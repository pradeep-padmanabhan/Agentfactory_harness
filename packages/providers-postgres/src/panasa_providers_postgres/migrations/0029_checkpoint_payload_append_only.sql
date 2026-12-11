-- 0029 append-only checkpoint payloads (P2-R1 SEC-F03, D-F03-2; defence in depth behind the
-- D-F03-1 keyed MAC). GATED: approved for implementation and testing on DISPOSABLE databases
-- only; never applied by a routine run or to a persistent database without separate approval.
--
-- * UPDATE of a payload row is allowed only when the row is unchanged: the idempotent upsert
--   retry after an ambiguous commit. No role can rewrite stored payload bytes in place. The
--   store addresses payloads by content (``payloads/<run>/<sequence>/<sha256 prefix>``), so
--   a save retried with DIFFERENT bytes (after a crash before its checkpoint committed)
--   writes a new row instead of rewriting the orphan.
-- * DELETE is refused to every application role. No retention purge of checkpoint payloads
--   exists today; a future purge is an operator procedure (panasa_ops), never the runtime.
-- * The runtime loses its unused DELETE privilege on the table.
-- * Nothing else changes: the runtime still inserts payloads and upserts them as before.

CREATE FUNCTION panasa.checkpoint_payloads_append_only() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF TG_OP = 'DELETE' THEN
        IF NOT pg_catalog.pg_has_role(session_user, 'panasa_ops', 'MEMBER') THEN
            RAISE EXCEPTION 'checkpoint payloads are append-only'
                USING ERRCODE = 'check_violation';
        END IF;
        RETURN OLD;
    END IF;
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.agent_id IS DISTINCT FROM OLD.agent_id
       OR NEW.ref IS DISTINCT FROM OLD.ref OR NEW.body IS DISTINCT FROM OLD.body THEN
        RAISE EXCEPTION 'checkpoint payloads are append-only' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;
REVOKE ALL ON FUNCTION panasa.checkpoint_payloads_append_only() FROM PUBLIC;
CREATE TRIGGER checkpoint_payloads_append_only BEFORE UPDATE OR DELETE
    ON panasa.checkpoint_payloads
    FOR EACH ROW EXECUTE FUNCTION panasa.checkpoint_payloads_append_only();

REVOKE DELETE ON panasa.checkpoint_payloads FROM panasa_runtime;
