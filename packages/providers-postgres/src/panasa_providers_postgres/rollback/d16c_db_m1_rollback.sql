-- REVIEWED ROLLBACK of D16-C D-B M1 (migrations 0015, 0016, 0017). NOT a bundled migration:
-- applied by the MIGRATION role, as a deliberate forward change, ONLY with explicit approval
-- (D16C_DB_FINAL_REVIEW.md §8). It removes privileges, policies and guard logic; it deletes
-- or rewrites NO row: decisions, evidence, nonces, the enforcement history, the key registry
-- and the legacy snapshot are all kept (append-only record), and the runtime's K-2a key
-- check keeps working (the registry and its reader functions stay).
--
-- Preconditions (the first is checked here): every tenant has been DOWNGRADED to
-- runtime_recorded through panasa.set_decision_enforcement (each one alarmed and recorded);
-- no Decision Authority is running.

DO $precondition$
BEGIN
    IF EXISTS (SELECT 1 FROM panasa.decision_enforcement e
               WHERE e.state <> 'runtime_recorded') THEN
        RAISE EXCEPTION 'downgrade every tenant to runtime_recorded first'
            USING ERRCODE = 'check_violation';
    END IF;
END
$precondition$;

-- 1. The 0014 guards, verbatim (per-tenant enforcement logic removed).
CREATE OR REPLACE FUNCTION panasa.reviews_decision_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF NEW.status IS DISTINCT FROM OLD.status THEN
        IF NOT (
            (OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected')
             AND OLD.decision_token IS NULL AND NEW.decision_token IS NOT NULL)
            OR (OLD.status IN ('pending', 'approved') AND NEW.status = 'timed_out'
                AND NOT OLD.claimed
                AND NEW.decision_token IS NOT DISTINCT FROM OLD.decision_token
                AND NEW.decided_by IS NOT DISTINCT FROM OLD.decided_by)
        ) THEN
            RAISE EXCEPTION 'review status % -> % refused', OLD.status, NEW.status
                USING ERRCODE = 'check_violation';
        END IF;
    ELSIF NEW.decision_token IS DISTINCT FROM OLD.decision_token
          OR NEW.decided_by IS DISTINCT FROM OLD.decided_by
          OR NEW.decided_at IS DISTINCT FROM OLD.decided_at THEN
        RAISE EXCEPTION 'a review decision is final' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.claimed AND (NOT NEW.claimed
                        OR NEW.claim_token IS DISTINCT FROM OLD.claim_token
                        OR NEW.claimed_at IS DISTINCT FROM OLD.claimed_at) THEN
        RAISE EXCEPTION 'a review claim is final' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE OR REPLACE FUNCTION panasa.reconciliation_resolution_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF OLD.resolution IS NOT NULL AND (
        NEW.resolution IS DISTINCT FROM OLD.resolution
        OR NEW.resolved_by IS DISTINCT FROM OLD.resolved_by
        OR NEW.resolved_at IS DISTINCT FROM OLD.resolved_at
    ) THEN
        RAISE EXCEPTION 'a reconciliation resolution is final' USING ERRCODE = 'check_violation';
    END IF;
    IF OLD.resolution IS NULL AND NEW.resolution IS NOT NULL AND NEW.resolved_by IS NULL THEN
        RAISE EXCEPTION 'a resolution names who resolved it' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;

CREATE OR REPLACE FUNCTION panasa.business_unknown_release_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF OLD.state = 'unknown' AND NEW.state IS DISTINCT FROM 'unknown' AND NOT EXISTS (
        SELECT 1 FROM panasa.reconciliation_items i
        WHERE i.tenant_id = OLD.tenant_id AND i.agent_id = OLD.agent_id
          AND i.run_id = OLD.run_id AND i.call_id = OLD.call_id
          AND i.resolution IS NOT NULL
    ) THEN
        RAISE EXCEPTION 'an unknown business outcome is released only by its resolution'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;

DROP TRIGGER duplicate_approvals_insert_guard ON panasa.duplicate_approvals;
DROP FUNCTION panasa.duplicate_approvals_insert_guard();

-- 2. The decider principal loses every privilege and policy it was given.
REVOKE ALL ON panasa.reviews, panasa.reconciliation_items, panasa.tool_attempts,
    panasa.business_operations, panasa.operator_assertion_nonces,
    panasa.operator_decision_evidence, panasa.approved_agents, panasa.review_grants,
    panasa.schema_migrations FROM panasa_decider;
REVOKE EXECUTE ON FUNCTION panasa.session_tenant(), panasa.append_audit_event(text),
    panasa.session_workload(), panasa.decision_enforcement_state(text),
    panasa.signing_key_status(text, text) FROM panasa_decider;
ALTER POLICY tenant_isolation ON panasa.reviews TO panasa_factory, panasa_runtime;
ALTER POLICY tenant_isolation ON panasa.reconciliation_items TO panasa_factory, panasa_runtime;
ALTER POLICY tenant_isolation ON panasa.tool_attempts TO panasa_factory, panasa_runtime;
ALTER POLICY tenant_isolation ON panasa.business_operations TO panasa_factory, panasa_runtime;
ALTER POLICY tenant_isolation ON panasa.operator_decision_evidence TO panasa_factory, panasa_runtime;
ALTER POLICY tenant_isolation ON panasa.approved_agents TO panasa_factory, panasa_runtime;
ALTER POLICY tenant_isolation ON panasa.operator_assertion_nonces TO panasa_runtime;
DROP POLICY prune_only_long_expired_decider ON panasa.operator_assertion_nonces;
DROP POLICY decider_read ON panasa.review_grants;
-- 3. Decider rights granted by migrations AFTER this script was reviewed (0018 heartbeat,
--    0020 stored-definition read, 0021 activation-record read, 0022 revocation read, 0023 checkpoint read), so that "every privilege"
--    stays true (amended 2026-11-09, found by the strengthened rollback test). Each step is
--    skipped when its object does not exist (a database at an earlier schema).
DO $later$
BEGIN
    IF to_regprocedure('panasa.decision_authority_heartbeat()') IS NOT NULL THEN
        REVOKE EXECUTE ON FUNCTION panasa.decision_authority_heartbeat() FROM panasa_decider;
    END IF;
    IF to_regclass('panasa.agent_versions') IS NOT NULL THEN
        REVOKE ALL ON panasa.agent_versions FROM panasa_decider;  -- and its column grants
        DROP POLICY IF EXISTS decider_read ON panasa.agent_versions;
    END IF;
    IF to_regclass('panasa.activation_records') IS NOT NULL THEN
        REVOKE ALL ON panasa.activation_records FROM panasa_decider;
        DROP POLICY IF EXISTS decider_read ON panasa.activation_records;
    END IF;
    IF to_regclass('panasa.activation_revocations') IS NOT NULL THEN  -- 0022 (D16-C D3)
        REVOKE ALL ON panasa.activation_revocations FROM panasa_decider;
        DROP POLICY IF EXISTS decider_read ON panasa.activation_revocations;
    END IF;
    IF to_regclass('panasa.activation_revocation_checkpoints') IS NOT NULL THEN  -- 0023 (B-1)
        REVOKE ALL ON panasa.activation_revocation_checkpoints FROM panasa_decider;
        DROP POLICY IF EXISTS decider_read ON panasa.activation_revocation_checkpoints;
    END IF;
END
$later$;
REVOKE USAGE ON SCHEMA panasa FROM panasa_decider;
