-- 0014 runtime least privilege, decision evidence, delegated subjects
-- (D16-C D-1 follow-up decisions D-A (P1) and E-1).
--
-- What this does NOT do: the runtime role still writes review decisions and
-- reconciliation resolutions itself, so a holder of the runtime credential can still
-- record one for an invented subject. That is PREVENTED only by D-B (a separate decision
-- authority with its own database principal; see D16C_DB_DECISION_AUTHORITY_DESIGN.md).
-- Until then such a write is DETECTED by the evidence verifier
-- (panasa_providers_postgres.decision_evidence), which runs with the Factory's credential.

-- 1. The runtime never deletes a review (unused privilege).
REVOKE DELETE ON panasa.reviews FROM panasa_runtime;

-- 2. Column-level UPDATE: exactly the columns the runtime's own code writes. Who asked,
--    who started the work, what was approved (digest, run, tool, kind), the approval window
--    and the business binding of a duplicate approval are fixed at insert time.
REVOKE UPDATE ON panasa.reviews FROM panasa_runtime;
GRANT UPDATE (status, decided_at, decided_by, decision_token, claimed, claim_token, claimed_at)
    ON panasa.reviews TO panasa_runtime;

REVOKE UPDATE ON panasa.tool_attempts FROM panasa_runtime;
GRANT UPDATE (state, outcome, finished_at, attempts, last_attempt_at, lease_until, claim_token,
              failure_class, last_failure)
    ON panasa.tool_attempts TO panasa_runtime;

REVOKE UPDATE ON panasa.reconciliation_items FROM panasa_runtime;
GRANT UPDATE (lookup_status, lookup_evidence, lookup_at, resolution, resolved_by, resolved_at)
    ON panasa.reconciliation_items TO panasa_runtime;

REVOKE UPDATE ON panasa.duplicate_approvals FROM panasa_runtime;
GRANT UPDATE (consumed_run_id, consumed_call_id, consumed_at)
    ON panasa.duplicate_approvals TO panasa_runtime;

REVOKE UPDATE ON panasa.business_operations FROM panasa_runtime;
GRANT UPDATE (agent_id, run_id, call_id, state, claimed_at, expires_at, settled_at)
    ON panasa.business_operations TO panasa_runtime;

-- 3. A recorded decision is final, for EVERY role (the database enforces what the stores
--    already promise). Status changes only pending -> approved | rejected (with a new
--    decision token) or pending | approved (unclaimed) -> timed_out (the expiry latch);
--    the decision columns change only with such a transition; a claim is irreversible.
--    A rejected review can therefore never become approved, and a recorded decider can
--    never be rewritten.
CREATE FUNCTION panasa.reviews_decision_guard() RETURNS trigger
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
REVOKE ALL ON FUNCTION panasa.reviews_decision_guard() FROM PUBLIC;
CREATE TRIGGER reviews_decision_guard BEFORE UPDATE ON panasa.reviews
    FOR EACH ROW EXECUTE FUNCTION panasa.reviews_decision_guard();

--    A resolution is recorded once and never changed (append-only).
CREATE FUNCTION panasa.reconciliation_resolution_guard() RETURNS trigger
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
REVOKE ALL ON FUNCTION panasa.reconciliation_resolution_guard() FROM PUBLIC;
CREATE TRIGGER reconciliation_resolution_guard BEFORE UPDATE ON panasa.reconciliation_items
    FOR EACH ROW EXECUTE FUNCTION panasa.reconciliation_resolution_guard();

--    Rows are BORN undecided and unresolved: a review is inserted pending, unclaimed and
--    without any decision column; a reconciliation item without a resolution. Otherwise an
--    INSERT would bypass every UPDATE guard above.
CREATE FUNCTION panasa.reviews_insert_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF NEW.status <> 'pending' OR NEW.claimed OR NEW.decided_at IS NOT NULL
       OR NEW.decided_by IS NOT NULL OR NEW.decision_token IS NOT NULL
       OR NEW.claim_token IS NOT NULL OR NEW.claimed_at IS NOT NULL THEN
        RAISE EXCEPTION 'a review is created pending and undecided'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;
REVOKE ALL ON FUNCTION panasa.reviews_insert_guard() FROM PUBLIC;
CREATE TRIGGER reviews_insert_guard BEFORE INSERT ON panasa.reviews
    FOR EACH ROW EXECUTE FUNCTION panasa.reviews_insert_guard();

CREATE FUNCTION panasa.reconciliation_insert_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF NEW.resolution IS NOT NULL OR NEW.resolved_by IS NOT NULL OR NEW.resolved_at IS NOT NULL
    THEN
        RAISE EXCEPTION 'a reconciliation item is created unresolved'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;
REVOKE ALL ON FUNCTION panasa.reconciliation_insert_guard() FROM PUBLIC;
CREATE TRIGGER reconciliation_insert_guard BEFORE INSERT ON panasa.reconciliation_items
    FOR EACH ROW EXECUTE FUNCTION panasa.reconciliation_insert_guard();

--    A business claim whose outcome is UNKNOWN is released only by its reconciliation
--    resolution: it may leave 'unknown' only when the matching reconciliation item is
--    already resolved (the resolution writes the item first, in the same transaction).
--    Otherwise a direct UPDATE could free the business reference with no resolution at
--    all and let a duplicate execute, with no decision row for any verifier to see.
CREATE FUNCTION panasa.business_unknown_release_guard() RETURNS trigger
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
REVOKE ALL ON FUNCTION panasa.business_unknown_release_guard() FROM PUBLIC;
CREATE TRIGGER business_unknown_release_guard BEFORE UPDATE ON panasa.business_operations
    FOR EACH ROW EXECUTE FUNCTION panasa.business_unknown_release_guard();

-- 4. Decision evidence: the verified assertion behind every decision and resolution,
--    kept PERMANENTLY (nonces are pruned an hour after expiry, migration 0013, so they
--    cannot carry evidence). Append-only: the runtime may insert, never update or delete,
--    and may not supply recorded_at (database time is authoritative). At most one row per
--    nonce and per decided resource. The Factory reads it for the detective verifier.
CREATE TABLE panasa.operator_decision_evidence (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    agent_id text NOT NULL,
    issuer text NOT NULL CHECK (issuer <> ''),
    nonce text NOT NULL CHECK (nonce ~ '^[A-Za-z0-9_-]{16,64}$'),
    action text NOT NULL CHECK (action IN ('hitl.decide', 'reconciliation.resolve')),
    resource text NOT NULL,
    subject text NOT NULL CHECK (subject <> ''),
    decision text NOT NULL,
    key_id text NOT NULL,
    assertion text NOT NULL
        CHECK (length(assertion) <= 4096 AND assertion ~ '^pa1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$'),
    recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, issuer, nonce),
    UNIQUE (tenant_id, agent_id, action, resource)
);

ALTER TABLE panasa.operator_decision_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.operator_decision_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON panasa.operator_decision_evidence
    TO panasa_factory, panasa_runtime
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant())
                AND tenant_id = current_setting('app.tenant_id', true));
GRANT SELECT ON panasa.operator_decision_evidence TO panasa_runtime, panasa_factory;
GRANT INSERT (tenant_id, agent_id, issuer, nonce, action, resource, subject, decision, key_id,
              assertion)
    ON panasa.operator_decision_evidence TO panasa_runtime;

-- 5. E-1: the end-user subject the caller NAMED (an API-key application's delegated
--    subject), recorded beside the authenticated principal. NOT verified identity: it is
--    used only to refuse more (a reviewer equal to it), never to authorise. Its source
--    ('delegated' | 'authenticated') is kept with it.
ALTER TABLE panasa.reviews
    ADD COLUMN requested_subject text,
    ADD COLUMN requested_subject_source text
        CHECK (requested_subject_source IN ('delegated', 'authenticated')),
    ADD CHECK ((requested_subject IS NULL) = (requested_subject_source IS NULL));
ALTER TABLE panasa.tool_attempts
    ADD COLUMN initiated_subject text,
    ADD COLUMN initiated_subject_source text
        CHECK (initiated_subject_source IN ('delegated', 'authenticated')),
    ADD CHECK ((initiated_subject IS NULL) = (initiated_subject_source IS NULL));
