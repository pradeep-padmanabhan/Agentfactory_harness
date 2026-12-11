-- 0030 approval-bound checkpoint commitments (P2-R1 SEC-F03 Gap 2). GATED: approved for
-- implementation and testing on DISPOSABLE databases only; never applied by a routine run or
-- to a persistent database without separate approval.
--
-- Threat: a COMPROMISED runtime identity holds the runtime database login AND the runtime key
-- ring, so it can re-MAC a forged checkpoint (D-F03-1 does not claim that attacker). For the
-- trust-relevant boundary, a human review, the integrity evidence is held outside the
-- runtime's write privileges:
--
-- * At the pause, AFTER the paused checkpoint is saved, the runtime asks the database to
--   record the review's commitment: (checkpoint sequence, sha256 of the stored payload).
--   panasa.commit_review_checkpoint (SECURITY DEFINER) computes the digest ITSELF from the
--   stored rows and records it once; the runtime login has no UPDATE on these columns and
--   cannot insert a review that already carries one.
-- * Every claim (resume) and every decision (the Decision Authority's approve / reject) of a
--   review re-checks, inside the same statement, that the run's stored checkpoint is still
--   exactly the committed one; otherwise SQLSTATE PD004 checkpoint_commitment_mismatch and
--   nothing changes. A review without a commitment is never claimed or decided.
-- * Ordinary (non-review) checkpoints are untouched: no synchronous authority dependency is
--   added to them (the design rejected exactly that).
-- * Residual (documented): a runtime compromised AT the pause commits to what it wrote then;
--   checkpoints that never cross a review boundary are protected only by D-F03-1.

-- 1. The commitment columns ------------------------------------------------------------------
ALTER TABLE panasa.reviews
    ADD COLUMN checkpoint_sequence integer CHECK (checkpoint_sequence >= 0),
    ADD COLUMN checkpoint_digest text CHECK (checkpoint_digest ~ '^[0-9a-f]{64}$'),
    ADD COLUMN checkpoint_committed_at timestamptz,
    ADD CONSTRAINT reviews_commitment_complete CHECK (
        (checkpoint_sequence IS NULL) = (checkpoint_digest IS NULL)
        AND (checkpoint_digest IS NULL) = (checkpoint_committed_at IS NULL));
-- (The runtime's column-level UPDATE grants (0014/0019) name their columns explicitly, so the
-- new columns are writable by NO application role. INSERT is table-level: guarded below.)

-- 2. The owner reads the run's checkpoint and payload only for the caller's own tenant ------
CREATE POLICY commitment_read ON panasa.checkpoints FOR SELECT TO panasa_migrator
    USING (tenant_id = (SELECT panasa.session_tenant()));
CREATE POLICY commitment_read ON panasa.checkpoint_payloads FOR SELECT TO panasa_migrator
    USING (tenant_id = (SELECT panasa.session_tenant()));
CREATE POLICY commitment_read ON panasa.reviews FOR SELECT TO panasa_migrator
    USING (tenant_id = (SELECT panasa.session_tenant()));
CREATE POLICY commitment_record ON panasa.reviews FOR UPDATE TO panasa_migrator
    USING (tenant_id = (SELECT panasa.session_tenant()))
    WITH CHECK (tenant_id = (SELECT panasa.session_tenant()));

-- 3. Does the run's stored checkpoint still match a commitment? -----------------------------
CREATE FUNCTION panasa.review_commitment_holds(p_tenant text, p_agent text, p_run text,
                                               p_sequence integer, p_digest text)
    RETURNS boolean
    LANGUAGE plpgsql STABLE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    stored_sequence integer;
    stored_ref text;
    stored_digest text;
    stored_body bytea;
BEGIN
    IF p_tenant IS NULL OR p_tenant IS DISTINCT FROM panasa.session_tenant()
       OR p_sequence IS NULL OR p_digest IS NULL THEN
        RETURN false;
    END IF;
    SELECT c.sequence, c.body ->> 'payload_ref', c.body ->> 'payload_digest'
        INTO stored_sequence, stored_ref, stored_digest
        FROM panasa.checkpoints c
        WHERE c.tenant_id = p_tenant AND c.agent_id = p_agent AND c.run_id = p_run;
    IF NOT FOUND OR stored_sequence IS DISTINCT FROM p_sequence
       OR stored_digest IS DISTINCT FROM p_digest THEN
        RETURN false;
    END IF;
    SELECT p.body INTO stored_body FROM panasa.checkpoint_payloads p
        WHERE p.tenant_id = p_tenant AND p.agent_id = p_agent AND p.ref = stored_ref;
    IF NOT FOUND THEN
        RETURN false;
    END IF;
    RETURN pg_catalog.encode(pg_catalog.sha256(stored_body), 'hex') = p_digest;
END
$$;
REVOKE ALL ON FUNCTION panasa.review_commitment_holds(text, text, text, integer, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.review_commitment_holds(text, text, text, integer, text)
    TO panasa_runtime, panasa_decider;

-- 4. Record a commitment (the runtime's only write path to it) ------------------------------
CREATE FUNCTION panasa.commit_review_checkpoint(p_agent text, p_review_id text, p_run text,
                                                p_sequence integer, p_digest text)
    RETURNS void
    LANGUAGE plpgsql VOLATILE SECURITY DEFINER
    SET search_path = pg_catalog
    AS $$
DECLARE
    tenant text := panasa.session_tenant();
    r record;
BEGIN
    IF tenant IS NULL OR panasa.session_workload() IS DISTINCT FROM 'runtime'
       OR tenant IS DISTINCT FROM current_setting('app.tenant_id', true) THEN
        RAISE EXCEPTION 'commitment of another tenant' USING ERRCODE = 'insufficient_privilege';
    END IF;
    SELECT v.run_id, v.status, v.claimed, v.checkpoint_sequence, v.checkpoint_digest INTO r
        FROM panasa.reviews v
        WHERE v.tenant_id = tenant AND v.agent_id = p_agent AND v.review_id = p_review_id
        FOR UPDATE;
    IF NOT FOUND OR r.run_id IS DISTINCT FROM p_run THEN
        RAISE EXCEPTION 'checkpoint_commitment_mismatch' USING ERRCODE = 'PD004';
    END IF;
    IF r.checkpoint_digest IS NOT NULL THEN  -- written once; an identical retry is a no-op
        IF r.checkpoint_digest = p_digest AND r.checkpoint_sequence = p_sequence THEN
            RETURN;
        END IF;
        RAISE EXCEPTION 'checkpoint_commitment_mismatch' USING ERRCODE = 'PD004';
    END IF;
    IF r.status <> 'pending' OR r.claimed
       OR NOT panasa.review_commitment_holds(tenant, p_agent, p_run, p_sequence, p_digest) THEN
        RAISE EXCEPTION 'checkpoint_commitment_mismatch' USING ERRCODE = 'PD004';
    END IF;
    UPDATE panasa.reviews
        SET checkpoint_sequence = p_sequence, checkpoint_digest = p_digest,
            checkpoint_committed_at = pg_catalog.clock_timestamp()
        WHERE tenant_id = tenant AND agent_id = p_agent AND review_id = p_review_id;
END
$$;
REVOKE ALL ON FUNCTION panasa.commit_review_checkpoint(text, text, text, integer, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.commit_review_checkpoint(text, text, text, integer, text)
    TO panasa_runtime;

-- 5. Guards ------------------------------------------------------------------------------------
--    A review is born without a commitment (an INSERT would otherwise bypass every rule).
CREATE FUNCTION panasa.reviews_commitment_insert_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF NEW.checkpoint_sequence IS NOT NULL OR NEW.checkpoint_digest IS NOT NULL
       OR NEW.checkpoint_committed_at IS NOT NULL THEN
        RAISE EXCEPTION 'a review is created without a checkpoint commitment'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END
$guard$;
REVOKE ALL ON FUNCTION panasa.reviews_commitment_insert_guard() FROM PUBLIC;
CREATE TRIGGER reviews_commitment_insert_guard BEFORE INSERT ON panasa.reviews
    FOR EACH ROW EXECUTE FUNCTION panasa.reviews_commitment_insert_guard();

--    Written once, only through commit_review_checkpoint, only while pending and unclaimed;
--    every claim and every approve / reject re-checks the stored checkpoint against it.
CREATE FUNCTION panasa.reviews_commitment_guard() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path = pg_catalog
    AS $guard$
BEGIN
    IF NEW.checkpoint_sequence IS DISTINCT FROM OLD.checkpoint_sequence
       OR NEW.checkpoint_digest IS DISTINCT FROM OLD.checkpoint_digest
       OR NEW.checkpoint_committed_at IS DISTINCT FROM OLD.checkpoint_committed_at THEN
        IF OLD.checkpoint_digest IS NOT NULL OR OLD.checkpoint_sequence IS NOT NULL
           OR OLD.checkpoint_committed_at IS NOT NULL
           OR OLD.status <> 'pending' OR OLD.claimed
           OR NEW.status IS DISTINCT FROM OLD.status OR NEW.claimed IS DISTINCT FROM OLD.claimed
           OR NOT pg_catalog.pg_has_role(current_user, 'panasa_migrator', 'USAGE') THEN
            RAISE EXCEPTION 'checkpoint_commitment_mismatch' USING ERRCODE = 'PD004';
        END IF;
        RETURN NEW;
    END IF;
    IF (NOT OLD.claimed AND NEW.claimed)
       OR (OLD.status = 'pending' AND NEW.status IN ('approved', 'rejected')) THEN
        IF OLD.checkpoint_digest IS NULL OR NOT panasa.review_commitment_holds(
               OLD.tenant_id, OLD.agent_id, OLD.run_id, OLD.checkpoint_sequence,
               OLD.checkpoint_digest) THEN
            RAISE EXCEPTION 'checkpoint_commitment_mismatch' USING ERRCODE = 'PD004';
        END IF;
    END IF;
    RETURN NEW;
END
$guard$;
REVOKE ALL ON FUNCTION panasa.reviews_commitment_guard() FROM PUBLIC;
CREATE TRIGGER reviews_commitment_guard BEFORE UPDATE ON panasa.reviews
    FOR EACH ROW EXECUTE FUNCTION panasa.reviews_commitment_guard();
