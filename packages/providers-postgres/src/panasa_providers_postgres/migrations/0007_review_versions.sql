-- 0007 human reviews belong to ONE runtime version (D16-C C1d).
-- Each runtime process serves one pinned agent version; its reviewer API (list, decide)
-- and its own reads (decision, single-use claim) see only that version's reviews, as with
-- the per-version local stores. NULL = a review written before this migration.
ALTER TABLE panasa.reviews ADD COLUMN agent_version integer;
CREATE INDEX reviews_by_version ON panasa.reviews (tenant_id, agent_id, agent_version);
