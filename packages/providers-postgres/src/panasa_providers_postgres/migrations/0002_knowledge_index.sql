-- 0002 knowledge index (D16-1, D16-2, D16-3).
--
-- Visibility rule for a retrieved chunk (D16 decision record §2.1): same tenant (from the
-- verified context), KB readable by the agent (application check), current active version,
-- and the document ACL is open OR shares a principal OR shares a scope with the requester.
--
-- Enforcement:
--   * every table: tenant RLS, ENABLED and FORCED (the owner is subject to it too, and has
--     no policy, so the migration role cannot read tenant data);
--   * kb_chunks for panasa_runtime: an additional RESTRICTIVE policy over ROW-LOCAL
--     columns (active, acl_open, acl_principals, acl_scopes) denormalised from the document
--     in the same transaction as every ACL change, activation and deletion;
--   * the application repeats the same predicates in every candidate query.
-- Original uploads live in a private object store (D16-3); only an opaque key is kept here.

CREATE TABLE panasa.knowledge_bases (
    tenant_id text NOT NULL CHECK (tenant_id <> '' AND length(tenant_id) <= 128),
    kb_id text NOT NULL CHECK (kb_id ~ '^kb-[0-9a-f]{16}$'),
    name text NOT NULL CHECK (length(name) BETWEEN 1 AND 200),
    status text NOT NULL CHECK (status IN ('READY', 'REINDEX_REQUIRED', 'DELETED')),
    embedding_model text NOT NULL,
    embedding_version text NOT NULL,
    embedding_dimension integer NOT NULL CHECK (embedding_dimension BETWEEN 1 AND 16000),
    embedding_semantic boolean NOT NULL,
    chunk_chars integer NOT NULL,
    overlap_chars integer NOT NULL,
    allowed_agents text[] NOT NULL DEFAULT '{}',
    config_version integer NOT NULL DEFAULT 1,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, kb_id)
);

CREATE TABLE panasa.kb_documents (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    document_id text NOT NULL CHECK (document_id ~ '^doc-[0-9a-f]{16}$'),
    kb_id text NOT NULL,
    version integer NOT NULL DEFAULT 0 CHECK (version >= 0),
    title text NOT NULL,
    media_type text NOT NULL,
    status text NOT NULL CHECK (status IN ('SCANNING', 'REJECTED', 'ACTIVE', 'DELETED')),
    sha256 text NOT NULL,
    size_bytes bigint NOT NULL CHECK (size_bytes >= 0),
    chunk_count integer NOT NULL DEFAULT 0,
    acl_principals text[] NOT NULL DEFAULT '{}',
    acl_scopes text[] NOT NULL DEFAULT '{}',
    error_code text,
    object_key text,
    created_at timestamptz NOT NULL DEFAULT now(),
    updated_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, document_id),
    FOREIGN KEY (tenant_id, kb_id) REFERENCES panasa.knowledge_bases (tenant_id, kb_id),
    CHECK (status = 'ACTIVE' OR object_key IS NULL OR status = 'SCANNING')
);
CREATE INDEX kb_documents_kb ON panasa.kb_documents (tenant_id, kb_id, status);

CREATE TABLE panasa.kb_chunks (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    chunk_ref text NOT NULL,
    kb_id text NOT NULL,
    document_id text NOT NULL,
    doc_version integer NOT NULL,
    ordinal integer NOT NULL,
    title text NOT NULL,
    section text,
    content text NOT NULL,
    embedding extensions.vector NOT NULL,
    embedding_dimension integer NOT NULL,
    content_tsv tsvector GENERATED ALWAYS AS (
        to_tsvector(
            'english'::regconfig,
            title || ' ' || coalesce(section, '') || ' ' || content
        )
    ) STORED,
    active boolean NOT NULL DEFAULT true,
    acl_principals text[] NOT NULL,
    acl_scopes text[] NOT NULL,
    acl_open boolean NOT NULL,
    PRIMARY KEY (tenant_id, chunk_ref),
    FOREIGN KEY (tenant_id, document_id)
        REFERENCES panasa.kb_documents (tenant_id, document_id) ON DELETE CASCADE,
    CHECK (extensions.vector_dims(embedding) = embedding_dimension),
    CHECK (acl_open = (cardinality(acl_principals) = 0 AND cardinality(acl_scopes) = 0))
);
CREATE INDEX kb_chunks_document ON panasa.kb_chunks (tenant_id, kb_id, document_id);
CREATE INDEX kb_chunks_fts ON panasa.kb_chunks USING gin (content_tsv);

-- Original-document objects whose deletion has been committed but not yet confirmed by the
-- object store: retried until gone (no orphaned customer documents).
CREATE TABLE panasa.kb_object_tombstones (
    tenant_id text NOT NULL CHECK (tenant_id <> ''),
    object_key text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    attempts integer NOT NULL DEFAULT 0,
    PRIMARY KEY (tenant_id, object_key)
);

-- Row-level security: enabled AND forced on every tenant table.
ALTER TABLE panasa.knowledge_bases ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.knowledge_bases FORCE ROW LEVEL SECURITY;
ALTER TABLE panasa.kb_documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.kb_documents FORCE ROW LEVEL SECURITY;
ALTER TABLE panasa.kb_chunks ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.kb_chunks FORCE ROW LEVEL SECURITY;
ALTER TABLE panasa.kb_object_tombstones ENABLE ROW LEVEL SECURITY;
ALTER TABLE panasa.kb_object_tombstones FORCE ROW LEVEL SECURITY;

CREATE POLICY tenant_isolation ON panasa.knowledge_bases
    TO panasa_factory, panasa_runtime
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON panasa.kb_documents
    TO panasa_factory
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON panasa.kb_chunks
    TO panasa_factory, panasa_runtime
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY tenant_isolation ON panasa.kb_object_tombstones
    TO panasa_factory
    USING (tenant_id = current_setting('app.tenant_id', true))
    WITH CHECK (tenant_id = current_setting('app.tenant_id', true));

-- Document-level authorisation for retrieval, independent of the application predicates.
CREATE POLICY runtime_document_access ON panasa.kb_chunks
    AS RESTRICTIVE FOR SELECT
    TO panasa_runtime
    USING (
        active
        AND (
            acl_open
            OR acl_principals && NULLIF(current_setting('app.principals', true), '')::text[]
            OR acl_scopes && NULLIF(current_setting('app.scopes', true), '')::text[]
        )
    );

-- Least privilege. The Factory administers KBs and ingests; the runtime only reads the KB
-- record and the chunk index (never documents, object keys or tombstones).
GRANT SELECT, INSERT, UPDATE, DELETE
    ON panasa.knowledge_bases, panasa.kb_documents, panasa.kb_chunks, panasa.kb_object_tombstones
    TO panasa_factory;
GRANT SELECT ON panasa.knowledge_bases, panasa.kb_chunks TO panasa_runtime;
